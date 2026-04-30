#!/usr/bin/env python3
"""
CodeAlpha Internship — Task 3: Secure Coding Review Tool
Author  : Ishaq
Purpose : Static analysis of Python source code to detect common vulnerabilities
Usage   : python3 secure_code_review.py <file.py>  [--report report.txt]
"""

import ast
import re
import sys
import os
import datetime
from collections import defaultdict
from pathlib import Path

# ── Colours ───────────────────────────────────────────────────────────────────
R="\033[91m"; G="\033[92m"; Y="\033[93m"; B="\033[94m"
M="\033[95m"; C="\033[96m"; BOLD="\033[1m"; X="\033[0m"

BANNER = f"""{R}{BOLD}
 ╔═╗╔═╗╔═╗╦ ╦╦═╗╔═╗  ╔═╗╔═╗╔╦╗╔═╗  ╦═╗╔═╗╦  ╦╦╔═╗╦ ╦
 ╚═╗║╣ ║  ║ ║╠╦╝║╣   ║  ║ ║ ║║║╣   ╠╦╝║╣ ╚╗╔╝║║╣║║║
 ╚═╝╚═╝╚═╝╚═╝╩╚═╚═╝  ╚═╝╚═╝═╩╝╚═╝  ╩╚═╚═╝ ╚╝ ╩╚═╝╚╩╝
{X}{G}          CodeAlpha Internship — Task 3: Secure Coding Review{X}
{Y}                   Developed by Ishaq | Static Analyser{X}
"""

SEVERITY = {"CRITICAL":"🔴", "HIGH":"🟠", "MEDIUM":"🟡", "LOW":"🔵", "INFO":"⚪"}
SEV_COLOUR = {"CRITICAL":R, "HIGH":M, "MEDIUM":Y, "LOW":B, "INFO":C}

# ── Vulnerability Rules ───────────────────────────────────────────────────────
# Each rule: (id, name, severity, cwe, description, fix, regex_or_none)
RULES = [
    # ─── Dangerous Functions ────────────────────────────────────────────────
    ("SC-001", "Use of eval()",           "CRITICAL", "CWE-78",
     "eval() executes arbitrary code from a string. If the input is user-controlled, this is Remote Code Execution (RCE).",
     "Remove eval(). Use ast.literal_eval() for safe literal parsing, or refactor logic.",
     r'\beval\s*\('),

    ("SC-002", "Use of exec()",           "CRITICAL", "CWE-78",
     "exec() executes dynamic code. Equivalent risk to eval() — leads to RCE.",
     "Remove exec(). Refactor to avoid dynamic code execution.",
     r'\bexec\s*\('),

    ("SC-003", "Shell=True in subprocess","CRITICAL", "CWE-78",
     "shell=True passes the command to the OS shell, enabling command injection if any part of the command includes user input.",
     "Use shell=False and pass a list: subprocess.run(['ping', host]).",
     r'shell\s*=\s*True'),

    ("SC-004", "Use of pickle.loads()",   "CRITICAL", "CWE-502",
     "Deserializing untrusted pickle data allows an attacker to execute arbitrary code.",
     "Never deserialize untrusted data. Use JSON or a safe schema-validated format.",
     r'\bpickle\.loads?\s*\('),

    ("SC-005", "Use of os.system()",      "HIGH",     "CWE-78",
     "os.system() passes a string to the shell. Vulnerable to command injection.",
     "Replace with subprocess.run(list_of_args, shell=False).",
     r'\bos\.system\s*\('),

    # ─── Cryptographic Weaknesses ───────────────────────────────────────────
    ("SC-006", "MD5 hashing",             "HIGH",     "CWE-327",
     "MD5 is cryptographically broken and should not be used for password hashing or integrity checks.",
     "Use bcrypt, argon2, or hashlib.sha256() with a salt. For passwords, use bcrypt.",
     r'\bhashlib\.md5\s*\('),

    ("SC-007", "SHA1 hashing",            "MEDIUM",   "CWE-327",
     "SHA1 is considered weak for cryptographic use. Collision attacks exist.",
     "Use SHA-256 or stronger. For passwords use bcrypt/argon2.",
     r'\bhashlib\.sha1\s*\('),

    ("SC-008", "Insecure random for security","HIGH",  "CWE-338",
     "random.random() / random.randint() are not cryptographically secure and are predictable.",
     "Use secrets.token_hex() or secrets.randbelow() for security-sensitive values.",
     r'\brandom\.(random|randint|choice|randrange)\s*\('),

    # ─── SQL Injection ──────────────────────────────────────────────────────
    ("SC-009", "SQL string concatenation", "CRITICAL","CWE-89",
     "Building SQL queries by string concatenation allows SQL injection attacks.",
     "Use parameterised queries: cursor.execute('SELECT * FROM t WHERE id=?', (val,)).",
     r'(execute|query)\s*\(\s*["\'][^"\']*["\'\s]*\+'),

    # ─── Hardcoded Secrets ──────────────────────────────────────────────────
    ("SC-010", "Hardcoded password/secret","HIGH",    "CWE-798",
     "Credentials or secrets embedded in source code can be extracted from repositories or binaries.",
     "Load secrets from environment variables (os.getenv) or a secrets manager.",
     r'(?i)(password|passwd|secret|api_key|token|apikey)\s*=\s*["\'][^"\']{4,}["\']'),

    # ─── Dangerous Defaults / Config ────────────────────────────────────────
    ("SC-011", "Debug mode enabled",       "MEDIUM",  "CWE-215",
     "DEBUG=True exposes stack traces, internal paths, and config details to end users.",
     "Set DEBUG=False in production. Use environment-based config.",
     r'\bDEBUG\s*=\s*True'),

    ("SC-012", "assert used for security", "MEDIUM",  "CWE-617",
     "assert statements are stripped in optimized Python (-O flag). Never use assert for security checks.",
     "Replace assert with explicit if/raise checks.",
     r'\bassert\b'),

    # ─── Input Handling ─────────────────────────────────────────────────────
    ("SC-013", "open() with user input",   "HIGH",    "CWE-22",
     "Opening files with unsanitized user input may allow path traversal (../../etc/passwd).",
     "Validate and sanitize file paths. Use pathlib.Path.resolve() and check it starts under expected dir.",
     r'\bopen\s*\([^)]*\+[^)]*\)'),

    ("SC-014", "yaml.load() unsafe",       "HIGH",    "CWE-502",
     "yaml.load() without Loader=yaml.SafeLoader can execute arbitrary Python via YAML tags.",
     "Always use yaml.safe_load() or yaml.load(data, Loader=yaml.SafeLoader).",
     r'\byaml\.load\s*\([^,)]+\)'),

    ("SC-015", "requests verify=False",    "MEDIUM",  "CWE-295",
     "Disabling TLS certificate verification exposes connections to MITM attacks.",
     "Remove verify=False. If using self-signed certs, pass the CA bundle path instead.",
     r'verify\s*=\s*False'),
]

# ── Analyser ──────────────────────────────────────────────────────────────────
class Finding:
    def __init__(self, rule_id, name, severity, cwe, description, fix, line_no, line_text):
        self.rule_id     = rule_id
        self.name        = name
        self.severity    = severity
        self.cwe         = cwe
        self.description = description
        self.fix         = fix
        self.line_no     = line_no
        self.line_text   = line_text.strip()

def analyse_file(filepath: str) -> list[Finding]:
    findings = []
    try:
        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except FileNotFoundError:
        print(f"{R}[!] File not found: {filepath}{X}")
        sys.exit(1)

    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith("#"):          # skip pure comment lines
            continue
        for rule_id, name, severity, cwe, desc, fix, pattern in RULES:
            if pattern and re.search(pattern, line):
                findings.append(Finding(rule_id, name, severity, cwe, desc, fix, i, line))

    return findings

# ── Report Printer ────────────────────────────────────────────────────────────
def print_report(findings: list[Finding], filepath: str):
    print(BANNER)
    print(f"{BOLD}{C}{'═'*68}{X}")
    print(f"{BOLD}  Target File : {Y}{filepath}{X}")
    print(f"  Scan Time   : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Total Findings: {R if findings else G}{len(findings)}{X}")
    print(f"{C}{'═'*68}{X}\n")

    if not findings:
        print(f"{G}[✓] No vulnerabilities detected by pattern analysis.{X}")
        print(f"{Y}[!] Note: This is a basic static scan. Combine with manual review for full coverage.{X}")
        return

    # Sort by severity
    order = ["CRITICAL","HIGH","MEDIUM","LOW","INFO"]
    findings.sort(key=lambda f: order.index(f.severity))

    # Summary counts
    counts = defaultdict(int)
    for f in findings: counts[f.severity] += 1
    print(f"{BOLD}  SEVERITY SUMMARY{X}")
    for sev in order:
        if counts[sev]:
            col = SEV_COLOUR[sev]
            bar = "█" * counts[sev]
            print(f"  {SEVERITY[sev]} {col}{sev:<10}{X}  {bar} ({counts[sev]})")
    print()

    # Detailed findings
    for idx, f in enumerate(findings, 1):
        col = SEV_COLOUR[f.severity]
        print(f"{BOLD}{col}[{idx}] {SEVERITY[f.severity]} {f.name}  ({f.rule_id}){X}")
        print(f"  Severity : {col}{f.severity}{X}  |  {f.cwe}")
        print(f"  Line {f.line_no:>4} : {Y}{f.line_text[:80]}{X}")
        print(f"  Problem  : {f.description}")
        print(f"  Fix      : {G}{f.fix}{X}")
        print()

    # Recommendations
    print(f"{BOLD}{C}{'─'*68}{X}")
    print(f"{BOLD}  GENERAL RECOMMENDATIONS{X}")
    recs = [
        "Run bandit (pip install bandit) for deeper static analysis",
        "Use semgrep for pattern-based security rules",
        "Integrate security checks into your CI/CD pipeline",
        "Perform dependency audits with pip-audit or safety",
        "Follow OWASP Top 10 guidelines for web applications",
        "Apply least-privilege principle to all database accounts",
        "Always validate and sanitize user input server-side",
    ]
    for r in recs:
        print(f"  {G}►{X} {r}")
    print(f"{C}{'═'*68}{X}\n")

def save_report(findings: list[Finding], filepath: str, out: str):
    """Save plain-text report to file."""
    lines = []
    lines.append("="*68)
    lines.append(f"SECURE CODE REVIEW REPORT — CodeAlpha Task 3")
    lines.append(f"Target : {filepath}")
    lines.append(f"Date   : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append(f"Findings: {len(findings)}")
    lines.append("="*68)
    for idx, f in enumerate(findings, 1):
        lines.append(f"\n[{idx}] {f.severity} — {f.name} ({f.rule_id})")
        lines.append(f"    CWE      : {f.cwe}")
        lines.append(f"    Line {f.line_no}: {f.line_text}")
        lines.append(f"    Problem  : {f.description}")
        lines.append(f"    Fix      : {f.fix}")
    lines.append("\n" + "="*68)
    with open(out, "w") as file:
        file.write("\n".join(lines))
    print(f"{G}[✓] Report saved to: {out}{X}")

# ── Main ──────────────────────────────────────────────────────────────────────
def main():
    import argparse
    p = argparse.ArgumentParser(description="CodeAlpha Task 3 — Secure Coding Review")
    p.add_argument("file",           help="Python source file to audit")
    p.add_argument("--report", "-r", help="Save plain-text report to file", default=None)
    args = p.parse_args()

    findings = analyse_file(args.file)
    print_report(findings, args.file)

    if args.report:
        save_report(findings, args.file, args.report)

if __name__ == "__main__":
    main()
