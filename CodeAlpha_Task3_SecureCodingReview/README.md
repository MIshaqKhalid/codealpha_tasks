# 🔐 CodeAlpha Task 3 — Secure Coding Review

> **CodeAlpha Cybersecurity Internship**  
> Developer: Ishaq | GitHub Repo: `CodeAlpha_SecureCodingReview`

---

## 📌 Overview
A command-line static analysis tool that scans Python source code for security vulnerabilities using regex-based pattern detection. It maps each finding to a CWE (Common Weakness Enumeration) and provides clear remediation advice.

## 🔍 Detected Vulnerability Classes

| Rule   | Vulnerability              | Severity | CWE      |
|--------|----------------------------|----------|----------|
| SC-001 | eval() usage               | CRITICAL | CWE-78   |
| SC-002 | exec() usage               | CRITICAL | CWE-78   |
| SC-003 | subprocess shell=True      | CRITICAL | CWE-78   |
| SC-004 | pickle deserialization     | CRITICAL | CWE-502  |
| SC-005 | os.system()                | HIGH     | CWE-78   |
| SC-006 | MD5 password hashing       | HIGH     | CWE-327  |
| SC-007 | SHA1 hashing               | MEDIUM   | CWE-327  |
| SC-008 | Insecure random            | HIGH     | CWE-338  |
| SC-009 | SQL string concatenation   | CRITICAL | CWE-89   |
| SC-010 | Hardcoded credentials      | HIGH     | CWE-798  |
| SC-011 | Debug mode on              | MEDIUM   | CWE-215  |
| SC-012 | assert for security checks | MEDIUM   | CWE-617  |
| SC-013 | Path traversal via open()  | HIGH     | CWE-22   |
| SC-014 | yaml.load() unsafe         | HIGH     | CWE-502  |
| SC-015 | requests verify=False      | MEDIUM   | CWE-295  |

## 🚀 Usage
```bash
# Audit a Python file
python3 secure_code_review.py sample_code/vulnerable_app.py

# Audit and save report
python3 secure_code_review.py sample_code/vulnerable_app.py --report report.txt

# Audit your own file
python3 secure_code_review.py /path/to/your/app.py
```

## 📊 Sample Output
```
[1] 🔴 Use of eval()  (SC-001)
  Severity : CRITICAL  |  CWE-78
  Line  97 : return eval(data)
  Problem  : eval() executes arbitrary code from a string...
  Fix      : Remove eval(). Use ast.literal_eval() for safe literal parsing.
```

## 📁 Project Structure
```
CodeAlpha_SecureCodingReview/
├── secure_code_review.py         # Main analyser tool
├── sample_code/
│   └── vulnerable_app.py         # Sample vulnerable code for demo
└── README.md
```

## 🔧 Recommended Companion Tools
- `bandit` — `pip install bandit && bandit -r your_project/`
- `semgrep` — Advanced pattern-based analysis
- `pip-audit` — Dependency vulnerability scanner
- `pylint` — Code quality + some security checks

## ⚠️ Disclaimer
This tool performs **pattern-based static analysis** only. It does not replace a full manual code review or penetration test. Use it as a first-pass filter to catch common mistakes.
