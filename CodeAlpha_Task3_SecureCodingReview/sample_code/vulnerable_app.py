#!/usr/bin/env python3
"""
SAMPLE VULNERABLE APPLICATION — For CodeAlpha Task 3 demonstration only.
This file intentionally contains security vulnerabilities for audit practice.
DO NOT deploy this code in production.
"""

import sqlite3
import os
import subprocess
import pickle
import hashlib

# ── VULNERABILITY 1: SQL Injection ───────────────────────────────────────────
def get_user_by_name(username):
    """VULNERABLE: Directly concatenates user input into SQL query."""
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # ⚠️ SQL INJECTION: attacker can input: ' OR '1'='1
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    cursor.execute(query)
    return cursor.fetchall()

# ── VULNERABILITY 2: Hardcoded Credentials ───────────────────────────────────
DB_PASSWORD   = "admin123"          # ⚠️ Hardcoded credential
SECRET_KEY    = "supersecretkey"    # ⚠️ Hardcoded secret
API_KEY       = "sk-abc123xyz789"   # ⚠️ Hardcoded API key

def admin_login(password):
    if password == DB_PASSWORD:     # ⚠️ Plaintext comparison
        return True
    return False

# ── VULNERABILITY 3: Command Injection ───────────────────────────────────────
def ping_host(host):
    """VULNERABLE: Passes unsanitized user input to shell."""
    # ⚠️ COMMAND INJECTION: attacker inputs: 127.0.0.1; rm -rf /
    result = subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True)
    return result.stdout.decode()

# ── VULNERABILITY 4: Insecure Deserialization ─────────────────────────────────
def load_user_session(session_data):
    """VULNERABLE: Deserializes untrusted data."""
    # ⚠️ INSECURE DESERIALIZATION: malicious pickle payload = RCE
    return pickle.loads(session_data)

# ── VULNERABILITY 5: Weak Password Hashing ───────────────────────────────────
def hash_password(password):
    """VULNERABLE: Uses MD5 without salt."""
    # ⚠️ MD5 is cryptographically broken; no salt used
    return hashlib.md5(password.encode()).hexdigest()

# ── VULNERABILITY 6: Path Traversal ─────────────────────────────────────────
def read_file(filename):
    """VULNERABLE: No path sanitization allows directory traversal."""
    # ⚠️ PATH TRAVERSAL: attacker inputs: ../../etc/passwd
    with open(f"uploads/{filename}", "r") as f:
        return f.read()

# ── VULNERABILITY 7: XSS (reflected in template) ─────────────────────────────
def render_greeting(name):
    """VULNERABLE: Injects user input directly into HTML."""
    # ⚠️ XSS: attacker inputs: <script>alert('XSS')</script>
    return f"<h1>Hello, {name}!</h1>"

# ── VULNERABILITY 8: Insecure Random ─────────────────────────────────────────
import random
def generate_token():
    """VULNERABLE: Uses non-cryptographic random for security token."""
    # ⚠️ random is predictable; use secrets.token_hex() instead
    return str(random.randint(100000, 999999))

# ── VULNERABILITY 9: Debug Mode / Info Disclosure ────────────────────────────
DEBUG = True  # ⚠️ Debug mode left on in production

def process_request(data):
    try:
        return eval(data)  # ⚠️ eval() on untrusted input = RCE
    except Exception as e:
        if DEBUG:
            return f"Error: {str(e)}\nTraceback: exposed!"  # ⚠️ Info disclosure

# ── VULNERABILITY 10: IDOR / Missing Auth Check ──────────────────────────────
def get_user_data(user_id):
    """VULNERABLE: No authorization check — any user can read any record."""
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # ⚠️ IDOR: no check that the requester owns user_id
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return cursor.fetchone()
