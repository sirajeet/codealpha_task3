# Secure Coding Review Report - CodeAlpha

## 1. Target Application Profile
* **Language:** Python
* **Framework:** Flask (Web Application)
* **Audit Method:** Manual Source Code Inspection & Static Analysis

---

## 2. Vulnerable Source Code
The following code snippet handles user login and profile viewing, but it contains critical security flaws:

```python
import sqlite3
from flask import Flask, request

app = Flask(__name__)

# FLAW 1: Hardcoded Secret Key (Sensitive Data Leakage)
app.config['SECRET_KEY'] = "SUPER_SECRET_PASSWORD_12345"

@app.route('/login', methods=['POST'])
def login():
    username = request.form['username']
    password = request.form['password']
    
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    
    # FLAW 2: SQL Injection Vulnerability
    # User input is concatenated directly into the database query strings.
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    cursor.execute(query)
    user = cursor.fetchone()
    
    if user:
        return f"Welcome back, {username}!"
    return "Invalid credentials!", 401

@app.route('/profile')
def profile():
    # FLAW 3: Cross-Site Scripting (XSS)
    # Reflected input is returned directly to the browser without escaping/sanitization.
    name = request.args.get('name', 'Guest')
    return f"<h1>User Profile: {name}</h1>"

3. Vulnerability Analysis & Findings
Finding 1: SQL Injection (Critical)
Location: query = f"SELECT * FROM users WHERE username = '{username}'..."

Impact: An attacker can input ' OR '1'='1 into the username field to bypass authentication entirely without knowing a valid password, gaining unauthorized database access.

Finding 2: Reflected Cross-Site Scripting / XSS (High)
Location: return f"<h1>User Profile: {name}</h1>"

Impact: Because the application reflects the name parameter back onto the page without escaping html characters, an attacker can supply malicious JavaScript via a URL parameter (e.g., ?name=<script>alert(1)</script>), hijacking user sessions.

Finding 3: Hardcoded Cryptographic Secrets (Medium)
Location: app.config['SECRET_KEY'] = "SUPER_SECRET_PASSWORD_12345"

Impact: Storing production secrets, API keys, or database credentials directly inside the codebase allows anyone with repository access to view them, compromising production tokens.

4. Remediated & Secure Source Code
Here is the secure version of the code, fixing all identified vulnerabilities using parameterized queries, proper data escaping, and environment variables:

import os
import sqlite3
from flask import Flask, request, render_template_string
from markupsafe import escape

app = Flask(__name__)

# REMEDIATION 1: Load sensitive keys from environment variables safely
app.config['SECRET_KEY'] = os.environ.get('FLASK_SECRET_KEY', 'fallback-safe-key-only-for-dev')

@app.route('/login', methods=['POST'])
def login():
    username = request.form['username']
    password = request.form['password']
    
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    
    # REMEDIATION 2: Used Parameterized Queries (?) to completely neutralize SQL injection
    query = "SELECT * FROM users WHERE username = ? AND password = ?"
    cursor.execute(query, (username, password))
    user = cursor.fetchone()
    
    if user:
        return f"Welcome back, {escape(username)}!"
    return "Invalid credentials!", 401

@app.route('/profile')
def profile():
    name = request.args.get('name', 'Guest')
    # REMEDIATION 3: Sanitize input using markup escaping to mitigate XSS attacks
    return f"<h1>User Profile: {escape(name)}</h1>"
