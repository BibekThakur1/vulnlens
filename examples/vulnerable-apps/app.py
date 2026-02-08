"""
Example Vulnerable Flask Application
For testing VulnLens scanner
"""

from flask import Flask, request, render_template_string
import sqlite3

app = Flask(__name__)

# VULNERABILITY 1: Hardcoded Secret
SECRET_KEY = "hardcoded-secret-key-12345"
API_KEY = "sk-1234567890abcdef"

# VULNERABILITY 2: SQL Injection
@app.route('/user')
def get_user():
    user_id = request.args.get('id')
    # String concatenation in SQL query
    query = f"SELECT * FROM users WHERE id = '{user_id}'"
    conn = sqlite3.connect('database.db')
    cursor = conn.cursor()
    cursor.execute(query)
    return str(cursor.fetchall())

# VULNERABILITY 3: XSS (Cross-Site Scripting)
@app.route('/search')
def search():
    query = request.args.get('q', '')
    # Direct injection into HTML without escaping
    html = f"<h1>Search Results for: {query}</h1>"
    return render_template_string(html)

# VULNERABILITY 4: Insecure Direct Object Reference (IDOR)
@app.route('/file')
def get_file():
    filename = request.args.get('name')
    # No access control check
    with open(f'files/{filename}', 'r') as f:
        return f.read()

# VULNERABILITY 5: Debug Mode in Production
if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0')