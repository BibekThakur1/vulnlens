/**
 * Example Vulnerable Express.js Application
 * For testing VulnLens scanner
 */

const express = require('express');
const mysql = require('mysql');
const app = express();

// VULNERABILITY 1: Hardcoded Database Credentials
const db = mysql.createConnection({
    host: 'localhost',
    user: 'admin',
    password: 'admin123',  // Hardcoded password
    database: 'myapp'
});

// VULNERABILITY 2: SQL Injection
app.get('/users', (req, res) => {
    const userId = req.query.id;
    // String concatenation in SQL query
    const query = `SELECT * FROM users WHERE id = '${userId}'`;

    db.query(query, (err, results) => {
        if (err) throw err;
        res.json(results);
    });
});

// VULNERABILITY 3: XSS (Cross-Site Scripting)
app.get('/search', (req, res) => {
    const searchTerm = req.query.q;
    // Direct injection into HTML
    res.send(`<h1>Results for: ${searchTerm}</h1>`);
});

// VULNERABILITY 4: Missing Authentication
app.get('/admin/users', (req, res) => {
    // No authentication check!
    db.query('SELECT * FROM users', (err, results) => {
        res.json(results);
    });
});

// VULNERABILITY 5: Command Injection
app.get('/ping', (req, res) => {
    const host = req.query.host;
    const { exec } = require('child_process');
    // User input directly in shell command
    exec(`ping -c 4 ${host}`, (err, stdout) => {
        res.send(stdout);
    });
});

// VULNERABILITY 6: Insecure JWT
const jwt = require('jsonwebtoken');
const SECRET = 'weak-secret';  // Weak secret

app.post('/login', (req, res) => {
    const token = jwt.sign({ user: 'admin' }, SECRET);
    res.json({ token });
});

app.listen(3000, () => {
    console.log('Server running on port 3000');
});
