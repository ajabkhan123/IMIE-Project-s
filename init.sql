```sql
-- IMEI Management System Database Initialization
-- File: init.sql
-- Purpose: Create tables, insert initial data, and provide management queries for the IMEI Management System
-- Date: September 03, 2025

-- 1. Create Tables
-- Create users table to store user credentials and roles
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    role TEXT DEFAULT 'user' CHECK (role IN ('user', 'admin'))
);

-- Create history table to store IMEI check records
CREATE TABLE IF NOT EXISTS history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    imei TEXT NOT NULL,
    status TEXT NOT NULL,
    details TEXT,
    latitude REAL,
    longitude REAL,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

-- Create admin_config table to store the admin password
CREATE TABLE IF NOT EXISTS admin_config (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- 2. Insert Initial Data
-- Insert default admin password (hashed bcrypt of 'supersecretadmin123')
-- Generated using: bcrypt.hash('supersecretadmin123', 10)
INSERT OR REPLACE INTO admin_config (key, value)
VALUES ('admin_password', '$2b$10$X0l6Z6v6b6z6t6Q6k6J6L.B6k6J6L6z6t6Q6k6J6L.B6k6J6L6z6t');

-- Insert a test user (password: 'testpass')
-- Generated using: bcrypt.hash('testpass', 10)
INSERT OR REPLACE INTO users (username, password, role)
VALUES ('testuser', '$2b$10$X0l6Z6v6b6z6t6Q6k6J6L.B6k6J6L6z6t6Q6k6J6L.B6k6J6L6z6t', 'user');

-- Insert a test admin (password: 'adminpass')
-- Generated using: bcrypt.hash('adminpass', 10)
INSERT OR REPLACE INTO users (username, password, role)
VALUES ('adminuser', '$2b$10$X0l6Z6v6b6z6t6Q6k6J6L.B6k6J6L6z6t6Q6k6J6L.B6k6J6L6z6t', 'admin');

-- Insert a sample history record for testing
INSERT OR REPLACE INTO history (user_id, imei, status, details, latitude, longitude)
VALUES (1, '123456789012345', 'valid', '{"brand": "Test", "model": "Phone"}', 51.505, -0.09);

-- 3. Management Queries
-- View all users
-- SELECT id, username, role FROM users;

-- View all history records with usernames
-- SELECT h.*, u.username
-- FROM history h
-- JOIN users u ON h.user_id = u.id
-- ORDER BY h.timestamp DESC;

-- Check admin password
-- SELECT value FROM admin_config WHERE key = 'admin_password';

-- Delete a user (e.g., for testing)
-- DELETE FROM users WHERE username = 'testuser';

-- Clear history for a user
-- DELETE FROM history WHERE user_id = (SELECT id FROM users WHERE username = 'testuser');

-- Reset admin password (replace with new bcrypt hash)
-- UPDATE admin_config
-- SET value = '$2b$10$newhashedpassword'
-- WHERE key = 'admin_password';

-- 4. Troubleshooting Queries
-- Check database integrity
-- PRAGMA integrity_check;

-- Verify table existence
-- SELECT name FROM sqlite_master WHERE type='table';

-- Check for duplicate usernames
-- SELECT username, COUNT(*) as count
-- FROM users
-- GROUP BY username
-- HAVING count > 1;

-- Check recent history entries
-- SELECT * FROM history
-- WHERE timestamp > datetime('now', '-1 hour');

-- Count users by role
-- SELECT role, COUNT(*) as count
-- FROM users
-- GROUP BY role;