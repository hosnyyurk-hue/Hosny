import os
import sqlite3
import hashlib
import secrets
import csv
import io
import json
import re
from datetime import datetime, timedelta, timezone
from functools import wraps
from flask import Flask, render_template_string, request, redirect, url_for, flash, jsonify, send_file, make_response, session
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', secrets.token_hex(32))
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(days=7)
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max file size

def get_db():
    conn = sqlite3.connect('fynixx.db')
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    cursor = conn.cursor()
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            full_name TEXT,
            email TEXT,
            phone TEXT,
            is_admin INTEGER DEFAULT 0,
            is_active INTEGER DEFAULT 1,
            terms_accepted INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            balance_usd REAL DEFAULT 0,
            balance_eur REAL DEFAULT 0,
            balance_gbp REAL DEFAULT 0,
            total_earnings REAL DEFAULT 0,
            total_messages INTEGER DEFAULT 0,
            last_login TIMESTAMP
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS ranges (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            country TEXT,
            operator TEXT,
            available_numbers INTEGER DEFAULT 0,
            profit_per_message REAL DEFAULT 0,
            currency TEXT DEFAULT 'USD',
            is_active INTEGER DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS numbers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            number TEXT UNIQUE NOT NULL,
            range_id INTEGER NOT NULL,
            user_id INTEGER,
            earnings REAL DEFAULT 0,
            is_assigned INTEGER DEFAULT 0,
            is_active INTEGER DEFAULT 1,
            assigned_at TIMESTAMP,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (range_id) REFERENCES ranges(id),
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS sms_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            number_id INTEGER NOT NULL,
            message TEXT NOT NULL,
            sender TEXT,
            currency TEXT DEFAULT 'USD',
            earnings REAL DEFAULT 0,
            is_read INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (number_id) REFERENCES numbers(id)
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            amount REAL NOT NULL,
            currency TEXT NOT NULL,
            type TEXT NOT NULL,
            description TEXT,
            reference TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS withdrawals (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            amount REAL NOT NULL,
            currency TEXT NOT NULL,
            payment_method TEXT,
            account_details TEXT,
            status TEXT DEFAULT 'pending',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            processed_at TIMESTAMP,
            processed_by INTEGER,
            notes TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id),
            FOREIGN KEY (processed_by) REFERENCES users(id)
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS api_providers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            provider_name TEXT NOT NULL,
            provider_type TEXT,
            base_url TEXT NOT NULL,
            api_token TEXT NOT NULL,
            is_active INTEGER DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS activity_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            action TEXT NOT NULL,
            details TEXT,
            ip_address TEXT,
            user_agent TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS settings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key TEXT UNIQUE NOT NULL,
            value TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    conn.commit()
    conn.close()

def migrate_db():
    """Add terms_accepted column if not exists"""
    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("ALTER TABLE users ADD COLUMN terms_accepted INTEGER DEFAULT 0")
        conn.commit()
        conn.close()
        print("✅ terms_accepted column added")
    except sqlite3.OperationalError:
        print("ℹ️ terms_accepted column already exists")
    except Exception as e:
        print(f"⚠️ Migration error: {e}")

def get_user_by_username(username):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM users WHERE username = ?', (username,))
    user = cursor.fetchone()
    conn.close()
    return user

def get_user_by_id(user_id):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))
    user = cursor.fetchone()
    conn.close()
    return user

def create_admin_user():
    user = get_user_by_username('admin')
    if not user:
        conn = get_db()
        cursor = conn.cursor()
        password_hash = generate_password_hash(os.environ.get('ADMIN_PASSWORD', 'admin123'))
        cursor.execute('''
            INSERT INTO users (username, password_hash, full_name, is_admin, is_active, terms_accepted) 
            VALUES (?, ?, ?, ?, ?, ?)
        ''', ('admin', password_hash, 'Administrator', 1, 1, 1))
        conn.commit()
        conn.close()
        print("✅ Admin user created successfully")

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please login first.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please login first.', 'warning')
            return redirect(url_for('login'))
        user = get_user_by_id(session['user_id'])
        if not user or not user['is_admin']:
            flash('Admin access required.', 'danger')
            return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    return decorated_function

def terms_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please login first.', 'warning')
            return redirect(url_for('login'))
        user = get_user_by_id(session['user_id'])
        if not user:
            flash('User not found.', 'danger')
            return redirect(url_for('logout'))
        try:
            terms_accepted = user['terms_accepted']
        except (KeyError, IndexError):
            terms_accepted = 0
        if not terms_accepted:
            return redirect(url_for('terms_page'))
        return f(*args, **kwargs)
    return decorated_function

def log_activity(user_id, action, details=None):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO activity_logs (user_id, action, details, ip_address, user_agent) 
        VALUES (?, ?, ?, ?, ?)
    ''', (user_id, action, details, request.remote_addr, request.headers.get('User-Agent')))
    conn.commit()
    conn.close()

# ============ HTML TEMPLATES - PROFESSIONAL UI ============

BASE_TEMPLATE = '''
<!DOCTYPE html>
<html lang="en" data-bs-theme="{{ theme }}">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
    <title>FYNIXX SMS - {% block title %}Dashboard{% endblock %}</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.10.0/font/bootstrap-icons.css" rel="stylesheet">
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800;900&display=swap" rel="stylesheet">
    <link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;500;600;700&display=swap" rel="stylesheet">
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        :root {
            --primary: #6C3CE1;
            --primary-dark: #5A2FC7;
            --primary-light: #8B6AE8;
            --primary-gradient: linear-gradient(135deg, #6C3CE1 0%, #8B6AE8 100%);
            --secondary: #1A1A2E;
            --dark: #0D0D1A;
            --success: #00C853;
            --warning: #FFB300;
            --danger: #FF1744;
            --gray: #9E9E9E;
            --light-bg: #F0F2F8;
            --card-shadow: 0 8px 32px rgba(108, 60, 225, 0.08);
            --border-radius: 16px;
            --transition: all 0.3s cubic-bezier(0.4, 0, 0.2, 1);
        }
        
        [data-bs-theme="dark"] {
            --secondary: #E8EAF6;
            --dark: #F0F2F8;
            --light-bg: #12121E;
            --card-shadow: 0 8px 32px rgba(0, 0, 0, 0.3);
        }
        
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { 
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
            background: var(--light-bg);
            min-height: 100vh;
            transition: background 0.3s, color 0.3s;
            overflow-x: hidden;
        }
        
        ::-webkit-scrollbar { width: 6px; }
        ::-webkit-scrollbar-track { background: rgba(108, 60, 225, 0.05); }
        ::-webkit-scrollbar-thumb { background: var(--primary); border-radius: 10px; }
        ::-webkit-scrollbar-thumb:hover { background: var(--primary-dark); }
        
        .sidebar {
            position: fixed;
            top: 0;
            left: 0;
            height: 100%;
            width: 280px;
            background: linear-gradient(180deg, #0D0D1A 0%, #1A1A2E 50%, #2D1B4E 100%);
            padding: 0;
            z-index: 1000;
            transition: transform 0.4s cubic-bezier(0.4, 0, 0.2, 1), background 0.3s;
            overflow-y: auto;
            border-right: 1px solid rgba(255,255,255,0.04);
        }
        [data-bs-theme="dark"] .sidebar {
            background: linear-gradient(180deg, #0A0A16 0%, #141428 50%, #1A0D2E 100%);
        }
        
        .sidebar-brand {
            padding: 28px 24px 20px 24px;
            border-bottom: 1px solid rgba(255,255,255,0.06);
            margin-bottom: 16px;
            position: relative;
            text-align: center;
        }
        .sidebar-brand::after {
            content: '';
            position: absolute;
            bottom: 0;
            left: 20%;
            width: 60%;
            height: 2px;
            background: linear-gradient(90deg, transparent, var(--primary-light), transparent);
        }
        .sidebar-brand .brand-logo {
            width: 60px;
            height: 60px;
            border-radius: 50%;
            object-fit: cover;
            border: 3px solid rgba(108,60,225,0.3);
            box-shadow: 0 4px 20px rgba(108,60,225,0.2);
            margin-bottom: 12px;
            background: rgba(255,255,255,0.05);
        }
        .sidebar-brand h3 {
            font-family: 'Space Grotesk', sans-serif;
            color: white;
            font-weight: 800;
            font-size: 24px;
            letter-spacing: -0.5px;
            margin: 0;
        }
        .sidebar-brand h3 span {
            background: var(--primary-gradient);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        .sidebar-brand small {
            color: rgba(255,255,255,0.3);
            font-size: 11px;
            display: block;
            margin-top: 4px;
            letter-spacing: 1px;
            text-transform: uppercase;
        }
        
        .sidebar .nav-section {
            padding: 8px 24px 4px 24px;
            color: rgba(255,255,255,0.2);
            font-size: 10px;
            text-transform: uppercase;
            letter-spacing: 1.5px;
            font-weight: 600;
        }
        
        .sidebar .nav-link {
            color: rgba(255,255,255,0.55);
            padding: 10px 20px;
            border-radius: 12px;
            margin: 2px 12px;
            font-weight: 500;
            font-size: 14px;
            transition: var(--transition);
            display: flex;
            align-items: center;
            gap: 14px;
            text-decoration: none;
            position: relative;
        }
        .sidebar .nav-link i {
            font-size: 18px;
            width: 24px;
            text-align: center;
            transition: var(--transition);
        }
        .sidebar .nav-link:hover {
            background: rgba(255,255,255,0.06);
            color: white;
            transform: translateX(4px);
        }
        .sidebar .nav-link.active {
            background: var(--primary-gradient);
            color: white;
            box-shadow: 0 4px 20px rgba(108,60,225,0.35);
        }
        .sidebar .nav-link.active i {
            color: white;
        }
        .sidebar .nav-link .badge {
            margin-left: auto;
            background: rgba(255,255,255,0.1);
            color: rgba(255,255,255,0.7);
            font-weight: 600;
            font-size: 10px;
            padding: 2px 10px;
            border-radius: 20px;
        }
        .sidebar .nav-link.active .badge {
            background: rgba(255,255,255,0.2);
            color: white;
        }
        
        .sidebar .user-info {
            padding: 16px 20px;
            border-top: 1px solid rgba(255,255,255,0.06);
            margin-top: auto;
            position: absolute;
            bottom: 0;
            left: 0;
            right: 0;
            background: rgba(0,0,0,0.3);
            backdrop-filter: blur(10px);
        }
        .sidebar .user-info .avatar {
            width: 42px;
            height: 42px;
            border-radius: 50%;
            background: var(--primary-gradient);
            display: flex;
            align-items: center;
            justify-content: center;
            color: white;
            font-weight: 700;
            font-size: 16px;
            box-shadow: 0 4px 12px rgba(108,60,225,0.3);
            flex-shrink: 0;
        }
        .sidebar .user-info .name {
            color: white;
            font-weight: 600;
            font-size: 14px;
        }
        .sidebar .user-info .role {
            color: rgba(255,255,255,0.4);
            font-size: 11px;
        }
        .sidebar .user-info .logout-btn {
            color: rgba(255,255,255,0.3);
            transition: var(--transition);
            font-size: 18px;
            text-decoration: none;
            padding: 6px 10px;
            border-radius: 8px;
        }
        .sidebar .user-info .logout-btn:hover {
            color: #FF1744;
            background: rgba(255,23,68,0.1);
        }
        
        .main-content {
            margin-left: 280px;
            min-height: 100vh;
            padding: 28px 36px 40px 36px;
            transition: background 0.3s;
        }
        
        .top-bar {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 32px;
            flex-wrap: wrap;
            gap: 12px;
        }
        .top-bar .page-title h4 {
            font-weight: 700;
            color: var(--secondary);
            margin: 0;
            font-size: 24px;
            transition: color 0.3s;
        }
        .top-bar .page-title small {
            color: var(--gray);
            font-size: 13px;
        }
        .top-bar .actions {
            display: flex;
            gap: 10px;
            align-items: center;
            flex-wrap: wrap;
        }
        
        .theme-toggle {
            background: rgba(108,60,225,0.08);
            border: 1px solid rgba(108,60,225,0.15);
            border-radius: 50px;
            padding: 8px 18px;
            color: var(--secondary);
            font-size: 13px;
            transition: var(--transition);
            cursor: pointer;
            display: flex;
            align-items: center;
            gap: 8px;
            font-weight: 500;
        }
        .theme-toggle:hover {
            background: rgba(108,60,225,0.15);
            border-color: var(--primary);
            transform: translateY(-1px);
        }
        .theme-toggle i {
            font-size: 16px;
        }
        
        .badge-admin {
            background: var(--primary-gradient);
            color: white;
            padding: 6px 16px;
            border-radius: 50px;
            font-size: 11px;
            font-weight: 600;
            letter-spacing: 0.5px;
            text-transform: uppercase;
        }
        
        .card {
            border-radius: var(--border-radius);
            border: none;
            background: white;
            box-shadow: var(--card-shadow);
            margin-bottom: 24px;
            overflow: hidden;
            transition: var(--transition);
        }
        [data-bs-theme="dark"] .card {
            background: #1A1A2E;
            box-shadow: 0 8px 32px rgba(0,0,0,0.3);
        }
        .card:hover {
            transform: translateY(-4px);
            box-shadow: 0 12px 48px rgba(108,60,225,0.12);
        }
        [data-bs-theme="dark"] .card:hover {
            box-shadow: 0 12px 48px rgba(0,0,0,0.4);
        }
        .card-header {
            background: transparent;
            border-bottom: 1px solid rgba(0,0,0,0.04);
            font-weight: 700;
            padding: 16px 24px;
            font-size: 14px;
            color: var(--secondary);
            display: flex;
            justify-content: space-between;
            align-items: center;
            transition: background 0.3s, color 0.3s;
        }
        [data-bs-theme="dark"] .card-header {
            border-bottom: 1px solid rgba(255,255,255,0.05);
            color: #E8EAF6;
        }
        .card-header i {
            color: var(--primary);
            margin-right: 10px;
        }
        .card-body { padding: 20px 24px; }
        [data-bs-theme="dark"] .card-body {
            color: #E8EAF6;
        }
        
        .stat-card {
            background: white;
            border-radius: var(--border-radius);
            padding: 20px 22px;
            box-shadow: var(--card-shadow);
            transition: var(--transition);
            border: 1px solid rgba(108,60,225,0.04);
            height: 100%;
            position: relative;
            overflow: hidden;
        }
        [data-bs-theme="dark"] .stat-card {
            background: #1A1A2E;
            border-color: rgba(255,255,255,0.04);
        }
        .stat-card::before {
            content: '';
            position: absolute;
            top: 0;
            left: 0;
            right: 0;
            height: 3px;
            background: var(--primary-gradient);
            opacity: 0;
            transition: var(--transition);
        }
        .stat-card:hover::before {
            opacity: 1;
        }
        .stat-card:hover {
            transform: translateY(-4px);
            box-shadow: 0 12px 48px rgba(108,60,225,0.12);
        }
        .stat-card .icon {
            width: 48px;
            height: 48px;
            border-radius: 12px;
            background: rgba(108,60,225,0.08);
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 22px;
            color: var(--primary);
            margin-bottom: 12px;
        }
        .stat-card .value {
            font-size: 28px;
            font-weight: 800;
            color: var(--secondary);
            margin: 0;
            transition: color 0.3s;
        }
        [data-bs-theme="dark"] .stat-card .value {
            color: #E8EAF6;
        }
        .stat-card .label {
            color: var(--gray);
            font-size: 12px;
            font-weight: 500;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }
        
        .balance-card {
            background: linear-gradient(135deg, #0D0D1A 0%, #1A1A2E 50%, #2D1B4E 100%);
            border-radius: var(--border-radius);
            padding: 28px 32px;
            color: white;
            position: relative;
            overflow: hidden;
            transition: var(--transition);
        }
        [data-bs-theme="dark"] .balance-card {
            background: linear-gradient(135deg, #0A0A16 0%, #141428 50%, #1A0D2E 100%);
        }
        .balance-card::before {
            content: '';
            position: absolute;
            top: -40%;
            right: -10%;
            width: 350px;
            height: 350px;
            background: radial-gradient(circle, rgba(108,60,225,0.2), transparent 70%);
            border-radius: 50%;
        }
        .balance-card::after {
            content: '';
            position: absolute;
            bottom: -30%;
            left: -10%;
            width: 250px;
            height: 250px;
            background: radial-gradient(circle, rgba(139,106,232,0.1), transparent 70%);
            border-radius: 50%;
        }
        .balance-card .label {
            font-size: 12px;
            opacity: 0.6;
            font-weight: 500;
            text-transform: uppercase;
            letter-spacing: 1px;
            position: relative;
            z-index: 1;
        }
        .balance-card .amount {
            font-family: 'Space Grotesk', sans-serif;
            font-size: 38px;
            font-weight: 800;
            letter-spacing: -1px;
            position: relative;
            z-index: 1;
        }
        .balance-card .currency-item {
            padding: 10px 16px;
            background: rgba(255,255,255,0.05);
            border-radius: 12px;
            border: 1px solid rgba(255,255,255,0.06);
            backdrop-filter: blur(10px);
            position: relative;
            z-index: 1;
            transition: var(--transition);
        }
        .balance-card .currency-item:hover {
            background: rgba(255,255,255,0.08);
        }
        .balance-card .currency-item .curr {
            font-size: 11px;
            opacity: 0.5;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }
        .balance-card .currency-item .val {
            font-family: 'Space Grotesk', sans-serif;
            font-size: 20px;
            font-weight: 700;
        }
        
        .table-fynixx { font-size: 13px; }
        .table-fynixx th {
            font-weight: 600;
            color: var(--gray);
            font-size: 10px;
            text-transform: uppercase;
            letter-spacing: 0.8px;
            border-bottom: 2px solid rgba(0,0,0,0.04);
            padding: 12px 16px;
            background: rgba(108,60,225,0.02);
        }
        [data-bs-theme="dark"] .table-fynixx th {
            color: rgba(255,255,255,0.4);
            border-bottom: 2px solid rgba(255,255,255,0.04);
            background: rgba(255,255,255,0.02);
        }
        .table-fynixx td { 
            padding: 12px 16px;
            border-bottom: 1px solid rgba(0,0,0,0.03);
            vertical-align: middle;
        }
        [data-bs-theme="dark"] .table-fynixx td {
            border-bottom: 1px solid rgba(255,255,255,0.03);
            color: #E8EAF6;
        }
        .table-fynixx tbody tr {
            transition: var(--transition);
        }
        .table-fynixx tbody tr:hover td {
            background: rgba(108,60,225,0.02);
        }
        [data-bs-theme="dark"] .table-fynixx tbody tr:hover td {
            background: rgba(108,60,225,0.05);
        }
        
        .badge-status {
            padding: 4px 14px;
            border-radius: 50px;
            font-size: 10px;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.3px;
        }
        .badge-success { background: #E8F5E9; color: #2E7D32; }
        .badge-warning { background: #FFF3E0; color: #E65100; }
        .badge-danger { background: #FFEBEE; color: #C62828; }
        .badge-info { background: #E3F2FD; color: #0D47A1; }
        .badge-primary { background: #EDE7F6; color: #4A148C; }
        .badge-soft-success { background: rgba(0,200,83,0.12); color: #00C853; }
        .badge-soft-warning { background: rgba(255,179,0,0.12); color: #FFB300; }
        .badge-soft-danger { background: rgba(255,23,68,0.12); color: #FF1744; }
        .badge-soft-primary { background: rgba(108,60,225,0.12); color: #6C3CE1; }
        
        [data-bs-theme="dark"] .badge-success { background: rgba(0,200,83,0.15); color: #69F0AE; }
        [data-bs-theme="dark"] .badge-warning { background: rgba(255,179,0,0.15); color: #FFD54F; }
        [data-bs-theme="dark"] .badge-danger { background: rgba(255,23,68,0.15); color: #FF8A80; }
        [data-bs-theme="dark"] .badge-info { background: rgba(33,150,243,0.15); color: #64B5F6; }
        [data-bs-theme="dark"] .badge-primary { background: rgba(108,60,225,0.15); color: #B39DDB; }
        
        .btn-primary-gradient {
            background: var(--primary-gradient);
            border: none;
            border-radius: 12px;
            padding: 10px 24px;
            font-weight: 600;
            font-size: 13px;
            color: white;
            transition: var(--transition);
            text-decoration: none;
            display: inline-block;
            cursor: pointer;
            box-shadow: 0 4px 16px rgba(108,60,225,0.25);
        }
        .btn-primary-gradient:hover {
            transform: translateY(-2px);
            box-shadow: 0 8px 32px rgba(108,60,225,0.35);
            color: white;
            text-decoration: none;
        }
        .btn-primary-gradient:active {
            transform: translateY(0);
        }
        
        .btn-outline-gradient {
            border: 2px solid var(--primary);
            color: var(--primary);
            border-radius: 12px;
            padding: 8px 20px;
            font-weight: 600;
            font-size: 13px;
            background: transparent;
            transition: var(--transition);
            text-decoration: none;
            display: inline-block;
            cursor: pointer;
        }
        .btn-outline-gradient:hover {
            background: var(--primary-gradient);
            color: white;
            border-color: transparent;
            transform: translateY(-2px);
            box-shadow: 0 4px 16px rgba(108,60,225,0.25);
            text-decoration: none;
        }
        
        .btn-sm-custom {
            padding: 6px 16px;
            font-size: 12px;
            border-radius: 10px;
        }
        
        .form-control, .form-select {
            border-radius: 12px;
            border: 2px solid #E8EAF6;
            padding: 10px 16px;
            font-size: 14px;
            transition: var(--transition);
            background: white;
        }
        [data-bs-theme="dark"] .form-control,
        [data-bs-theme="dark"] .form-select {
            background: #252540;
            border-color: rgba(255,255,255,0.06);
            color: #E8EAF6;
        }
        [data-bs-theme="dark"] .form-control::placeholder {
            color: rgba(255,255,255,0.25);
        }
        .form-control:focus, .form-select:focus {
            border-color: var(--primary);
            box-shadow: 0 0 0 4px rgba(108,60,225,0.08);
        }
        .form-control-sm, .form-select-sm {
            padding: 8px 14px;
            font-size: 13px;
            border-radius: 10px;
        }
        .form-label {
            font-weight: 600;
            font-size: 12px;
            color: var(--gray);
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }
        [data-bs-theme="dark"] .form-label {
            color: rgba(255,255,255,0.5);
        }
        
        .alert {
            border-radius: 12px;
            border: none;
            padding: 14px 20px;
            font-size: 13px;
            font-weight: 500;
        }
        .alert-success { background: #E8F5E9; color: #1B5E20; border-left: 4px solid #00C853; }
        .alert-danger { background: #FFEBEE; color: #B71C1C; border-left: 4px solid #FF1744; }
        .alert-warning { background: #FFF8E1; color: #E65100; border-left: 4px solid #FFB300; }
        .alert-info { background: #E3F2FD; color: #0D47A1; border-left: 4px solid #2196F3; }
        
        [data-bs-theme="dark"] .alert-success { background: rgba(0,200,83,0.1); color: #69F0AE; }
        [data-bs-theme="dark"] .alert-danger { background: rgba(255,23,68,0.1); color: #FF8A80; }
        [data-bs-theme="dark"] .alert-warning { background: rgba(255,179,0,0.1); color: #FFD54F; }
        [data-bs-theme="dark"] .alert-info { background: rgba(33,150,243,0.1); color: #64B5F6; }
        
        .modal-content {
            border-radius: var(--border-radius);
            border: none;
            box-shadow: 0 24px 80px rgba(0,0,0,0.3);
            overflow: hidden;
        }
        [data-bs-theme="dark"] .modal-content {
            background: #1A1A2E;
            color: #E8EAF6;
        }
        .modal-header {
            border-bottom: 1px solid rgba(0,0,0,0.04);
            padding: 18px 24px;
            background: rgba(108,60,225,0.02);
        }
        [data-bs-theme="dark"] .modal-header {
            border-bottom: 1px solid rgba(255,255,255,0.04);
            background: rgba(108,60,225,0.05);
        }
        .modal-header h6 {
            font-weight: 700;
            color: var(--secondary);
        }
        [data-bs-theme="dark"] .modal-header h6 {
            color: #E8EAF6;
        }
        .modal-footer {
            border-top: 1px solid rgba(0,0,0,0.04);
            padding: 16px 24px;
        }
        [data-bs-theme="dark"] .modal-footer {
            border-top: 1px solid rgba(255,255,255,0.04);
        }
        
        .empty-state {
            text-align: center;
            padding: 60px 20px;
        }
        .empty-state .icon {
            font-size: 64px;
            opacity: 0.15;
            margin-bottom: 16px;
            display: block;
            color: var(--secondary);
        }
        .empty-state h6 {
            font-weight: 600;
            color: var(--secondary);
        }
        [data-bs-theme="dark"] .empty-state h6 {
            color: #E8EAF6;
        }
        .empty-state p {
            color: var(--gray);
            font-size: 14px;
        }
        
        .sidebar-toggle {
            display: none;
            background: none;
            border: none;
            color: var(--secondary);
            font-size: 24px;
            padding: 4px 8px;
            transition: var(--transition);
        }
        .sidebar-toggle:hover {
            color: var(--primary);
        }
        [data-bs-theme="dark"] .sidebar-toggle {
            color: #E8EAF6;
        }
        
        .sidebar-overlay {
            display: none;
            position: fixed;
            top: 0;
            left: 0;
            right: 0;
            bottom: 0;
            background: rgba(0,0,0,0.5);
            backdrop-filter: blur(4px);
            z-index: 999;
            transition: opacity 0.3s;
        }
        .sidebar-overlay.active {
            display: block;
        }
        
        @media (max-width: 991px) {
            .sidebar {
                transform: translateX(-100%);
            }
            .sidebar.open {
                transform: translateX(0);
            }
            .main-content {
                margin-left: 0;
                padding: 16px 20px;
            }
            .sidebar-toggle {
                display: block;
            }
            .top-bar .page-title h4 { font-size: 20px; }
            .stat-card .value { font-size: 22px; }
            .balance-card .amount { font-size: 28px; }
            .balance-card { padding: 20px; }
        }
        @media (max-width: 576px) {
            .main-content { padding: 12px 14px; }
            .stat-card { padding: 16px; }
            .stat-card .value { font-size: 20px; }
            .table-fynixx { font-size: 12px; }
            .table-fynixx td, .table-fynixx th { padding: 8px 10px; }
            .balance-card .amount { font-size: 24px; }
            .balance-card .currency-item .val { font-size: 16px; }
            .card-body { padding: 16px; }
            .top-bar .page-title h4 { font-size: 18px; }
            .top-bar .actions { gap: 6px; }
            .theme-toggle { padding: 6px 12px; font-size: 12px; }
        }
        
        @keyframes fadeInUp {
            from { opacity: 0; transform: translateY(20px); }
            to { opacity: 1; transform: translateY(0); }
        }
        .fade-in {
            animation: fadeInUp 0.5s ease forwards;
        }
        .fade-in-d1 { animation-delay: 0.05s; }
        .fade-in-d2 { animation-delay: 0.1s; }
        .fade-in-d3 { animation-delay: 0.15s; }
        .fade-in-d4 { animation-delay: 0.2s; }
    </style>
    {% block extra_css %}{% endblock %}
</head>
<body>
    <div class="sidebar-overlay" id="sidebarOverlay" onclick="toggleSidebar()"></div>
    
    <nav class="sidebar" id="sidebar">
        <div class="sidebar-brand">
            <img src="https://i.postimg.cc/JzCJrSb2/IMG-20260621-WA0001.jpg" alt="FYNIXX SMS Logo" class="brand-logo">
            <h3>FYNIXX<span>SMS</span></h3>
            <small>{% if session.get('is_admin') %}Administrator Panel{% else %}User Dashboard{% endif %}</small>
        </div>
        
        {% if session.get('is_admin') %}
            <div class="nav-section">Main</div>
            <a href="{{ url_for('admin_panel') }}" class="nav-link {% if request.endpoint == 'admin_panel' %}active{% endif %}">
                <i class="bi bi-speedometer2"></i> Dashboard
            </a>
            <a href="{{ url_for('admin_users') }}" class="nav-link {% if request.endpoint == 'admin_users' %}active{% endif %}">
                <i class="bi bi-people"></i> Users
                <span class="badge">{{ stats.total_users if stats else 0 }}</span>
            </a>
            <a href="{{ url_for('admin_ranges') }}" class="nav-link {% if request.endpoint == 'admin_ranges' %}active{% endif %}">
                <i class="bi bi-list-ul"></i> Ranges
                <span class="badge">{{ ranges|length if ranges else 0 }}</span>
            </a>
            <a href="{{ url_for('admin_numbers') }}" class="nav-link {% if request.endpoint == 'admin_numbers' %}active{% endif %}">
                <i class="bi bi-phone"></i> Numbers
                <span class="badge">{{ stats.total_numbers if stats else 0 }}</span>
            </a>
            <a href="{{ url_for('admin_assign') }}" class="nav-link {% if request.endpoint == 'admin_assign' %}active{% endif %}">
                <i class="bi bi-arrow-left-right"></i> Assign
            </a>
            <div class="nav-section">Finance</div>
            <a href="{{ url_for('admin_withdrawals') }}" class="nav-link {% if request.endpoint == 'admin_withdrawals' %}active{% endif %}">
                <i class="bi bi-credit-card"></i> Withdrawals
                <span class="badge">{{ pending_withdrawals if pending_withdrawals else 0 }}</span>
            </a>
            <div class="nav-section">System</div>
            <a href="{{ url_for('admin_providers') }}" class="nav-link {% if request.endpoint == 'admin_providers' %}active{% endif %}">
                <i class="bi bi-plug"></i> API Providers
            </a>
            <a href="{{ url_for('admin_logs') }}" class="nav-link {% if request.endpoint == 'admin_logs' %}active{% endif %}">
                <i class="bi bi-clipboard-data"></i> Activity Logs
            </a>
            <a href="{{ url_for('admin_settings') }}" class="nav-link {% if request.endpoint == 'admin_settings' %}active{% endif %}">
                <i class="bi bi-gear"></i> Settings
            </a>
            <div class="nav-section">Monitoring</div>
            <a href="{{ url_for('admin_live_ranges') }}" class="nav-link {% if request.endpoint == 'admin_live_ranges' %}active{% endif %}">
                <i class="bi bi-broadcast"></i> Live Ranges
                <span class="badge">Live</span>
            </a>
        {% else %}
            <div class="nav-section">Overview</div>
            <a href="{{ url_for('dashboard') }}" class="nav-link {% if request.endpoint == 'dashboard' %}active{% endif %}">
                <i class="bi bi-grid-3x3-gap-fill"></i> Dashboard
            </a>
            <a href="{{ url_for('ranges_page') }}" class="nav-link {% if request.endpoint == 'ranges_page' %}active{% endif %}">
                <i class="bi bi-list-ul"></i> Ranges
            </a>
            <div class="nav-section">Services</div>
            <a href="{{ url_for('my_numbers_page') }}" class="nav-link {% if request.endpoint in ['my_numbers_page', 'number_history'] %}active{% endif %}">
                <i class="bi bi-phone"></i> My Numbers
                <span class="badge">{{ my_numbers_count if my_numbers_count else 0 }}</span>
            </a>
            <a href="{{ url_for('messages_page') }}" class="nav-link {% if request.endpoint == 'messages_page' %}active{% endif %}">
                <i class="bi bi-envelope"></i> Messages
                <span class="badge">{{ unread_count if unread_count else 0 }}</span>
            </a>
            <a href="{{ url_for('statistics_page') }}" class="nav-link {% if request.endpoint == 'statistics_page' %}active{% endif %}">
                <i class="bi bi-bar-chart-fill"></i> Statistics
            </a>
            <div class="nav-section">Account</div>
            <a href="{{ url_for('account_page') }}" class="nav-link {% if request.endpoint == 'account_page' %}active{% endif %}">
                <i class="bi bi-wallet2"></i> Wallet
            </a>
            <a href="{{ url_for('profile_page') }}" class="nav-link {% if request.endpoint == 'profile_page' %}active{% endif %}">
                <i class="bi bi-person-circle"></i> Profile
            </a>
        {% endif %}
        
        <div class="user-info">
            <div class="d-flex align-items-center gap-3">
                <div class="avatar">{{ session.get('username', 'U')[0].upper() }}</div>
                <div class="flex-grow-1">
                    <div class="name">{{ session.get('username', 'User') }}</div>
                    <div class="role">{% if session.get('is_admin') %}Administrator{% else %}User{% endif %}</div>
                </div>
                <a href="{{ url_for('logout') }}" class="logout-btn" title="Logout">
                    <i class="bi bi-box-arrow-right"></i>
                </a>
            </div>
        </div>
    </nav>
    
    <div class="main-content">
        <div class="top-bar">
            <div class="page-title">
                <button class="sidebar-toggle" onclick="toggleSidebar()">
                    <i class="bi bi-list"></i>
                </button>
                <h4>{% block page_title %}Dashboard{% endblock %}</h4>
                <small>{% block page_subtitle %}{% endblock %}</small>
            </div>
            <div class="actions">
                <button class="theme-toggle" onclick="toggleTheme()" id="themeToggleBtn">
                    <i class="bi bi-{{ 'moon-fill' if theme == 'light' else 'sun-fill' }}"></i>
                    <span>{{ 'Dark' if theme == 'light' else 'Light' }}</span>
                </button>
                {% if session.get('is_admin') %}
                    <span class="badge-admin">
                        <i class="bi bi-shield-fill-check"></i> Admin
                    </span>
                {% endif %}
                <span class="badge bg-light text-dark" style="padding:6px 14px; border-radius:50px; font-size:12px;">
                    <i class="bi bi-clock"></i> {{ current_date }}
                </span>
            </div>
        </div>
        
        {% with messages = get_flashed_messages(with_categories=true) %}
            {% if messages %}
                {% for category, message in messages %}
                    <div class="alert alert-{{ category }} alert-dismissible fade show fade-in" role="alert">
                        <i class="bi bi-{{ 'check-circle' if category == 'success' else 'exclamation-triangle' if category == 'danger' else 'info-circle' }}"></i>
                        {{ message }}
                        <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
                    </div>
                {% endfor %}
            {% endif %}
        {% endwith %}
        
        {% block content %}{% endblock %}
    </div>

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
    <script>
        function toggleSidebar() {
            document.getElementById('sidebar').classList.toggle('open');
            document.getElementById('sidebarOverlay').classList.toggle('active');
        }
        window.addEventListener('resize', function() {
            if (window.innerWidth > 991) {
                document.getElementById('sidebar').classList.remove('open');
                document.getElementById('sidebarOverlay').classList.remove('active');
            }
        });
        
        function toggleTheme() {
            const html = document.documentElement;
            const currentTheme = html.getAttribute('data-bs-theme');
            const newTheme = currentTheme === 'dark' ? 'light' : 'dark';
            html.setAttribute('data-bs-theme', newTheme);
            localStorage.setItem('theme', newTheme);
            
            const btn = document.getElementById('themeToggleBtn');
            const icon = btn.querySelector('i');
            const text = btn.querySelector('span');
            if (newTheme === 'dark') {
                icon.className = 'bi bi-sun-fill';
                text.textContent = 'Light';
            } else {
                icon.className = 'bi bi-moon-fill';
                text.textContent = 'Dark';
            }
        }
        
        document.addEventListener('DOMContentLoaded', function() {
            const savedTheme = localStorage.getItem('theme');
            if (savedTheme) {
                document.documentElement.setAttribute('data-bs-theme', savedTheme);
                const btn = document.getElementById('themeToggleBtn');
                if (btn) {
                    const icon = btn.querySelector('i');
                    const text = btn.querySelector('span');
                    if (savedTheme === 'dark') {
                        icon.className = 'bi bi-sun-fill';
                        text.textContent = 'Light';
                    } else {
                        icon.className = 'bi bi-moon-fill';
                        text.textContent = 'Dark';
                    }
                }
            }
        });
    </script>
    {% block scripts %}{% endblock %}
</body>
</html>
'''

# ============ LOGIN TEMPLATE - بدون كلمة المرور ============

LOGIN_TEMPLATE = '''
<!DOCTYPE html>
<html lang="en" data-bs-theme="light">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
    <title>FYNIXX SMS - Login</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.10.0/font/bootstrap-icons.css" rel="stylesheet">
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800;900&display=swap" rel="stylesheet">
    <link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;500;600;700&display=swap" rel="stylesheet">
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 20px;
            background: linear-gradient(135deg, #0D0D1A 0%, #1A1A2E 40%, #2D1B4E 70%, #1A1A2E 100%);
            position: relative;
            overflow: hidden;
        }
        body::before {
            content: '';
            position: absolute;
            top: -50%;
            left: -50%;
            width: 200%;
            height: 200%;
            background: radial-gradient(ellipse at 30% 20%, rgba(108,60,225,0.08) 0%, transparent 60%),
                        radial-gradient(ellipse at 70% 80%, rgba(139,106,232,0.05) 0%, transparent 50%);
            pointer-events: none;
        }
        .login-wrapper {
            width: 100%;
            max-width: 440px;
            position: relative;
            z-index: 1;
        }
        .login-card {
            background: rgba(255,255,255,0.04);
            backdrop-filter: blur(30px);
            border: 1px solid rgba(255,255,255,0.06);
            border-radius: 28px;
            padding: 48px 40px;
            box-shadow: 0 40px 100px rgba(0,0,0,0.5);
        }
        .login-logo {
            text-align: center;
            margin-bottom: 36px;
        }
        .login-logo .logo-image-wrapper {
            width: 100px;
            height: 100px;
            border-radius: 50%;
            margin: 0 auto 16px;
            padding: 4px;
            background: linear-gradient(135deg, #6C3CE1, #8B6AE8);
            box-shadow: 0 8px 32px rgba(108,60,225,0.3);
        }
        .login-logo .login-logo-img {
            width: 100%;
            height: 100%;
            border-radius: 50%;
            object-fit: cover;
            border: 3px solid rgba(255,255,255,0.1);
        }
        .login-logo h1 {
            font-family: 'Space Grotesk', sans-serif;
            color: white;
            font-weight: 800;
            font-size: 28px;
            letter-spacing: -0.5px;
        }
        .login-logo h1 span {
            background: linear-gradient(135deg, #6C3CE1 0%, #8B6AE8 100%);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        .login-logo p {
            color: rgba(255,255,255,0.4);
            font-size: 14px;
            margin-top: 4px;
        }
        .form-control {
            background: rgba(255,255,255,0.05);
            border: 1px solid rgba(255,255,255,0.06);
            border-radius: 14px;
            padding: 14px 18px;
            color: white;
            font-size: 14px;
            transition: all 0.3s;
        }
        .form-control:focus {
            background: rgba(255,255,255,0.08);
            border-color: #6C3CE1;
            box-shadow: 0 0 0 4px rgba(108,60,225,0.12);
            color: white;
        }
        .form-control::placeholder {
            color: rgba(255,255,255,0.25);
        }
        .form-label {
            color: rgba(255,255,255,0.5);
            font-size: 11px;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.8px;
        }
        .btn-login {
            background: linear-gradient(135deg, #6C3CE1 0%, #8B6AE8 100%);
            border: none;
            border-radius: 14px;
            padding: 14px;
            font-weight: 700;
            font-size: 15px;
            color: white;
            width: 100%;
            transition: all 0.3s;
            box-shadow: 0 4px 20px rgba(108,60,225,0.3);
        }
        .btn-login:hover {
            transform: translateY(-2px);
            box-shadow: 0 8px 40px rgba(108,60,225,0.4);
            color: white;
        }
        .btn-login:active {
            transform: translateY(0);
        }
        .captcha-box {
            background: rgba(255,255,255,0.04);
            border-radius: 14px;
            padding: 14px 18px;
            display: flex;
            align-items: center;
            gap: 14px;
            border: 1px solid rgba(255,255,255,0.04);
        }
        .captcha-box .numbers {
            color: white;
            font-family: 'Space Grotesk', sans-serif;
            font-size: 22px;
            font-weight: 700;
            background: rgba(108,60,225,0.15);
            padding: 4px 16px;
            border-radius: 10px;
        }
        .captcha-box .equals {
            color: rgba(255,255,255,0.2);
            font-weight: 300;
        }
        .captcha-box input {
            background: rgba(255,255,255,0.05);
            border: 1px solid rgba(255,255,255,0.06);
            border-radius: 10px;
            color: white;
            padding: 8px 14px;
            width: 70px;
            text-align: center;
            font-size: 18px;
            font-weight: 600;
            transition: all 0.3s;
        }
        .captcha-box input:focus {
            border-color: #6C3CE1;
            outline: none;
            box-shadow: 0 0 0 4px rgba(108,60,225,0.1);
        }
        .footer-text {
            color: rgba(255,255,255,0.2);
            font-size: 12px;
            text-align: center;
            margin-top: 24px;
        }
        .footer-text a {
            color: rgba(139,106,232,0.6);
            text-decoration: none;
        }
        .footer-text a:hover {
            color: rgba(139,106,232,0.9);
            text-decoration: underline;
        }
        .alert {
            border-radius: 14px;
            border: none;
            font-size: 13px;
            background: rgba(255,255,255,0.04);
            color: white;
            padding: 12px 18px;
        }
        .alert-danger { background: rgba(255,23,68,0.12); border-left: 3px solid #FF1744; }
        .alert-success { background: rgba(0,200,83,0.12); border-left: 3px solid #00C853; }
        .alert-warning { background: rgba(255,179,0,0.12); border-left: 3px solid #FFB300; }
        .alert-info { background: rgba(33,150,243,0.12); border-left: 3px solid #2196F3; }
        .alert .btn-close {
            filter: brightness(0) invert(1);
            opacity: 0.5;
        }
        .alert .btn-close:hover {
            opacity: 1;
        }
        @media (max-width: 576px) {
            .login-card { padding: 32px 24px; }
            .login-logo h1 { font-size: 24px; }
            .login-logo .logo-image-wrapper {
                width: 80px;
                height: 80px;
            }
        }
    </style>
</head>
<body>
    <div class="login-wrapper">
        <div class="login-card">
            <div class="login-logo">
                <div class="logo-image-wrapper">
                    <img src="https://i.postimg.cc/JzCJrSb2/IMG-20260621-WA0001.jpg" alt="FYNIXX SMS Logo" class="login-logo-img">
                </div>
                <h1>FYNIXX<span>SMS</span></h1>
                <p>Welcome back! Please login to your account</p>
            </div>
            
            {% with messages = get_flashed_messages(with_categories=true) %}
                {% if messages %}
                    {% for category, message in messages %}
                        <div class="alert alert-{{ category }} alert-dismissible fade show" role="alert">
                            {{ message }}
                            <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
                        </div>
                    {% endfor %}
                {% endif %}
            {% endwith %}
            
            <form method="POST" action="{{ url_for('login') }}">
                <div class="mb-3">
                    <label class="form-label">Username</label>
                    <input type="text" name="username" class="form-control" placeholder="Enter your username" required autofocus>
                </div>
                <div class="mb-3">
                    <label class="form-label">Password</label>
                    <input type="password" name="password" class="form-control" placeholder="Enter your password" required>
                </div>
                <div class="mb-4">
                    <label class="form-label">Security Check</label>
                    <div class="captcha-box">
                        <span class="numbers">{{ num1 }} + {{ num2 }}</span>
                        <span class="equals">=</span>
                        <input type="text" name="captcha" placeholder="?" required>
                        <input type="hidden" name="captcha_result" value="{{ captcha_result }}">
                    </div>
                </div>
                <button type="submit" class="btn btn-login">
                    <i class="bi bi-box-arrow-in-right"></i> Login
                </button>
            </form>
            <div class="footer-text">
                &copy; 2026 FYNIXX SMS - All rights reserved
            </div>
        </div>
    </div>
    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>
'''

# ============ TERMS TEMPLATE ============

TERMS_TEMPLATE = '''
<!DOCTYPE html>
<html lang="en" data-bs-theme="{{ theme }}">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
    <title>FYNIXX SMS - Terms of Use</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.10.0/font/bootstrap-icons.css" rel="stylesheet">
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800;900&display=swap" rel="stylesheet">
    <link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;500;600;700&display=swap" rel="stylesheet">
    <style>
        :root {
            --primary: #6C3CE1;
            --primary-dark: #5A2FC7;
            --primary-light: #8B6AE8;
            --primary-gradient: linear-gradient(135deg, #6C3CE1 0%, #8B6AE8 100%);
            --secondary: #1A1A2E;
            --dark: #0D0D1A;
        }
        [data-bs-theme="dark"] {
            --secondary: #E8EAF6;
            --dark: #F0F2F8;
        }
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 20px;
            background: linear-gradient(135deg, #0D0D1A 0%, #1A1A2E 40%, #2D1B4E 70%, #1A1A2E 100%);
        }
        .terms-wrapper {
            width: 100%;
            max-width: 840px;
        }
        .terms-card {
            background: rgba(255,255,255,0.04);
            backdrop-filter: blur(30px);
            border: 1px solid rgba(255,255,255,0.06);
            border-radius: 28px;
            padding: 44px 40px;
            box-shadow: 0 40px 100px rgba(0,0,0,0.4);
        }
        .terms-header {
            text-align: center;
            margin-bottom: 28px;
        }
        .terms-header .icon {
            width: 64px;
            height: 64px;
            border-radius: 18px;
            background: var(--primary-gradient);
            display: flex;
            align-items: center;
            justify-content: center;
            margin: 0 auto 14px;
            font-size: 28px;
            color: white;
            box-shadow: 0 8px 32px rgba(108,60,225,0.25);
        }
        .terms-header h1 {
            font-family: 'Space Grotesk', sans-serif;
            color: white;
            font-weight: 800;
            font-size: 26px;
        }
        .terms-header h1 span {
            background: var(--primary-gradient);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        .terms-header p {
            color: rgba(255,255,255,0.4);
            font-size: 14px;
        }
        .terms-text {
            max-height: 440px;
            overflow-y: auto;
            padding-right: 12px;
            color: rgba(255,255,255,0.8);
            font-size: 14px;
            line-height: 2;
            margin-bottom: 28px;
        }
        .terms-text::-webkit-scrollbar { width: 4px; }
        .terms-text::-webkit-scrollbar-thumb { background: #6C3CE1; border-radius: 10px; }
        .terms-text::-webkit-scrollbar-track { background: rgba(255,255,255,0.03); border-radius: 10px; }
        .terms-text strong {
            color: #8B6AE8;
        }
        .terms-footer {
            display: flex;
            gap: 14px;
            justify-content: center;
            flex-wrap: wrap;
        }
        .btn-accept {
            background: var(--primary-gradient);
            border: none;
            border-radius: 14px;
            padding: 14px 44px;
            font-weight: 700;
            font-size: 14px;
            color: white;
            transition: all 0.3s;
            min-width: 180px;
            text-decoration: none;
            display: inline-block;
            text-align: center;
            cursor: pointer;
            box-shadow: 0 4px 20px rgba(108,60,225,0.3);
        }
        .btn-accept:hover {
            transform: translateY(-2px);
            box-shadow: 0 8px 40px rgba(108,60,225,0.4);
            color: white;
            text-decoration: none;
        }
        .btn-decline {
            background: rgba(255,255,255,0.04);
            border: 1px solid rgba(255,255,255,0.08);
            border-radius: 14px;
            padding: 14px 44px;
            font-weight: 600;
            font-size: 14px;
            color: rgba(255,255,255,0.5);
            transition: all 0.3s;
            min-width: 180px;
            text-decoration: none;
            text-align: center;
            display: inline-block;
        }
        .btn-decline:hover {
            background: rgba(255,255,255,0.08);
            color: white;
            text-decoration: none;
        }
        .theme-toggle {
            position: fixed;
            top: 20px;
            right: 20px;
            background: rgba(255,255,255,0.04);
            border: 1px solid rgba(255,255,255,0.06);
            border-radius: 50px;
            padding: 8px 18px;
            color: rgba(255,255,255,0.5);
            font-size: 13px;
            transition: all 0.3s;
            cursor: pointer;
            display: flex;
            align-items: center;
            gap: 8px;
            z-index: 100;
        }
        .theme-toggle:hover {
            background: rgba(255,255,255,0.08);
            color: white;
        }
        .alert {
            border-radius: 14px;
            border: none;
            font-size: 13px;
            background: rgba(255,255,255,0.04);
            color: white;
            padding: 12px 18px;
        }
        .alert-danger { background: rgba(255,23,68,0.12); border-left: 3px solid #FF1744; }
        .alert-success { background: rgba(0,200,83,0.12); border-left: 3px solid #00C853; }
        @media (max-width: 576px) {
            .terms-card { padding: 28px 20px; }
            .terms-text { max-height: 320px; font-size: 13px; }
            .terms-footer { flex-direction: column; align-items: center; }
            .btn-accept, .btn-decline { width: 100%; min-width: unset; }
            .theme-toggle { top: 12px; right: 12px; padding: 6px 14px; font-size: 12px; }
        }
    </style>
</head>
<body>
    <button class="theme-toggle" onclick="toggleTheme()">
        <i class="bi bi-{{ 'moon-fill' if theme == 'light' else 'sun-fill' }}"></i>
        <span>{{ 'Dark' if theme == 'light' else 'Light' }}</span>
    </button>
    
    <div class="terms-wrapper">
        <div class="terms-card">
            <div class="terms-header">
                <div class="icon"><i class="bi bi-shield-check"></i></div>
                <h1>FYNIXX<span>SMS</span></h1>
                <p>Terms of Use & Legal Disclaimer</p>
            </div>
            
            {% with messages = get_flashed_messages(with_categories=true) %}
                {% if messages %}
                    {% for category, message in messages %}
                        <div class="alert alert-{{ category }} alert-dismissible fade show" role="alert">
                            {{ message }}
                            <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
                        </div>
                    {% endfor %}
                {% endif %}
            {% endwith %}
            
            <div class="terms-text">
                <p><strong>Terms of Use & Legal Disclaimer – FYNIXX SMS</strong></p>
                <p>By using FYNIXX SMS, you confirm that you are at least 18 years old and accept full responsibility for all activities conducted through your account.</p>
                <p>The platform may only be used for lawful purposes. Any fraudulent, deceptive, abusive, or illegal use of the platform, numbers, messages, or services is strictly prohibited. Users are solely responsible for their actions and compliance with all applicable laws and regulations.</p>
                <p><strong>FYNIXX SMS</strong>, its owners, administrators, and operators shall not be held liable for any scams, fraud, deception, misuse of numbers, misuse of messages, or any unlawful activities carried out by users or third parties through the platform.</p>
                <p>Users are responsible for maintaining the confidentiality and security of their account credentials, including passwords. FYNIXX SMS is not responsible for any loss, damage, unauthorized access, or misuse resulting from leaked, shared, stolen, or compromised passwords or account credentials.</p>
                <p>All accounts provided by FYNIXX SMS are free of charge and are not intended for sale, resale, transfer, rental, or commercial distribution. Any attempt to sell, buy, trade, transfer, or otherwise distribute an account may result in the immediate and permanent termination of the account without prior notice.</p>
                <p><strong>FYNIXX SMS</strong> reserves the right to suspend, restrict, or permanently delete any account at its sole discretion if it is found to be involved in abuse, violations of these terms, harmful activities, or any behavior that may negatively affect the platform or its users.</p>
                <p>By accessing or using FYNIXX SMS, you acknowledge that you have read, understood, and agreed to these Terms of Use and Legal Disclaimer.</p>
            </div>
            
            <div class="terms-footer">
                <a href="{{ url_for('accept_terms') }}" class="btn-accept">
                    <i class="bi bi-check-circle"></i> I Agree
                </a>
                <a href="{{ url_for('logout') }}" class="btn-decline">
                    <i class="bi bi-x-circle"></i> Decline & Logout
                </a>
            </div>
        </div>
    </div>
    
    <script>
        function toggleTheme() {
            const html = document.documentElement;
            const currentTheme = html.getAttribute('data-bs-theme');
            const newTheme = currentTheme === 'dark' ? 'light' : 'dark';
            html.setAttribute('data-bs-theme', newTheme);
            localStorage.setItem('theme', newTheme);
            
            const btn = document.querySelector('.theme-toggle');
            const icon = btn.querySelector('i');
            const text = btn.querySelector('span');
            if (newTheme === 'dark') {
                icon.className = 'bi bi-sun-fill';
                text.textContent = 'Light';
            } else {
                icon.className = 'bi bi-moon-fill';
                text.textContent = 'Dark';
            }
        }
        
        document.addEventListener('DOMContentLoaded', function() {
            const savedTheme = localStorage.getItem('theme');
            if (savedTheme) {
                document.documentElement.setAttribute('data-bs-theme', savedTheme);
                const btn = document.querySelector('.theme-toggle');
                if (btn) {
                    const icon = btn.querySelector('i');
                    const text = btn.querySelector('span');
                    if (savedTheme === 'dark') {
                        icon.className = 'bi bi-sun-fill';
                        text.textContent = 'Light';
                    } else {
                        icon.className = 'bi bi-moon-fill';
                        text.textContent = 'Dark';
                    }
                }
            }
        });
    </script>
    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>
'''

def render_page(content_template, **kwargs):
    full_template = BASE_TEMPLATE.replace('{% block content %}{% endblock %}', content_template)
    theme = session.get('theme', 'light')
    kwargs['theme'] = theme
    return render_template_string(full_template, **kwargs)

def render_terms_page(**kwargs):
    theme = session.get('theme', 'light')
    kwargs['theme'] = theme
    return render_template_string(TERMS_TEMPLATE, **kwargs)

# ============ ROUTES ============

@app.route('/', methods=['GET', 'POST'])
def login():
    if 'user_id' in session:
        user = get_user_by_id(session['user_id'])
        if user and user['is_admin']:
            return redirect(url_for('admin_panel'))
        if user:
            try:
                if not user['terms_accepted']:
                    return redirect(url_for('terms_page'))
            except (KeyError, IndexError):
                conn = get_db()
                cursor = conn.cursor()
                cursor.execute('UPDATE users SET terms_accepted = 1 WHERE id = ?', (user['id'],))
                conn.commit()
                conn.close()
            return redirect(url_for('dashboard'))
        return redirect(url_for('logout'))
    
    num1 = secrets.randbelow(10) + 1
    num2 = secrets.randbelow(10) + 1
    captcha_result = num1 + num2
    
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        captcha = request.form.get('captcha', '').strip()
        expected = request.form.get('captcha_result', '')
        
        if not username or not password:
            flash('Username and password are required!', 'danger')
            return redirect(url_for('login'))
        
        if captcha != expected:
            flash('Invalid captcha! Please try again.', 'danger')
            return redirect(url_for('login'))
        
        user = get_user_by_username(username)
        if user and check_password_hash(user['password_hash'], password):
            if not user['is_active']:
                flash('Your account is disabled. Contact admin.', 'danger')
                return redirect(url_for('login'))
            
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['is_admin'] = user['is_admin']
            session['theme'] = request.cookies.get('theme', 'light')
            
            conn = get_db()
            cursor = conn.cursor()
            cursor.execute('UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?', (user['id'],))
            conn.commit()
            conn.close()
            
            log_activity(user['id'], 'login', 'User logged in')
            flash('Welcome back, {}!'.format(user['username']), 'success')
            
            if user['is_admin']:
                return redirect(url_for('admin_panel'))
            
            try:
                if not user['terms_accepted']:
                    return redirect(url_for('terms_page'))
            except (KeyError, IndexError):
                conn = get_db()
                cursor = conn.cursor()
                cursor.execute('UPDATE users SET terms_accepted = 1 WHERE id = ?', (user['id'],))
                conn.commit()
                conn.close()
            
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid username or password!', 'danger')
    
    return render_template_string(LOGIN_TEMPLATE, num1=num1, num2=num2, captcha_result=str(captcha_result))

@app.route('/terms', methods=['GET'])
@login_required
def terms_page():
    user = get_user_by_id(session['user_id'])
    if user:
        try:
            if user['terms_accepted']:
                if user['is_admin']:
                    return redirect(url_for('admin_panel'))
                return redirect(url_for('dashboard'))
        except (KeyError, IndexError):
            conn = get_db()
            cursor = conn.cursor()
            cursor.execute('UPDATE users SET terms_accepted = 1 WHERE id = ?', (user['id'],))
            conn.commit()
            conn.close()
            if user['is_admin']:
                return redirect(url_for('admin_panel'))
            return redirect(url_for('dashboard'))
    return render_terms_page()

@app.route('/accept-terms', methods=['GET', 'POST'])
@login_required
def accept_terms():
    user_id = session['user_id']
    
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('UPDATE users SET terms_accepted = 1 WHERE id = ?', (user_id,))
    conn.commit()
    conn.close()
    
    log_activity(user_id, 'accept_terms', 'User accepted terms of use')
    flash('You have accepted the Terms of Use. Welcome to FYNIXX SMS!', 'success')
    
    user = get_user_by_id(user_id)
    if user and user['is_admin']:
        return redirect(url_for('admin_panel'))
    return redirect(url_for('dashboard'))

@app.route('/logout')
def logout():
    if 'user_id' in session:
        log_activity(session['user_id'], 'logout', 'User logged out')
    session.clear()
    flash('Logged out successfully.', 'info')
    return redirect(url_for('login'))

# ============ USER DASHBOARD ============

DASHBOARD_CONTENT = '''
<div class="row g-4 fade-in">
    <div class="col-12">
        <div class="balance-card">
            <div class="row align-items-center">
                <div class="col-12 col-md-5">
                    <div class="label">Total Balance</div>
                    <div class="amount">${{ "%.2f"|format(total_balance) }}</div>
                </div>
                <div class="col-12 col-md-7">
                    <div class="row g-2">
                        <div class="col-4">
                            <div class="currency-item text-center">
                                <div class="curr">USD</div>
                                <div class="val">${{ "%.2f"|format(balance_usd) }}</div>
                            </div>
                        </div>
                        <div class="col-4">
                            <div class="currency-item text-center">
                                <div class="curr">EUR</div>
                                <div class="val">€{{ "%.2f"|format(balance_eur) }}</div>
                            </div>
                        </div>
                        <div class="col-4">
                            <div class="currency-item text-center">
                                <div class="curr">GBP</div>
                                <div class="val">£{{ "%.2f"|format(balance_gbp) }}</div>
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>
    
    <div class="col-6 col-md-3 fade-in-d1">
        <div class="stat-card">
            <div class="icon"><i class="bi bi-calendar-day"></i></div>
            <h5 class="value">{{ codes_today }}</h5>
            <div class="label">Today</div>
        </div>
    </div>
    <div class="col-6 col-md-3 fade-in-d2">
        <div class="stat-card">
            <div class="icon"><i class="bi bi-calendar-week"></i></div>
            <h5 class="value">{{ codes_week }}</h5>
            <div class="label">7 Days</div>
        </div>
    </div>
    <div class="col-6 col-md-3 fade-in-d3">
        <div class="stat-card">
            <div class="icon"><i class="bi bi-calendar-month"></i></div>
            <h5 class="value">{{ codes_month }}</h5>
            <div class="label">30 Days</div>
        </div>
    </div>
    <div class="col-6 col-md-3 fade-in-d4">
        <div class="stat-card">
            <div class="icon"><i class="bi bi-envelope"></i></div>
            <h5 class="value">{{ total_codes }}</h5>
            <div class="label">Total Messages</div>
        </div>
    </div>
    
    <div class="col-12 fade-in-d2">
        <div class="card">
            <div class="card-header">
                <span><i class="bi bi-graph-up"></i> SMS Activity (7 Days)</span>
            </div>
            <div class="card-body">
                <canvas id="chart7days" height="180"></canvas>
            </div>
        </div>
    </div>
    
    <div class="col-12 fade-in-d3">
        <div class="card">
            <div class="card-header">
                <span><i class="bi bi-clock-history"></i> Recent Messages</span>
                <a href="{{ url_for('messages_page') }}" class="btn btn-primary-gradient btn-sm-custom">
                    View All
                </a>
            </div>
            <div class="card-body p-0">
                <div class="table-responsive">
                    <table class="table table-fynixx mb-0">
                        <thead>
                            <tr>
                                <th>Number</th>
                                <th>Message</th>
                                <th>Time</th>
                            </tr>
                        </thead>
                        <tbody>
                            {% for msg in recent_messages %}
                            <tr>
                                <td><span class="badge bg-secondary">{{ msg.number }}</span></td>
                                <td>{{ msg.message[:30] }}{% if msg.message|length > 30 %}...{% endif %}</td>
                                <td>{{ msg.created_at[:16] if msg.created_at else '' }}</td>
                            </tr>
                            {% else %}
                            <tr><td colspan="3" class="text-center py-4 text-muted">No messages received yet</td></tr>
                            {% endfor %}
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
</div>

<script>
    const ctx = document.getElementById('chart7days').getContext('2d');
    new Chart(ctx, {
        type: 'line',
        data: {
            labels: {{ chart_labels|safe }},
            datasets: [{
                label: 'Messages',
                data: {{ chart_data|safe }},
                borderColor: '#6C3CE1',
                backgroundColor: 'rgba(108,60,225,0.06)',
                tension: 0.4,
                fill: true,
                pointRadius: 4,
                pointBackgroundColor: '#6C3CE1',
                borderWidth: 3,
                pointBorderColor: 'white',
                pointBorderWidth: 2
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { display: false }
            },
            scales: {
                y: { beginAtZero: true, ticks: { stepSize: 1, font: { size: 10 } } },
                x: { ticks: { font: { size: 9 }, maxTicksLimit: 7 } }
            }
        }
    });
</script>
'''

@app.route('/dashboard')
@login_required
def dashboard():
    if session.get('is_admin'):
        return redirect(url_for('admin_panel'))
    
    user = get_user_by_id(session['user_id'])
    if user:
        try:
            if not user['terms_accepted']:
                return redirect(url_for('terms_page'))
        except (KeyError, IndexError):
            conn = get_db()
            cursor = conn.cursor()
            cursor.execute('UPDATE users SET terms_accepted = 1 WHERE id = ?', (user['id'],))
            conn.commit()
            conn.close()
    
    user_id = session['user_id']
    user = get_user_by_id(user_id)
    
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT id FROM numbers WHERE user_id = ?', (user_id,))
    number_ids = [row['id'] for row in cursor.fetchall()]
    conn.close()
    
    today = datetime.now(timezone.utc).date()
    week_ago = today - timedelta(days=7)
    month_ago = today - timedelta(days=30)
    
    codes_today = codes_week = codes_month = total_codes = 0
    recent_messages = []
    
    if number_ids:
        conn = get_db()
        cursor = conn.cursor()
        ids_placeholder = ','.join(['?'] * len(number_ids))
        
        cursor.execute(f'''
            SELECT COUNT(*) as count FROM sms_messages 
            WHERE number_id IN ({ids_placeholder}) AND DATE(created_at) = ?
        ''', number_ids + [today.isoformat()])
        codes_today = cursor.fetchone()['count']
        
        cursor.execute(f'''
            SELECT COUNT(*) as count FROM sms_messages 
            WHERE number_id IN ({ids_placeholder}) AND created_at >= ?
        ''', number_ids + [week_ago.isoformat()])
        codes_week = cursor.fetchone()['count']
        
        cursor.execute(f'''
            SELECT COUNT(*) as count FROM sms_messages 
            WHERE number_id IN ({ids_placeholder}) AND created_at >= ?
        ''', number_ids + [month_ago.isoformat()])
        codes_month = cursor.fetchone()['count']
        
        cursor.execute(f'''
            SELECT COUNT(*) as count FROM sms_messages 
            WHERE number_id IN ({ids_placeholder})
        ''', number_ids)
        total_codes = cursor.fetchone()['count']
        
        cursor.execute(f'''
            SELECT sms_messages.*, numbers.number 
            FROM sms_messages 
            JOIN numbers ON sms_messages.number_id = numbers.id
            WHERE sms_messages.number_id IN ({ids_placeholder})
            ORDER BY sms_messages.created_at DESC LIMIT 10
        ''', number_ids)
        recent_messages = cursor.fetchall()
        conn.close()
    
    chart_labels = []
    chart_data = []
    for i in range(6, -1, -1):
        date = today - timedelta(days=i)
        count = 0
        if number_ids:
            conn = get_db()
            cursor = conn.cursor()
            cursor.execute(f'''
                SELECT COUNT(*) as count FROM sms_messages 
                WHERE number_id IN ({ids_placeholder}) AND DATE(created_at) = ?
            ''', number_ids + [date.isoformat()])
            count = cursor.fetchone()['count']
            conn.close()
        chart_labels.append(date.strftime('%Y-%m-%d'))
        chart_data.append(count)
    
    total_balance = (user['balance_usd'] or 0) + (user['balance_eur'] or 0) + (user['balance_gbp'] or 0)
    
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT COUNT(*) as count FROM numbers WHERE user_id = ?', (user_id,))
    my_numbers_count = cursor.fetchone()['count']
    cursor.execute('SELECT COUNT(*) as count FROM sms_messages WHERE number_id IN (SELECT id FROM numbers WHERE user_id = ?) AND is_read = 0', (user_id,))
    unread_count = cursor.fetchone()['count']
    conn.close()
    
    return render_page(DASHBOARD_CONTENT,
        codes_today=codes_today,
        codes_week=codes_week,
        codes_month=codes_month,
        total_codes=total_codes,
        recent_messages=recent_messages,
        chart_labels=json.dumps(chart_labels),
        chart_data=json.dumps(chart_data),
        balance_usd=user['balance_usd'] or 0,
        balance_eur=user['balance_eur'] or 0,
        balance_gbp=user['balance_gbp'] or 0,
        total_balance=total_balance,
        current_date=today.strftime('%Y-%m-%d'),
        my_numbers_count=my_numbers_count,
        unread_count=unread_count,
        page_title='Dashboard',
        page_subtitle='Welcome back, {{ session.get("username") }}!')

# ============ RANGES PAGE ============

RANGES_CONTENT = '''
<div class="row g-4">
    <div class="col-12">
        <div class="d-flex justify-content-between align-items-center">
            <span class="text-muted" style="font-size:13px;">Available ranges for SMS services</span>
            <span class="badge badge-soft-primary">{{ ranges|length }} Ranges</span>
        </div>
    </div>
    {% for range in ranges %}
    <div class="col-12 col-md-6 col-lg-4 fade-in" style="animation-delay: {{ loop.index * 0.05 }}s;">
        <div class="card h-100">
            <div class="card-body">
                <div class="d-flex justify-content-between align-items-start mb-3">
                    <div>
                        <h6 class="mb-0 fw-bold">{{ range.name }}</h6>
                        <small class="text-muted">{{ range.country or 'N/A' }}  {{ range.operator or 'N/A' }}</small>
                    </div>
                    <span class="badge badge-{{ 'success' if range.is_active else 'danger' }} badge-status">
                        {{ 'Active' if range.is_active else 'Inactive' }}
                    </span>
                </div>
                <div class="row text-center mt-2">
                    <div class="col-4 border-end">
                        <small class="text-muted d-block">Numbers</small>
                        <strong>{{ range.available_numbers }}</strong>
                    </div>
                    <div class="col-4 border-end">
                        <small class="text-muted d-block">Profit</small>
                        <strong>{{ "%.4f"|format(range.profit_per_message) }}</strong>
                    </div>
                    <div class="col-4">
                        <small class="text-muted d-block">Currency</small>
                        <strong>{{ range.currency }}</strong>
                    </div>
                </div>
            </div>
        </div>
    </div>
    {% else %}
    <div class="col-12">
        <div class="empty-state">
            <span class="icon"><i class="bi bi-inbox"></i></span>
            <h6>No ranges available</h6>
            <p class="text-muted">Check back later for new ranges</p>
        </div>
    </div>
    {% endfor %}
</div>
'''

@app.route('/ranges')
@login_required
def ranges_page():
    if session.get('is_admin'):
        return redirect(url_for('admin_panel'))
    
    user = get_user_by_id(session['user_id'])
    if user:
        try:
            if not user['terms_accepted']:
                return redirect(url_for('terms_page'))
        except (KeyError, IndexError):
            conn = get_db()
            cursor = conn.cursor()
            cursor.execute('UPDATE users SET terms_accepted = 1 WHERE id = ?', (user['id'],))
            conn.commit()
            conn.close()
    
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM ranges WHERE is_active = 1 ORDER BY name')
    ranges = cursor.fetchall()
    conn.close()
    
    user_id = session['user_id']
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT COUNT(*) as count FROM numbers WHERE user_id = ?', (user_id,))
    my_numbers_count = cursor.fetchone()['count']
    cursor.execute('SELECT COUNT(*) as count FROM sms_messages WHERE number_id IN (SELECT id FROM numbers WHERE user_id = ?) AND is_read = 0', (user_id,))
    unread_count = cursor.fetchone()['count']
    conn.close()
    
    return render_page(RANGES_CONTENT, 
        ranges=ranges,
        my_numbers_count=my_numbers_count,
        unread_count=unread_count,
        page_title='Ranges',
        page_subtitle='Browse available number ranges')

# ============ MY NUMBERS PAGE ============

MY_NUMBERS_CONTENT = '''
<div class="row g-4">
    <div class="col-12">
        <div class="card fade-in">
            <div class="card-header">
                <span><i class="bi bi-search"></i> Search & Filter Numbers</span>
            </div>
            <div class="card-body">
                <form method="GET" action="{{ url_for('my_numbers_page') }}" class="row g-2 align-items-end">
                    <div class="col-12 col-md-4">
                        <label class="form-label">Search Number</label>
                        <input type="text" name="search_number" class="form-control form-control-sm" 
                               placeholder="Enter number..." value="{{ search_number }}">
                    </div>
                    <div class="col-12 col-md-4">
                        <label class="form-label">Filter by Range</label>
                        <select name="filter_range" class="form-select form-select-sm">
                            <option value="">All Ranges</option>
                            {% for r in all_ranges %}
                            <option value="{{ r.id }}" {% if filter_range == r.id|string %}selected{% endif %}>{{ r.name }}</option>
                            {% endfor %}
                        </select>
                    </div>
                    <div class="col-12 col-md-4">
                        <button type="submit" class="btn btn-primary-gradient btn-sm-custom w-100">
                            <i class="bi bi-funnel"></i> Apply Filters
                        </button>
                    </div>
                </form>
            </div>
        </div>
    </div>
    
    <div class="col-12">
        <div class="d-flex justify-content-between align-items-center">
            <span class="text-muted" style="font-size:13px;">Numbers assigned to your account</span>
            <div>
                <span class="badge badge-soft-primary me-2">{{ numbers|length }} Numbers</span>
                <a href="{{ url_for('export_numbers_csv') }}" class="btn btn-success btn-sm-custom">
                    <i class="bi bi-download"></i> Export CSV
                </a>
            </div>
        </div>
    </div>
    
    <div class="col-12">
        <div class="card">
            <div class="card-body p-0">
                <div class="table-responsive">
                    <table class="table table-fynixx mb-0">
                        <thead>
                            <tr>
                                <th>Range</th>
                                <th>Number</th>
                                <th>Earnings</th>
                                <th>Messages</th>
                                <th>Assigned Date</th>
                                <th>Action</th>
                            </tr>
                        </thead>
                        <tbody>
                            {% for num in numbers %}
                            <tr>
                                <td>
                                    <span class="badge badge-soft-primary">{{ num.range_name }}</span>
                                    <br><small class="text-muted">{{ num.country }}</small>
                                </td>
                                <td><span class="badge bg-secondary" style="font-size:13px;">{{ num.number }}</span></td>
                                <td class="fw-bold text-success">${{ "%.2f"|format(num.earnings or 0) }}</td>
                                <td>{{ num.message_count or 0 }}</td>
                                <td><small>{{ num.assigned_at[:10] if num.assigned_at else '-' }}</small></td>
                                <td>
                                    <a href="{{ url_for('number_history', num_id=num.id) }}" class="btn btn-primary-gradient btn-sm-custom">
                                        View
                                    </a>
                                </td>
                            </tr>
                            {% else %}
                            <tr><td colspan="6" class="text-center py-4 text-muted">No numbers found matching your criteria</td></tr>
                            {% endfor %}
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
</div>
'''

@app.route('/my-numbers')
@login_required
def my_numbers_page():
    if session.get('is_admin'):
        return redirect(url_for('admin_panel'))
    
    user = get_user_by_id(session['user_id'])
    if user:
        try:
            if not user['terms_accepted']:
                return redirect(url_for('terms_page'))
        except (KeyError, IndexError):
            conn = get_db()
            cursor = conn.cursor()
            cursor.execute('UPDATE users SET terms_accepted = 1 WHERE id = ?', (user['id'],))
            conn.commit()
            conn.close()
    
    user_id = session['user_id']
    
    search_number = request.args.get('search_number', '').strip()
    filter_range = request.args.get('filter_range', '').strip()
    
    conn = get_db()
    cursor = conn.cursor()
    
    query = '''
        SELECT numbers.*, ranges.name as range_name, ranges.country, ranges.operator,
        (SELECT COUNT(*) FROM sms_messages WHERE sms_messages.number_id = numbers.id) as message_count
        FROM numbers 
        JOIN ranges ON numbers.range_id = ranges.id
        WHERE numbers.user_id = ?
    '''
    params = [user_id]
    
    if search_number:
        query += ' AND numbers.number LIKE ?'
        params.append(f'%{search_number}%')
    
    if filter_range:
        query += ' AND numbers.range_id = ?'
        params.append(filter_range)
    
    query += ' ORDER BY numbers.created_at DESC'
    
    cursor.execute(query, params)
    numbers = cursor.fetchall()
    
    cursor.execute('SELECT id, name FROM ranges ORDER BY name')
    all_ranges = cursor.fetchall()
    
    cursor.execute('SELECT COUNT(*) as count FROM numbers WHERE user_id = ?', (user_id,))
    my_numbers_count = cursor.fetchone()['count']
    cursor.execute('SELECT COUNT(*) as count FROM sms_messages WHERE number_id IN (SELECT id FROM numbers WHERE user_id = ?) AND is_read = 0', (user_id,))
    unread_count = cursor.fetchone()['count']
    conn.close()
    
    return render_page(MY_NUMBERS_CONTENT, 
        numbers=numbers,
        all_ranges=all_ranges,
        search_number=search_number,
        filter_range=filter_range,
        my_numbers_count=my_numbers_count,
        unread_count=unread_count,
        page_title='My Numbers',
        page_subtitle='Manage your assigned numbers')

@app.route('/export-numbers-csv')
@login_required
def export_numbers_csv():
    if session.get('is_admin'):
        return redirect(url_for('admin_panel'))
    
    user = get_user_by_id(session['user_id'])
    if user:
        try:
            if not user['terms_accepted']:
                return redirect(url_for('terms_page'))
        except (KeyError, IndexError):
            conn = get_db()
            cursor = conn.cursor()
            cursor.execute('UPDATE users SET terms_accepted = 1 WHERE id = ?', (user['id'],))
            conn.commit()
            conn.close()
    
    user_id = session['user_id']
    search_number = request.args.get('search_number', '').strip()
    filter_range = request.args.get('filter_range', '').strip()
    
    conn = get_db()
    cursor = conn.cursor()
    
    query = '''
        SELECT numbers.*, ranges.name as range_name, ranges.country, ranges.operator,
        (SELECT COUNT(*) FROM sms_messages WHERE sms_messages.number_id = numbers.id) as message_count
        FROM numbers 
        JOIN ranges ON numbers.range_id = ranges.id
        WHERE numbers.user_id = ?
    '''
    params = [user_id]
    
    if search_number:
        query += ' AND numbers.number LIKE ?'
        params.append(f'%{search_number}%')
    
    if filter_range:
        query += ' AND numbers.range_id = ?'
        params.append(filter_range)
    
    query += ' ORDER BY numbers.created_at DESC'
    
    cursor.execute(query, params)
    numbers = cursor.fetchall()
    conn.close()
    
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['Number', 'Range', 'Country', 'Operator', 'Earnings (USD)', 'Messages Count', 'Assigned Date', 'Status'])
    
    for num in numbers:
        writer.writerow([
            num['number'],
            num['range_name'],
            num['country'] or 'N/A',
            num['operator'] or 'N/A',
            f"{num['earnings'] or 0:.2f}",
            num['message_count'] or 0,
            num['assigned_at'][:10] if num['assigned_at'] else 'N/A',
            'Active' if num['is_active'] else 'Inactive'
        ])
    
    output.seek(0)
    return send_file(
        io.BytesIO(output.getvalue().encode('utf-8')),
        mimetype='text/csv',
        as_attachment=True,
        download_name=f'my_numbers_{datetime.now().strftime("%Y%m%d")}.csv'
    )

@app.route('/number-history/<int:num_id>')
@login_required
def number_history(num_id):
    if session.get('is_admin'):
        return redirect(url_for('admin_panel'))
    
    user_id = session['user_id']
    conn = get_db()
    cursor = conn.cursor()
    
    cursor.execute('''
        SELECT numbers.*, ranges.name as range_name 
        FROM numbers 
        JOIN ranges ON numbers.range_id = ranges.id
        WHERE numbers.id = ? AND numbers.user_id = ?
    ''', (num_id, user_id))
    number = cursor.fetchone()
    
    if not number:
        flash('Access denied or number not found.', 'danger')
        return redirect(url_for('my_numbers_page'))
    
    cursor.execute('''
        SELECT sms_messages.*, numbers.number 
        FROM sms_messages 
        JOIN numbers ON sms_messages.number_id = numbers.id
        WHERE sms_messages.number_id = ?
        ORDER BY sms_messages.created_at DESC
    ''', (num_id,))
    messages = cursor.fetchall()
    
    cursor.execute('UPDATE sms_messages SET is_read = 1 WHERE number_id = ?', (num_id,))
    conn.commit()
    
    cursor.execute('SELECT COUNT(*) as count FROM numbers WHERE user_id = ?', (user_id,))
    my_numbers_count = cursor.fetchone()['count']
    cursor.execute('SELECT COUNT(*) as count FROM sms_messages WHERE number_id IN (SELECT id FROM numbers WHERE user_id = ?) AND is_read = 0', (user_id,))
    unread_count = cursor.fetchone()['count']
    conn.close()
    
    return render_page('''
    <div class="row g-4">
        <div class="col-12">
            <div class="card">
                <div class="card-header">
                    <span><i class="bi bi-chat-dots"></i> Messages for <strong>{{ number.number }}</strong></span>
                    <a href="{{ url_for('my_numbers_page') }}" class="btn btn-outline-gradient btn-sm-custom">Back</a>
                </div>
                <div class="card-body p-0">
                    <div class="table-responsive">
                        <table class="table table-fynixx mb-0">
                            <thead>
                                <tr>
                                    <th>Date</th>
                                    <th>Sender</th>
                                    <th>Message</th>
                                    <th>Earnings</th>
                                </tr>
                            </thead>
                            <tbody>
                                {% for msg in messages %}
                                <tr>
                                    <td>{{ msg.created_at[:16] if msg.created_at else '' }}</td>
                                    <td>{{ msg.sender or 'Unknown' }}</td>
                                    <td>{{ msg.message }}</td>
                                    <td class="text-success">${{ "%.2f"|format(msg.earnings) }}</td>
                                </tr>
                                {% else %}
                                <tr><td colspan="4" class="text-center py-4 text-muted">No messages for this number</td></tr>
                                {% endfor %}
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        </div>
    </div>
    ''', 
        number=number,
        messages=messages,
        my_numbers_count=my_numbers_count,
        unread_count=unread_count,
        page_title='Number History',
        page_subtitle='Messages for {{ number.number }}')

# ============ MESSAGES PAGE ============

MESSAGES_CONTENT = '''
<div class="row g-4">
    <div class="col-12">
        <div class="card fade-in">
            <div class="card-header">
                <span><i class="bi bi-search"></i> Search Messages</span>
            </div>
            <div class="card-body">
                <form method="GET" action="{{ url_for('messages_page') }}" class="row g-2 align-items-end">
                    <div class="col-12 col-md-4">
                        <label class="form-label">Search by Message</label>
                        <input type="text" name="search_text" class="form-control form-control-sm" 
                               placeholder="Search in messages..." value="{{ search_text }}">
                    </div>
                    <div class="col-12 col-md-4">
                        <label class="form-label">Filter by Number</label>
                        <input type="text" name="search_number" class="form-control form-control-sm" 
                               placeholder="Enter number..." value="{{ search_number }}">
                    </div>
                    <div class="col-12 col-md-4">
                        <button type="submit" class="btn btn-primary-gradient btn-sm-custom w-100">
                            <i class="bi bi-search"></i> Search Messages
                        </button>
                    </div>
                </form>
            </div>
        </div>
    </div>
    
    <div class="col-12">
        <div class="d-flex justify-content-between align-items-center">
            <span class="text-muted" style="font-size:13px;">All received SMS messages</span>
            <div>
                <span class="badge badge-soft-primary me-2">{{ messages|length }} Messages</span>
                <a href="{{ url_for('export_csv') }}" class="btn btn-success btn-sm-custom">
                    <i class="bi bi-download"></i> Export CSV
                </a>
            </div>
        </div>
    </div>
    
    <div class="col-12">
        <div class="card">
            <div class="card-body p-0">
                <div class="table-responsive">
                    <table class="table table-fynixx mb-0">
                        <thead>
                            <tr>
                                <th>Date</th>
                                <th>Range</th>
                                <th>Number</th>
                                <th>Sender</th>
                                <th>Message</th>
                                <th>Earnings</th>
                                <th>Status</th>
                            </tr>
                        </thead>
                        <tbody>
                            {% for msg in messages %}
                            <tr>
                                <td>{{ msg.created_at[:16] if msg.created_at else '' }}</td>
                                <td>{{ msg.range_name }}</td>
                                <td><span class="badge bg-secondary">{{ msg.number }}</span></td>
                                <td>{{ msg.sender or 'Unknown' }}</td>
                                <td>{{ msg.message[:50] }}{% if msg.message|length > 50 %}...{% endif %}</td>
                                <td class="text-success">${{ "%.2f"|format(msg.earnings) }}</td>
                                <td>
                                    <span class="badge badge-{{ 'soft-success' if msg.is_read else 'soft-warning' }} badge-status">
                                        {{ 'Read' if msg.is_read else 'Unread' }}
                                    </span>
                                </td>
                            </tr>
                            {% else %}
                            <tr><td colspan="7" class="text-center py-4 text-muted">No messages found matching your criteria</td></tr>
                            {% endfor %}
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
</div>
'''

@app.route('/messages')
@login_required
def messages_page():
    if session.get('is_admin'):
        return redirect(url_for('admin_panel'))
    
    user = get_user_by_id(session['user_id'])
    if user:
        try:
            if not user['terms_accepted']:
                return redirect(url_for('terms_page'))
        except (KeyError, IndexError):
            conn = get_db()
            cursor = conn.cursor()
            cursor.execute('UPDATE users SET terms_accepted = 1 WHERE id = ?', (user['id'],))
            conn.commit()
            conn.close()
    
    user_id = session['user_id']
    search_text = request.args.get('search_text', '').strip()
    search_number = request.args.get('search_number', '').strip()
    
    conn = get_db()
    cursor = conn.cursor()
    
    query = '''
        SELECT sms_messages.*, numbers.number, ranges.name as range_name
        FROM sms_messages 
        JOIN numbers ON sms_messages.number_id = numbers.id
        JOIN ranges ON numbers.range_id = ranges.id
        WHERE numbers.user_id = ?
    '''
    params = [user_id]
    
    if search_text:
        query += ' AND sms_messages.message LIKE ?'
        params.append(f'%{search_text}%')
    
    if search_number:
        query += ' AND numbers.number LIKE ?'
        params.append(f'%{search_number}%')
    
    query += ' ORDER BY sms_messages.created_at DESC LIMIT 200'
    
    cursor.execute(query, params)
    messages = cursor.fetchall()
    
    cursor.execute('SELECT COUNT(*) as count FROM numbers WHERE user_id = ?', (user_id,))
    my_numbers_count = cursor.fetchone()['count']
    cursor.execute('SELECT COUNT(*) as count FROM sms_messages WHERE number_id IN (SELECT id FROM numbers WHERE user_id = ?) AND is_read = 0', (user_id,))
    unread_count = cursor.fetchone()['count']
    conn.close()
    
    return render_page(MESSAGES_CONTENT,
        messages=messages,
        search_text=search_text,
        search_number=search_number,
        my_numbers_count=my_numbers_count,
        unread_count=unread_count,
        page_title='Messages',
        page_subtitle='All received SMS messages')

# ============ STATISTICS PAGE ============

STATISTICS_CONTENT = '''
<div class="row g-4">
    <div class="col-12 fade-in">
        <div class="card">
            <div class="card-body">
                <form method="GET" class="row g-2 align-items-end">
                    <div class="col-12 col-md-3">
                        <label class="form-label">Date</label>
                        <input type="date" name="date" class="form-control form-control-sm" value="{{ filter_date }}">
                    </div>
                    <div class="col-12 col-md-3">
                        <label class="form-label">Range</label>
                        <input type="text" name="range" class="form-control form-control-sm" placeholder="Filter by range" value="{{ filter_range }}">
                    </div>
                    <div class="col-12 col-md-3">
                        <label class="form-label">Number</label>
                        <input type="text" name="number" class="form-control form-control-sm" placeholder="Filter by number" value="{{ filter_number }}">
                    </div>
                    <div class="col-12 col-md-3">
                        <button type="submit" class="btn btn-primary-gradient btn-sm-custom w-100">
                            <i class="bi bi-funnel"></i> Apply Filters
                        </button>
                    </div>
                </form>
            </div>
        </div>
    </div>
    
    <div class="col-4 col-md-4 fade-in-d1">
        <div class="stat-card">
            <div class="icon"><i class="bi bi-calendar-day"></i></div>
            <div class="label">Today</div>
            <h5 class="value">{{ stats_today }}</h5>
        </div>
    </div>
    <div class="col-4 col-md-4 fade-in-d2">
        <div class="stat-card">
            <div class="icon"><i class="bi bi-calendar-week"></i></div>
            <div class="label">This Week</div>
            <h5 class="value">{{ stats_week }}</h5>
        </div>
    </div>
    <div class="col-4 col-md-4 fade-in-d3">
        <div class="stat-card">
            <div class="icon"><i class="bi bi-calendar-month"></i></div>
            <div class="label">This Month</div>
            <h5 class="value">{{ stats_month }}</h5>
        </div>
    </div>
    
    <div class="col-12 fade-in-d2">
        <div class="card">
            <div class="card-header"><i class="bi bi-graph-up-arrow"></i> Message Trends</div>
            <div class="card-body">
                <canvas id="statsChart" height="180"></canvas>
            </div>
        </div>
    </div>
    
    <div class="col-12 fade-in-d3">
        <div class="card">
            <div class="card-header d-flex justify-content-between align-items-center">
                <span><i class="bi bi-table"></i> Message Log</span>
                <a href="{{ url_for('export_csv') }}" class="btn btn-success btn-sm-custom">
                    <i class="bi bi-download"></i> Export CSV
                </a>
            </div>
            <div class="card-body p-0">
                <div class="table-responsive">
                    <table class="table table-fynixx mb-0">
                        <thead>
                            <tr>
                                <th>Date</th>
                                <th>Range</th>
                                <th>Number</th>
                                <th>Message</th>
                                <th>Earnings</th>
                            </tr>
                        </thead>
                        <tbody>
                            {% for msg in messages %}
                            <tr>
                                <td>{{ msg.created_at[:16] if msg.created_at else '' }}</td>
                                <td>{{ msg.range_name }}</td>
                                <td><span class="badge bg-secondary">{{ msg.number }}</span></td>
                                <td>{{ msg.message[:20] }}{% if msg.message|length > 20 %}...{% endif %}</td>
                                <td>${{ "%.2f"|format(msg.earnings) }}</td>
                            </tr>
                            {% else %}
                            <tr><td colspan="5" class="text-center py-4 text-muted">No messages found</td></tr>
                            {% endfor %}
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
</div>

<script>
    const ctx = document.getElementById('statsChart').getContext('2d');
    new Chart(ctx, {
        type: 'bar',
        data: {
            labels: {{ chart_labels|safe }},
            datasets: [{
                label: 'Messages',
                data: {{ chart_data|safe }},
                backgroundColor: 'rgba(108,60,225,0.5)',
                borderColor: '#6C3CE1',
                borderWidth: 2,
                borderRadius: 8
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { display: false }
            },
            scales: {
                y: { beginAtZero: true, ticks: { stepSize: 1, font: { size: 10 } } },
                x: { ticks: { font: { size: 9 }, maxTicksLimit: 15 } }
            }
        }
    });
</script>
'''

@app.route('/statistics')
@login_required
def statistics_page():
    if session.get('is_admin'):
        return redirect(url_for('admin_panel'))
    
    user = get_user_by_id(session['user_id'])
    if user:
        try:
            if not user['terms_accepted']:
                return redirect(url_for('terms_page'))
        except (KeyError, IndexError):
            conn = get_db()
            cursor = conn.cursor()
            cursor.execute('UPDATE users SET terms_accepted = 1 WHERE id = ?', (user['id'],))
            conn.commit()
            conn.close()
    
    user_id = session['user_id']
    filter_date = request.args.get('date', '')
    filter_range = request.args.get('range', '')
    filter_number = request.args.get('number', '')
    
    conn = get_db()
    cursor = conn.cursor()
    
    cursor.execute('SELECT id FROM numbers WHERE user_id = ?', (user_id,))
    number_ids = [row['id'] for row in cursor.fetchall()]
    
    messages = []
    chart_labels = []
    chart_data = []
    stats_today = stats_week = stats_month = 0
    
    today = datetime.now(timezone.utc).date()
    week_ago = today - timedelta(days=7)
    month_ago = today - timedelta(days=30)
    
    if number_ids:
        ids_placeholder = ','.join(['?'] * len(number_ids))
        query = f'''
            SELECT sms_messages.*, numbers.number, ranges.name as range_name
            FROM sms_messages 
            JOIN numbers ON sms_messages.number_id = numbers.id
            JOIN ranges ON numbers.range_id = ranges.id
            WHERE sms_messages.number_id IN ({ids_placeholder})
        '''
        params = number_ids.copy()
        
        if filter_date:
            query += ' AND DATE(sms_messages.created_at) = ?'
            params.append(filter_date)
        if filter_range:
            query += ' AND ranges.name LIKE ?'
            params.append(f'%{filter_range}%')
        if filter_number:
            query += ' AND numbers.number LIKE ?'
            params.append(f'%{filter_number}%')
        
        query += ' ORDER BY sms_messages.created_at DESC LIMIT 100'
        cursor.execute(query, params)
        messages = cursor.fetchall()
        
        cursor.execute(f'''
            SELECT COUNT(*) as count FROM sms_messages 
            WHERE number_id IN ({ids_placeholder}) AND DATE(created_at) = ?
        ''', number_ids + [today.isoformat()])
        stats_today = cursor.fetchone()['count']
        
        cursor.execute(f'''
            SELECT COUNT(*) as count FROM sms_messages 
            WHERE number_id IN ({ids_placeholder}) AND created_at >= ?
        ''', number_ids + [week_ago.isoformat()])
        stats_week = cursor.fetchone()['count']
        
        cursor.execute(f'''
            SELECT COUNT(*) as count FROM sms_messages 
            WHERE number_id IN ({ids_placeholder}) AND created_at >= ?
        ''', number_ids + [month_ago.isoformat()])
        stats_month = cursor.fetchone()['count']
        
        cursor.execute(f'''
            SELECT DATE(created_at) as date, COUNT(*) as count 
            FROM sms_messages 
            WHERE number_id IN ({ids_placeholder})
            GROUP BY DATE(created_at)
            ORDER BY DATE(created_at) DESC LIMIT 30
        ''', number_ids)
        date_groups = cursor.fetchall()
        
        for d in reversed(date_groups):
            chart_labels.append(d['date'])
            chart_data.append(d['count'])
    
    cursor.execute('SELECT COUNT(*) as count FROM numbers WHERE user_id = ?', (user_id,))
    my_numbers_count = cursor.fetchone()['count']
    cursor.execute('SELECT COUNT(*) as count FROM sms_messages WHERE number_id IN (SELECT id FROM numbers WHERE user_id = ?) AND is_read = 0', (user_id,))
    unread_count = cursor.fetchone()['count']
    conn.close()
    
    return render_page(STATISTICS_CONTENT,
        messages=messages,
        stats_today=stats_today,
        stats_week=stats_week,
        stats_month=stats_month,
        filter_date=filter_date,
        filter_range=filter_range,
        filter_number=filter_number,
        chart_labels=json.dumps(chart_labels),
        chart_data=json.dumps(chart_data),
        my_numbers_count=my_numbers_count,
        unread_count=unread_count,
        page_title='Statistics',
        page_subtitle='Detailed analytics and reports')

# ============ ACCOUNT/WALLET PAGE ============

WALLET_CONTENT = '''
<div class="row g-4">
    <div class="col-12 fade-in">
        <div class="balance-card">
            <div class="row align-items-center">
                <div class="col-12 col-md-5">
                    <div class="label">Total Balance</div>
                    <div class="amount">${{ "%.2f"|format(total_balance) }}</div>
                </div>
                <div class="col-12 col-md-7">
                    <div class="row g-2">
                        <div class="col-4">
                            <div class="currency-item text-center">
                                <div class="curr">USD</div>
                                <div class="val">${{ "%.2f"|format(balance_usd) }}</div>
                            </div>
                        </div>
                        <div class="col-4">
                            <div class="currency-item text-center">
                                <div class="curr">EUR</div>
                                <div class="val">€{{ "%.2f"|format(balance_eur) }}</div>
                            </div>
                        </div>
                        <div class="col-4">
                            <div class="currency-item text-center">
                                <div class="curr">GBP</div>
                                <div class="val">£{{ "%.2f"|format(balance_gbp) }}</div>
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </div>
    
    <div class="col-6 col-md-6 fade-in-d1">
        <div class="stat-card">
            <div class="icon"><i class="bi bi-envelope"></i></div>
            <div class="label">Total Messages</div>
            <h5 class="value">{{ total_messages }}</h5>
        </div>
    </div>
    <div class="col-6 col-md-6 fade-in-d2">
        <div class="stat-card">
            <div class="icon"><i class="bi bi-coin"></i></div>
            <div class="label">Total Earnings</div>
            <h5 class="value text-success">${{ "%.2f"|format(total_earnings) }}</h5>
        </div>
    </div>
    
    <div class="col-12 fade-in-d3">
        <div class="card">
            <div class="card-header d-flex justify-content-between align-items-center">
                <span><i class="bi bi-clock-history"></i> Transactions</span>
            </div>
            <div class="card-body p-0">
                <div class="table-responsive">
                    <table class="table table-fynixx mb-0">
                        <thead>
                            <tr>
                                <th>Date</th>
                                <th>Type</th>
                                <th>Amount</th>
                                <th>Description</th>
                            </tr>
                        </thead>
                        <tbody>
                            {% for txn in transactions %}
                            <tr>
                                <td>{{ txn.created_at[:10] if txn.created_at else '' }}</td>
                                <td>
                                    <span class="badge badge-{{ 'soft-success' if txn.type == 'credit' else 'soft-warning' if txn.type == 'debit' else 'soft-info' }} badge-status">
                                        {{ txn.type }}
                                    </span>
                                </td>
                                <td class="{{ 'text-success' if txn.type == 'credit' else 'text-danger' }}">
                                    {{ '+' if txn.type == 'credit' else '-' }}{{ "%.2f"|format(txn.amount) }} {{ txn.currency }}
                                </td>
                                <td>{{ txn.description or '-' }}</td>
                            </tr>
                            {% else %}
                            <tr><td colspan="4" class="text-center py-4 text-muted">No transactions</td></tr>
                            {% endfor %}
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
    
    <div class="col-12 fade-in-d4">
        <div class="card">
            <div class="card-header d-flex justify-content-between align-items-center">
                <span><i class="bi bi-credit-card"></i> Withdrawals</span>
                <button class="btn btn-primary-gradient btn-sm-custom" data-bs-toggle="modal" data-bs-target="#withdrawModal">
                    <i class="bi bi-plus"></i> Request Withdrawal
                </button>
            </div>
            <div class="card-body p-0">
                <div class="table-responsive">
                    <table class="table table-fynixx mb-0">
                        <thead>
                            <tr>
                                <th>Date</th>
                                <th>Amount</th>
                                <th>Method</th>
                                <th>Status</th>
                            </tr>
                        </thead>
                        <tbody>
                            {% for wd in withdrawals %}
                            <tr>
                                <td>{{ wd.created_at[:10] if wd.created_at else '' }}</td>
                                <td>{{ "%.2f"|format(wd.amount) }} {{ wd.currency }}</td>
                                <td>{{ wd.payment_method or 'N/A' }}</td>
                                <td>
                                    <span class="badge badge-{{ 'soft-warning' if wd.status == 'pending' else 'soft-success' if wd.status == 'approved' else 'soft-danger' }} badge-status">
                                        {{ wd.status }}
                                    </span>
                                </td>
                            </tr>
                            {% else %}
                            <tr><td colspan="4" class="text-center py-4 text-muted">No withdrawal requests</td></tr>
                            {% endfor %}
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
</div>

<!-- Withdraw Modal -->
<div class="modal fade" id="withdrawModal" tabindex="-1">
    <div class="modal-dialog">
        <div class="modal-content">
            <div class="modal-header">
                <h6><i class="bi bi-credit-card"></i> Request Withdrawal</h6>
                <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
            </div>
            <form method="POST" action="{{ url_for('request_withdrawal') }}">
                <div class="modal-body">
                    <div class="mb-3">
                        <label class="form-label">Amount</label>
                        <input type="number" name="amount" class="form-control" step="0.01" min="1" placeholder="Enter amount" required>
                    </div>
                    <div class="mb-3">
                        <label class="form-label">Currency</label>
                        <select name="currency" class="form-select">
                            <option value="USD">USD</option>
                            <option value="EUR">EUR</option>
                            <option value="GBP">GBP</option>
                        </select>
                    </div>
                    <div class="mb-3">
                        <label class="form-label">Payment Method</label>
                        <select name="payment_method" class="form-select" required>
                            <option value="Bank Transfer">Bank Transfer</option>
                            <option value="PayPal">PayPal</option>
                            <option value="USDT">USDT</option>
                            <option value="Other">Other</option>
                        </select>
                    </div>
                    <div class="mb-3">
                        <label class="form-label">Account Details</label>
                        <textarea name="account_details" class="form-control" rows="2" placeholder="Enter your account details" required></textarea>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-outline-gradient btn-sm-custom" data-bs-dismiss="modal">Cancel</button>
                    <button type="submit" class="btn btn-primary-gradient btn-sm-custom">Submit Request</button>
                </div>
            </form>
        </div>
    </div>
</div>
'''

@app.route('/account')
@login_required
def account_page():
    if session.get('is_admin'):
        return redirect(url_for('admin_panel'))
    
    user = get_user_by_id(session['user_id'])
    if user:
        try:
            if not user['terms_accepted']:
                return redirect(url_for('terms_page'))
        except (KeyError, IndexError):
            conn = get_db()
            cursor = conn.cursor()
            cursor.execute('UPDATE users SET terms_accepted = 1 WHERE id = ?', (user['id'],))
            conn.commit()
            conn.close()
    
    user_id = session['user_id']
    user = get_user_by_id(user_id)
    
    conn = get_db()
    cursor = conn.cursor()
    
    cursor.execute('''
        SELECT * FROM transactions 
        WHERE user_id = ? 
        ORDER BY created_at DESC LIMIT 50
    ''', (user_id,))
    transactions = cursor.fetchall()
    
    cursor.execute('''
        SELECT * FROM withdrawals 
        WHERE user_id = ? 
        ORDER BY created_at DESC
    ''', (user_id,))
    withdrawals = cursor.fetchall()
    
    cursor.execute('SELECT COUNT(*) as count FROM sms_messages WHERE number_id IN (SELECT id FROM numbers WHERE user_id = ?)', (user_id,))
    total_messages = cursor.fetchone()['count']
    
    cursor.execute('SELECT COUNT(*) as count FROM numbers WHERE user_id = ?', (user_id,))
    my_numbers_count = cursor.fetchone()['count']
    cursor.execute('SELECT COUNT(*) as count FROM sms_messages WHERE number_id IN (SELECT id FROM numbers WHERE user_id = ?) AND is_read = 0', (user_id,))
    unread_count = cursor.fetchone()['count']
    conn.close()
    
    total_balance = (user['balance_usd'] or 0) + (user['balance_eur'] or 0) + (user['balance_gbp'] or 0)
    
    return render_page(WALLET_CONTENT,
        transactions=transactions,
        withdrawals=withdrawals,
        balance_usd=user['balance_usd'] or 0,
        balance_eur=user['balance_eur'] or 0,
        balance_gbp=user['balance_gbp'] or 0,
        total_balance=total_balance,
        total_messages=total_messages,
        total_earnings=user['total_earnings'] or 0,
        my_numbers_count=my_numbers_count,
        unread_count=unread_count,
        page_title='Wallet',
        page_subtitle='Manage your balance and transactions')

@app.route('/request-withdrawal', methods=['POST'])
@login_required
def request_withdrawal():
    user_id = session['user_id']
    amount = float(request.form.get('amount', 0))
    currency = request.form.get('currency', 'USD')
    payment_method = request.form.get('payment_method')
    account_details = request.form.get('account_details')
    
    if amount <= 0:
        flash('Invalid amount!', 'danger')
        return redirect(url_for('account_page'))
    
    user = get_user_by_id(user_id)
    balance = user[f'balance_{currency.lower()}'] or 0
    
    if amount > balance:
        flash(f'Insufficient {currency} balance!', 'danger')
        return redirect(url_for('account_page'))
    
    conn = get_db()
    cursor = conn.cursor()
    
    cursor.execute('''
        INSERT INTO withdrawals (user_id, amount, currency, payment_method, account_details, status)
        VALUES (?, ?, ?, ?, ?, 'pending')
    ''', (user_id, amount, currency, payment_method, account_details))
    
    cursor.execute(f'UPDATE users SET balance_{currency.lower()} = balance_{currency.lower()} - ? WHERE id = ?', (amount, user_id))
    
    cursor.execute('''
        INSERT INTO transactions (user_id, amount, currency, type, description)
        VALUES (?, ?, ?, 'debit', ?)
    ''', (user_id, amount, currency, f'Withdrawal request - {payment_method}'))
    
    conn.commit()
    conn.close()
    
    log_activity(user_id, 'withdrawal_request', f'Requested {amount} {currency} withdrawal')
    flash('✅ Withdrawal request submitted successfully. Please contact support for follow-up.', 'success')
    return redirect(url_for('account_page'))

# ============ PROFILE PAGE ============

PROFILE_CONTENT = '''
<div class="row g-4">
    <div class="col-12">
        <div class="card fade-in">
            <div class="card-header"><i class="bi bi-person-circle"></i> Profile Settings</div>
            <div class="card-body">
                <form method="POST" action="{{ url_for('update_profile') }}">
                    <div class="row g-3">
                        <div class="col-md-6">
                            <label class="form-label">Username</label>
                            <input type="text" name="username" class="form-control" value="{{ user.username }}" required>
                        </div>
                        <div class="col-md-6">
                            <label class="form-label">Full Name</label>
                            <input type="text" name="full_name" class="form-control" value="{{ user.full_name or '' }}">
                        </div>
                        <div class="col-md-6">
                            <label class="form-label">Email</label>
                            <input type="email" name="email" class="form-control" value="{{ user.email or '' }}">
                        </div>
                        <div class="col-md-6">
                            <label class="form-label">Phone</label>
                            <input type="text" name="phone" class="form-control" value="{{ user.phone or '' }}">
                        </div>
                        <div class="col-12">
                            <hr class="my-2">
                            <h6 class="fw-bold"><i class="bi bi-key"></i> Change Password</h6>
                            <div class="row g-2">
                                <div class="col-md-6">
                                    <label class="form-label">New Password</label>
                                    <input type="password" name="new_password" class="form-control" placeholder="Leave blank to keep current">
                                </div>
                                <div class="col-md-6">
                                    <label class="form-label">Confirm Password</label>
                                    <input type="password" name="confirm_password" class="form-control" placeholder="Confirm new password">
                                </div>
                            </div>
                        </div>
                        <div class="col-12">
                            <button type="submit" class="btn btn-primary-gradient">
                                <i class="bi bi-save"></i> Save Changes
                            </button>
                        </div>
                    </div>
                </form>
            </div>
        </div>
    </div>
    
    <div class="col-12 fade-in-d2">
        <div class="card">
            <div class="card-header"><i class="bi bi-shield-check"></i> Account Info</div>
            <div class="card-body">
                <div class="row">
                    <div class="col-md-6">
                        <small class="text-muted">Member Since</small>
                        <div class="fw-bold">{{ user.created_at[:10] if user.created_at else 'N/A' }}</div>
                    </div>
                    <div class="col-md-6">
                        <small class="text-muted">Last Login</small>
                        <div class="fw-bold">{{ user.last_login[:16] if user.last_login else 'N/A' }}</div>
                    </div>
                    <div class="col-md-6">
                        <small class="text-muted">Total Messages</small>
                        <div class="fw-bold">{{ total_messages }}</div>
                    </div>
                    <div class="col-md-6">
                        <small class="text-muted">Total Earnings</small>
                        <div class="fw-bold text-success">${{ "%.2f"|format(user.total_earnings or 0) }}</div>
                    </div>
                </div>
            </div>
        </div>
    </div>
</div>
'''

@app.route('/profile')
@login_required
def profile_page():
    if session.get('is_admin'):
        return redirect(url_for('admin_panel'))
    
    user = get_user_by_id(session['user_id'])
    if user:
        try:
            if not user['terms_accepted']:
                return redirect(url_for('terms_page'))
        except (KeyError, IndexError):
            conn = get_db()
            cursor = conn.cursor()
            cursor.execute('UPDATE users SET terms_accepted = 1 WHERE id = ?', (user['id'],))
            conn.commit()
            conn.close()
    
    user_id = session['user_id']
    user = get_user_by_id(user_id)
    
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT COUNT(*) as count FROM sms_messages WHERE number_id IN (SELECT id FROM numbers WHERE user_id = ?)', (user_id,))
    total_messages = cursor.fetchone()['count']
    cursor.execute('SELECT COUNT(*) as count FROM numbers WHERE user_id = ?', (user_id,))
    my_numbers_count = cursor.fetchone()['count']
    cursor.execute('SELECT COUNT(*) as count FROM sms_messages WHERE number_id IN (SELECT id FROM numbers WHERE user_id = ?) AND is_read = 0', (user_id,))
    unread_count = cursor.fetchone()['count']
    conn.close()
    
    return render_page(PROFILE_CONTENT,
        user=user,
        total_messages=total_messages,
        my_numbers_count=my_numbers_count,
        unread_count=unread_count,
        page_title='Profile',
        page_subtitle='Manage your account settings')

@app.route('/update-profile', methods=['POST'])
@login_required
def update_profile():
    user_id = session['user_id']
    username = request.form.get('username', '').strip()
    full_name = request.form.get('full_name', '')
    email = request.form.get('email', '')
    phone = request.form.get('phone', '')
    new_password = request.form.get('new_password')
    confirm_password = request.form.get('confirm_password')
    
    if not username:
        flash('Username is required!', 'danger')
        return redirect(url_for('profile_page'))
    
    conn = get_db()
    cursor = conn.cursor()
    
    cursor.execute('SELECT * FROM users WHERE username = ? AND id != ?', (username, user_id))
    if cursor.fetchone():
        flash('Username already taken!', 'danger')
        conn.close()
        return redirect(url_for('profile_page'))
    
    if new_password:
        if new_password != confirm_password:
            flash('Passwords do not match!', 'danger')
            conn.close()
            return redirect(url_for('profile_page'))
        if len(new_password) < 6:
            flash('Password must be at least 6 characters!', 'danger')
            conn.close()
            return redirect(url_for('profile_page'))
        password_hash = generate_password_hash(new_password)
        cursor.execute('''
            UPDATE users SET username = ?, full_name = ?, email = ?, phone = ?, password_hash = ?
            WHERE id = ?
        ''', (username, full_name, email, phone, password_hash, user_id))
    else:
        cursor.execute('''
            UPDATE users SET username = ?, full_name = ?, email = ?, phone = ?
            WHERE id = ?
        ''', (username, full_name, email, phone, user_id))
    
    conn.commit()
    conn.close()
    
    session['username'] = username
    log_activity(user_id, 'update_profile', 'Updated profile')
    flash('Profile updated successfully!', 'success')
    return redirect(url_for('profile_page'))

# ============ EXPORT CSV ============

@app.route('/export-csv')
@login_required
def export_csv():
    if session.get('is_admin'):
        return redirect(url_for('admin_panel'))
    
    user = get_user_by_id(session['user_id'])
    if user:
        try:
            if not user['terms_accepted']:
                return redirect(url_for('terms_page'))
        except (KeyError, IndexError):
            conn = get_db()
            cursor = conn.cursor()
            cursor.execute('UPDATE users SET terms_accepted = 1 WHERE id = ?', (user['id'],))
            conn.commit()
            conn.close()
    
    user_id = session['user_id']
    conn = get_db()
    cursor = conn.cursor()
    
    cursor.execute('''
        SELECT sms_messages.*, numbers.number, ranges.name as range_name
        FROM sms_messages 
        JOIN numbers ON sms_messages.number_id = numbers.id
        JOIN ranges ON numbers.range_id = ranges.id
        WHERE numbers.user_id = ?
        ORDER BY sms_messages.created_at DESC
    ''', (user_id,))
    messages = cursor.fetchall()
    conn.close()
    
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['Date', 'Range', 'Number', 'Sender', 'Message', 'Currency', 'Earnings'])
    
    for msg in messages:
        writer.writerow([
            msg['created_at'],
            msg['range_name'],
            msg['number'],
            msg['sender'] or '',
            msg['message'],
            msg['currency'],
            str(msg['earnings'] or 0)
        ])
    
    output.seek(0)
    return send_file(
        io.BytesIO(output.getvalue().encode('utf-8')),
        mimetype='text/csv',
        as_attachment=True,
        download_name=f'sms_report_{datetime.now().strftime("%Y%m%d")}.csv'
    )

# ============ ADMIN PANEL ============

ADMIN_CONTENT = '''
<div class="row g-4">
    <div class="col-6 col-md-3 fade-in">
        <div class="stat-card">
            <div class="icon"><i class="bi bi-calendar-day"></i></div>
            <h5 class="value">{{ stats.codes_today }}</h5>
            <div class="label">Today</div>
        </div>
    </div>
    <div class="col-6 col-md-3 fade-in-d1">
        <div class="stat-card">
            <div class="icon"><i class="bi bi-calendar-week"></i></div>
            <h5 class="value">{{ stats.codes_week }}</h5>
            <div class="label">Week</div>
        </div>
    </div>
    <div class="col-6 col-md-3 fade-in-d2">
        <div class="stat-card">
            <div class="icon"><i class="bi bi-calendar-month"></i></div>
            <h5 class="value">{{ stats.codes_month }}</h5>
            <div class="label">Month</div>
        </div>
    </div>
    <div class="col-6 col-md-3 fade-in-d3">
        <div class="stat-card">
            <div class="icon"><i class="bi bi-envelope"></i></div>
            <h5 class="value">{{ stats.total_codes }}</h5>
            <div class="label">Total Codes</div>
        </div>
    </div>
    <div class="col-4 col-md-3 fade-in-d4">
        <div class="stat-card">
            <div class="icon"><i class="bi bi-people"></i></div>
            <h5 class="value">{{ stats.total_users }}</h5>
            <div class="label">Users</div>
        </div>
    </div>
    <div class="col-4 col-md-3 fade-in-d4">
        <div class="stat-card">
            <div class="icon"><i class="bi bi-phone"></i></div>
            <h5 class="value">{{ stats.total_numbers }}</h5>
            <div class="label">Numbers</div>
        </div>
    </div>
    <div class="col-4 col-md-3 fade-in-d4">
        <div class="stat-card">
            <div class="icon"><i class="bi bi-list-ul"></i></div>
            <h5 class="value">{{ stats.active_ranges }}</h5>
            <div class="label">Active Ranges</div>
        </div>
    </div>
    <div class="col-12 col-md-3 fade-in-d4">
        <div class="stat-card">
            <div class="icon"><i class="bi bi-credit-card"></i></div>
            <h5 class="value text-warning">{{ pending_withdrawals }}</h5>
            <div class="label">Pending Withdrawals</div>
        </div>
    </div>
</div>
'''

@app.route('/admin')
@login_required
@admin_required
def admin_panel():
    conn = get_db()
    cursor = conn.cursor()
    
    today = datetime.now(timezone.utc).date()
    week_ago = today - timedelta(days=7)
    month_ago = today - timedelta(days=30)
    
    cursor.execute('SELECT COUNT(*) as count FROM sms_messages WHERE DATE(created_at) = ?', (today.isoformat(),))
    codes_today = cursor.fetchone()['count']
    
    cursor.execute('SELECT COUNT(*) as count FROM sms_messages WHERE created_at >= ?', (week_ago.isoformat(),))
    codes_week = cursor.fetchone()['count']
    
    cursor.execute('SELECT COUNT(*) as count FROM sms_messages WHERE created_at >= ?', (month_ago.isoformat(),))
    codes_month = cursor.fetchone()['count']
    
    cursor.execute('SELECT COUNT(*) as count FROM sms_messages')
    total_codes = cursor.fetchone()['count']
    
    cursor.execute('SELECT COUNT(*) as count FROM users')
    total_users = cursor.fetchone()['count']
    
    cursor.execute('SELECT COUNT(*) as count FROM numbers')
    total_numbers = cursor.fetchone()['count']
    
    cursor.execute('SELECT COUNT(*) as count FROM withdrawals WHERE status = "pending"')
    pending_withdrawals = cursor.fetchone()['count']
    
    cursor.execute('SELECT COUNT(*) as count FROM ranges WHERE is_active = 1')
    active_ranges = cursor.fetchone()['count']
    
    conn.close()
    
    stats = {
        'codes_today': codes_today,
        'codes_week': codes_week,
        'codes_month': codes_month,
        'total_codes': total_codes,
        'total_users': total_users,
        'total_numbers': total_numbers,
        'active_ranges': active_ranges
    }
    
    return render_page(ADMIN_CONTENT,
        stats=stats,
        pending_withdrawals=pending_withdrawals,
        current_date=today.strftime('%Y-%m-%d'),
        page_title='Admin Dashboard',
        page_subtitle='System overview and statistics')

# ============ ADMIN USERS ============

ADMIN_USERS_CONTENT = '''
<div class="row g-4">
    <div class="col-12">
        <div class="d-flex justify-content-between align-items-center">
            <span class="text-muted" style="font-size:13px;">Manage system users</span>
            <button class="btn btn-primary-gradient btn-sm-custom" data-bs-toggle="modal" data-bs-target="#createUserModal">
                <i class="bi bi-person-plus"></i> Add User
            </button>
        </div>
    </div>
    <div class="col-12">
        <div class="card">
            <div class="card-body p-0">
                <div class="table-responsive">
                    <table class="table table-fynixx mb-0">
                        <thead>
                            <tr>
                                <th>Username</th>
                                <th>Full Name</th>
                                <th>Balance</th>
                                <th>Role</th>
                                <th>Status</th>
                                <th>Terms</th>
                                <th>Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            {% for user in users %}
                            <tr>
                                <td><strong>{{ user.username }}</strong></td>
                                <td>{{ user.full_name or '-' }}</td>
                                <td>${{ "%.2f"|format((user.balance_usd or 0) + (user.balance_eur or 0) + (user.balance_gbp or 0)) }}</td>
                                <td>
                                    <span class="badge badge-{{ 'soft-primary' if user.is_admin else 'soft-info' }} badge-status">
                                        {{ 'Admin' if user.is_admin else 'User' }}
                                    </span>
                                </td>
                                <td>
                                    <span class="badge badge-{{ 'soft-success' if user.is_active else 'soft-danger' }} badge-status">
                                        {{ 'Active' if user.is_active else 'Disabled' }}
                                    </span>
                                </td>
                                <td>
                                    <span class="badge badge-{{ 'soft-success' if user.terms_accepted else 'soft-warning' }} badge-status">
                                        {{ 'Accepted' if user.terms_accepted else 'Pending' }}
                                    </span>
                                </td>
                                <td>
                                    <button class="btn btn-outline-gradient btn-sm-custom" data-bs-toggle="modal" data-bs-target="#editUserModal{{ user.id }}">
                                        Edit
                                    </button>
                                    <a href="{{ url_for('admin_toggle_user', user_id=user.id) }}" class="btn btn-outline-{{ 'warning' if user.is_active else 'success' }} btn-sm-custom">
                                        Toggle
                                    </a>
                                    {% if user.id != session.user_id %}
                                    <a href="{{ url_for('admin_delete_user', user_id=user.id) }}" class="btn btn-outline-danger btn-sm-custom" onclick="return confirm('Delete this user?')">
                                        Delete
                                    </a>
                                    {% endif %}
                                </td>
                            </tr>
                            <div class="modal fade" id="editUserModal{{ user.id }}" tabindex="-1">
                                <div class="modal-dialog">
                                    <div class="modal-content">
                                        <div class="modal-header">
                                            <h6>Edit User - {{ user.username }}</h6>
                                            <button class="btn-close" data-bs-dismiss="modal"></button>
                                        </div>
                                        <form method="POST" action="{{ url_for('admin_edit_user', user_id=user.id) }}">
                                            <div class="modal-body">
                                                <input type="text" name="username" class="form-control mb-2" value="{{ user.username }}" required>
                                                <input type="text" name="full_name" class="form-control mb-2" value="{{ user.full_name or '' }}" placeholder="Full Name">
                                                <input type="email" name="email" class="form-control mb-2" value="{{ user.email or '' }}" placeholder="Email">
                                                <input type="text" name="phone" class="form-control mb-2" value="{{ user.phone or '' }}" placeholder="Phone">
                                                <input type="password" name="password" class="form-control" placeholder="New password (leave blank to keep)">
                                            </div>
                                            <div class="modal-footer">
                                                <button type="submit" class="btn btn-primary-gradient btn-sm-custom">Save Changes</button>
                                            </div>
                                        </form>
                                    </div>
                                </div>
                            </div>
                            {% endfor %}
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
</div>

<div class="modal fade" id="createUserModal" tabindex="-1">
    <div class="modal-dialog">
        <div class="modal-content">
            <div class="modal-header">
                <h6><i class="bi bi-person-plus"></i> Create New User</h6>
                <button class="btn-close" data-bs-dismiss="modal"></button>
            </div>
            <form method="POST" action="{{ url_for('admin_create_user') }}">
                <div class="modal-body">
                    <input type="text" name="username" class="form-control mb-2" placeholder="Username" required>
                    <input type="text" name="full_name" class="form-control mb-2" placeholder="Full Name">
                    <input type="email" name="email" class="form-control mb-2" placeholder="Email">
                    <input type="text" name="phone" class="form-control mb-2" placeholder="Phone">
                    <input type="password" name="password" class="form-control mb-2" placeholder="Password" required>
                    <div class="form-check">
                        <input type="checkbox" name="is_admin" class="form-check-input" id="adminCheck">
                        <label class="form-check-label" for="adminCheck">Admin User</label>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="submit" class="btn btn-primary-gradient btn-sm-custom">Create User</button>
                </div>
            </form>
        </div>
    </div>
</div>
'''

@app.route('/admin/users')
@login_required
@admin_required
def admin_users():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM users ORDER BY username')
    users = cursor.fetchall()
    conn.close()
    
    return render_page(ADMIN_USERS_CONTENT,
        users=users,
        current_date=datetime.now(timezone.utc).date().strftime('%Y-%m-%d'),
        page_title='Users Management',
        page_subtitle='Manage system users and permissions')

# ============ ADMIN RANGES ============

ADMIN_RANGES_CONTENT = '''
<div class="row g-4">
    <div class="col-12">
        <div class="d-flex justify-content-between align-items-center">
            <span class="text-muted" style="font-size:13px;">Manage number ranges</span>
            <button class="btn btn-primary-gradient btn-sm-custom" data-bs-toggle="modal" data-bs-target="#createRangeModal">
                <i class="bi bi-plus"></i> Add Range
            </button>
        </div>
    </div>
    <div class="col-12">
        <div class="card">
            <div class="card-body p-0">
                <div class="table-responsive">
                    <table class="table table-fynixx mb-0">
                        <thead>
                            <tr>
                                <th>Name</th>
                                <th>Country</th>
                                <th>Operator</th>
                                <th>Numbers</th>
                                <th>Profit</th>
                                <th>Currency</th>
                                <th>Status</th>
                                <th>Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            {% for range in ranges %}
                            <tr>
                                <td><strong>{{ range.name }}</strong></td>
                                <td>{{ range.country or '-' }}</td>
                                <td>{{ range.operator or '-' }}</td>
                                <td>{{ range.available_numbers }}</td>
                                <td>{{ "%.4f"|format(range.profit_per_message) }}</td>
                                <td>{{ range.currency }}</td>
                                <td>
                                    <span class="badge badge-{{ 'soft-success' if range.is_active else 'soft-danger' }} badge-status">
                                        {{ 'Active' if range.is_active else 'Inactive' }}
                                    </span>
                                </td>
                                <td>
                                    <button class="btn btn-outline-gradient btn-sm-custom" data-bs-toggle="modal" data-bs-target="#editRangeModal{{ range.id }}">
                                        Edit
                                    </button>
                                    <a href="{{ url_for('admin_toggle_range', range_id=range.id) }}" class="btn btn-outline-{{ 'warning' if range.is_active else 'success' }} btn-sm-custom">
                                        Toggle
                                    </a>
                                    <a href="{{ url_for('admin_delete_range', range_id=range.id) }}" class="btn btn-outline-danger btn-sm-custom" onclick="return confirm('Delete this range?')">
                                        Delete
                                    </a>
                                </td>
                            </tr>
                            <div class="modal fade" id="editRangeModal{{ range.id }}" tabindex="-1">
                                <div class="modal-dialog">
                                    <div class="modal-content">
                                        <div class="modal-header">
                                            <h6>Edit Range - {{ range.name }}</h6>
                                            <button class="btn-close" data-bs-dismiss="modal"></button>
                                        </div>
                                        <form method="POST" action="{{ url_for('admin_edit_range', range_id=range.id) }}">
                                            <div class="modal-body">
                                                <input type="text" name="name" class="form-control mb-2" value="{{ range.name }}" required>
                                                <input type="text" name="country" class="form-control mb-2" value="{{ range.country or '' }}" placeholder="Country">
                                                <input type="text" name="operator" class="form-control mb-2" value="{{ range.operator or '' }}" placeholder="Operator">
                                                <input type="number" name="profit" class="form-control mb-2" step="0.0001" value="{{ range.profit_per_message }}" required>
                                                <select name="currency" class="form-select">
                                                    <option value="USD" {{ 'selected' if range.currency == 'USD' }}>USD</option>
                                                    <option value="EUR" {{ 'selected' if range.currency == 'EUR' }}>EUR</option>
                                                    <option value="GBP" {{ 'selected' if range.currency == 'GBP' }}>GBP</option>
                                                </select>
                                            </div>
                                            <div class="modal-footer">
                                                <button type="submit" class="btn btn-primary-gradient btn-sm-custom">Save Changes</button>
                                            </div>
                                        </form>
                                    </div>
                                </div>
                            </div>
                            {% endfor %}
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
</div>

<div class="modal fade" id="createRangeModal" tabindex="-1">
    <div class="modal-dialog">
        <div class="modal-content">
            <div class="modal-header">
                <h6><i class="bi bi-plus-circle"></i> Create New Range</h6>
                <button class="btn-close" data-bs-dismiss="modal"></button>
            </div>
            <form method="POST" action="{{ url_for('admin_create_range') }}">
                <div class="modal-body">
                    <input type="text" name="name" class="form-control mb-2" placeholder="Range Name (e.g., Egypt GG1)" required>
                    <input type="text" name="country" class="form-control mb-2" placeholder="Country (e.g., Egypt)">
                    <input type="text" name="operator" class="form-control mb-2" placeholder="Operator (e.g., Vodafone)">
                    <input type="number" name="profit" class="form-control mb-2" step="0.0001" placeholder="Profit per message" required>
                    <select name="currency" class="form-select">
                        <option value="USD">USD</option>
                        <option value="EUR">EUR</option>
                        <option value="GBP">GBP</option>
                    </select>
                </div>
                <div class="modal-footer">
                    <button type="submit" class="btn btn-primary-gradient btn-sm-custom">Create Range</button>
                </div>
            </form>
        </div>
    </div>
</div>
'''

@app.route('/admin/ranges')
@login_required
@admin_required
def admin_ranges():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM ranges ORDER BY name')
    ranges = cursor.fetchall()
    conn.close()
    
    return render_page(ADMIN_RANGES_CONTENT,
        ranges=ranges,
        current_date=datetime.now(timezone.utc).date().strftime('%Y-%m-%d'),
        page_title='Ranges Management',
        page_subtitle='Manage number ranges and pricing')

# ============ ADMIN NUMBERS WITH IMPORT ============

ADMIN_NUMBERS_CONTENT = '''
<div class="row g-4">
    <div class="col-12">
        <div class="card fade-in">
            <div class="card-header"><i class="bi bi-upload"></i> Import Numbers</div>
            <div class="card-body">
                <ul class="nav nav-tabs mb-3" id="importTabs" role="tablist">
                    <li class="nav-item" role="presentation">
                        <button class="nav-link active" id="file-tab" data-bs-toggle="tab" data-bs-target="#file-import" type="button" role="tab">
                            <i class="bi bi-file-earmark-arrow-up"></i> Upload File
                        </button>
                    </li>
                    <li class="nav-item" role="presentation">
                        <button class="nav-link" id="text-tab" data-bs-toggle="tab" data-bs-target="#text-import" type="button" role="tab">
                            <i class="bi bi-pencil-square"></i> Paste Numbers
                        </button>
                    </li>
                </ul>
                
                <div class="tab-content">
                    <!-- File Upload Tab -->
                    <div class="tab-pane fade show active" id="file-import" role="tabpanel">
                        <form method="POST" action="{{ url_for('admin_import_numbers') }}" enctype="multipart/form-data">
                            <div class="row g-2 align-items-end">
                                <div class="col-12 col-md-5">
                                    <label class="form-label">Choose File</label>
                                    <input type="file" name="csv_file" class="form-control form-control-sm" accept=".csv,.txt" required>
                                    <small class="text-muted">Supports CSV and TXT files - one number per line</small>
                                </div>
                                <div class="col-12 col-md-4">
                                    <label class="form-label">Select Range</label>
                                    <select name="range_id" class="form-select form-select-sm" required>
                                        <option value="">Select Range</option>
                                        {% for r in ranges %}
                                        <option value="{{ r.id }}">{{ r.name }} ({{ r.country or 'N/A' }})</option>
                                        {% endfor %}
                                    </select>
                                </div>
                                <div class="col-12 col-md-3">
                                    <button type="submit" class="btn btn-primary-gradient btn-sm-custom w-100">
                                        <i class="bi bi-upload"></i> Import
                                    </button>
                                </div>
                            </div>
                        </form>
                    </div>
                    
                    <!-- Paste Numbers Tab -->
                    <div class="tab-pane fade" id="text-import" role="tabpanel">
                        <form method="POST" action="{{ url_for('admin_quick_import') }}">
                            <div class="row g-2 align-items-end">
                                <div class="col-12 col-md-5">
                                    <label class="form-label">Enter Numbers</label>
                                    <textarea name="numbers_text" class="form-control form-control-sm" rows="6" placeholder="Enter one number per line&#10;Example:&#10;+201012345678&#10;+201098765432&#10;+2010555666777"></textarea>
                                    <small class="text-muted">One number per line (supports 2000+ numbers)</small>
                                </div>
                                <div class="col-12 col-md-4">
                                    <label class="form-label">Select Range</label>
                                    <select name="range_id" class="form-select form-select-sm" required>
                                        <option value="">Select Range</option>
                                        {% for r in ranges %}
                                        <option value="{{ r.id }}">{{ r.name }} ({{ r.country or 'N/A' }})</option>
                                        {% endfor %}
                                    </select>
                                </div>
                                <div class="col-12 col-md-3">
                                    <button type="submit" class="btn btn-success btn-sm-custom w-100">
                                        <i class="bi bi-check"></i> Add Numbers
                                    </button>
                                </div>
                            </div>
                        </form>
                    </div>
                </div>
            </div>
        </div>
    </div>
    
    <div class="col-12 fade-in-d2">
        <div class="card">
            <div class="card-header">
                <span><i class="bi bi-phone"></i> All Numbers</span>
                <span class="badge badge-soft-primary">{{ numbers|length }} Total</span>
            </div>
            <div class="card-body p-0">
                <div class="table-responsive">
                    <table class="table table-fynixx mb-0">
                        <thead>
                            <tr>
                                <th>Number</th>
                                <th>Range</th>
                                <th>Assigned To</th>
                                <th>Status</th>
                                <th>Earnings</th>
                            </tr>
                        </thead>
                        <tbody>
                            {% for num in numbers %}
                            <tr>
                                <td><span class="badge bg-secondary">{{ num.number }}</span></td>
                                <td>{{ num.range_name }}</td>
                                <td>{{ num.username or 'Unassigned' }}</td>
                                <td>
                                    <span class="badge badge-{{ 'soft-success' if num.is_assigned else 'soft-warning' }} badge-status">
                                        {{ 'Assigned' if num.is_assigned else 'Available' }}
                                    </span>
                                </td>
                                <td>${{ "%.2f"|format(num.earnings or 0) }}</td>
                            </tr>
                            {% else %}
                            <tr><td colspan="5" class="text-center py-4 text-muted">No numbers found</td></tr>
                            {% endfor %}
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
</div>
'''

@app.route('/admin/numbers')
@login_required
@admin_required
def admin_numbers():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('''
        SELECT numbers.*, ranges.name as range_name, users.username
        FROM numbers 
        JOIN ranges ON numbers.range_id = ranges.id
        LEFT JOIN users ON numbers.user_id = users.id
        ORDER BY numbers.created_at DESC LIMIT 200
    ''')
    numbers = cursor.fetchall()
    cursor.execute('SELECT * FROM ranges ORDER BY name')
    ranges = cursor.fetchall()
    conn.close()
    
    return render_page(ADMIN_NUMBERS_CONTENT,
        numbers=numbers,
        ranges=ranges,
        current_date=datetime.now(timezone.utc).date().strftime('%Y-%m-%d'),
        page_title='Numbers Management',
        page_subtitle='Manage and import numbers')

# ============ ADMIN IMPORT NUMBERS ============

@app.route('/admin/import-numbers', methods=['POST'])
@login_required
@admin_required
def admin_import_numbers():
    if 'csv_file' not in request.files:
        flash('No file uploaded!', 'danger')
        return redirect(url_for('admin_numbers'))
    
    file = request.files['csv_file']
    range_id = request.form.get('range_id')
    
    if not range_id:
        flash('Please select a range!', 'danger')
        return redirect(url_for('admin_numbers'))
    
    if file.filename == '':
        flash('No file selected!', 'danger')
        return redirect(url_for('admin_numbers'))
    
    conn = get_db()
    cursor = conn.cursor()
    
    cursor.execute('SELECT name FROM ranges WHERE id = ?', (range_id,))
    range_data = cursor.fetchone()
    if not range_data:
        flash('Range not found!', 'danger')
        conn.close()
        return redirect(url_for('admin_numbers'))
    
    try:
        content = file.read().decode('utf-8')
        
        if file.filename.lower().endswith('.csv'):
            csv_reader = csv.reader(io.StringIO(content))
            numbers_list = [row[0].strip() for row in csv_reader if row and row[0].strip()]
        else:
            numbers_list = [line.strip() for line in content.splitlines() if line.strip()]
        
        count = 0
        errors = 0
        for number in numbers_list:
            number = number.strip()
            if not number:
                continue
            
            number = re.sub(r'[^0-9+]', '', number)
            
            if not number.replace('+', '').isdigit():
                errors += 1
                continue
            
            cursor.execute('SELECT id FROM numbers WHERE number = ?', (number,))
            if not cursor.fetchone():
                cursor.execute('''
                    INSERT INTO numbers (number, range_id) VALUES (?, ?)
                ''', (number, range_id))
                count += 1
        
        cursor.execute('UPDATE ranges SET available_numbers = available_numbers + ? WHERE id = ?', (count, range_id))
        conn.commit()
        
        log_activity(session['user_id'], 'import_numbers', f'Imported {count} numbers to {range_data["name"]}')
        flash(f'✅ Successfully imported {count} numbers to {range_data["name"]}!', 'success')
        if errors > 0:
            flash(f'⚠️ Skipped {errors} invalid numbers.', 'warning')
    except Exception as e:
        flash(f'❌ Error importing: {str(e)}', 'danger')
    
    conn.close()
    return redirect(url_for('admin_numbers'))

# ============ ADMIN QUICK IMPORT ============

@app.route('/admin/quick-import', methods=['POST'])
@login_required
@admin_required
def admin_quick_import():
    range_id = request.form.get('range_id')
    numbers_text = request.form.get('numbers_text', '').strip()
    
    if not range_id:
        flash('Please select a range!', 'danger')
        return redirect(url_for('admin_numbers'))
    
    if not numbers_text:
        flash('Please enter numbers!', 'danger')
        return redirect(url_for('admin_numbers'))
    
    numbers_list = [n.strip() for n in numbers_text.splitlines() if n.strip()]
    
    if not numbers_list:
        flash('No valid numbers found!', 'danger')
        return redirect(url_for('admin_numbers'))
    
    conn = get_db()
    cursor = conn.cursor()
    
    cursor.execute('SELECT name FROM ranges WHERE id = ?', (range_id,))
    range_data = cursor.fetchone()
    if not range_data:
        flash('Range not found!', 'danger')
        conn.close()
        return redirect(url_for('admin_numbers'))
    
    count = 0
    errors = 0
    
    for number in numbers_list:
        number = number.strip()
        if not number:
            continue
        
        number = re.sub(r'[^0-9+]', '', number)
        
        if not number.replace('+', '').isdigit():
            errors += 1
            continue
        
        cursor.execute('SELECT id FROM numbers WHERE number = ?', (number,))
        if not cursor.fetchone():
            cursor.execute('''
                INSERT INTO numbers (number, range_id) VALUES (?, ?)
            ''', (number, range_id))
            count += 1
    
    cursor.execute('UPDATE ranges SET available_numbers = available_numbers + ? WHERE id = ?', (count, range_id))
    conn.commit()
    conn.close()
    
    log_activity(session['user_id'], 'quick_import', f'Quick imported {count} numbers to {range_data["name"]}')
    flash(f'✅ Successfully added {count} numbers to {range_data["name"]}!', 'success')
    if errors > 0:
        flash(f'⚠️ Skipped {errors} invalid numbers.', 'warning')
    
    return redirect(url_for('admin_numbers'))

# ============ ADMIN ASSIGN ============

ADMIN_ASSIGN_CONTENT = '''
<div class="row g-4">
    <div class="col-md-6 fade-in">
        <div class="card">
            <div class="card-header"><i class="bi bi-person-plus"></i> Assign Numbers to User</div>
            <div class="card-body">
                <form method="POST" action="{{ url_for('admin_assign_numbers') }}">
                    <div class="mb-3">
                        <label class="form-label">Select User</label>
                        <select name="user_id" class="form-select" required>
                            <option value="">Select User</option>
                            {% for u in users %}
                            <option value="{{ u.id }}">{{ u.username }}</option>
                            {% endfor %}
                        </select>
                    </div>
                    <div class="mb-3">
                        <label class="form-label">Select Range</label>
                        <select name="range_id" class="form-select" required>
                            <option value="">Select Range</option>
                            {% for r in ranges %}
                            <option value="{{ r.id }}">{{ r.name }}</option>
                            {% endfor %}
                        </select>
                    </div>
                    <div class="mb-3">
                        <label class="form-label">Quantity</label>
                        <input type="number" name="quantity" class="form-control" placeholder="Number of numbers to assign" required min="1">
                    </div>
                    <button type="submit" class="btn btn-success btn-sm-custom w-100">
                        <i class="bi bi-check"></i> Assign Numbers
                    </button>
                </form>
            </div>
        </div>
    </div>
    
    <div class="col-md-6 fade-in-d2">
        <div class="card">
            <div class="card-header"><i class="bi bi-person-dash"></i> Remove Numbers from User</div>
            <div class="card-body">
                <form method="POST" action="{{ url_for('admin_remove_numbers') }}">
                    <div class="mb-3">
                        <label class="form-label">Select User</label>
                        <select name="user_id" class="form-select" required>
                            <option value="">Select User</option>
                            {% for u in users %}
                            <option value="{{ u.id }}">{{ u.username }}</option>
                            {% endfor %}
                        </select>
                    </div>
                    <div class="mb-3">
                        <label class="form-label">Select Range</label>
                        <select name="range_id" class="form-select" required>
                            <option value="">Select Range</option>
                            {% for r in ranges %}
                            <option value="{{ r.id }}">{{ r.name }}</option>
                            {% endfor %}
                        </select>
                    </div>
                    <div class="mb-3">
                        <label class="form-label">Quantity</label>
                        <input type="number" name="quantity" class="form-control" placeholder="Number of numbers to remove" required min="1">
                    </div>
                    <button type="submit" class="btn btn-danger btn-sm-custom w-100">
                        <i class="bi bi-x"></i> Remove Numbers
                    </button>
                </form>
            </div>
        </div>
    </div>
</div>
'''

@app.route('/admin/assign')
@login_required
@admin_required
def admin_assign():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT id, username FROM users ORDER BY username')
    users = cursor.fetchall()
    cursor.execute('SELECT id, name FROM ranges ORDER BY name')
    ranges = cursor.fetchall()
    conn.close()
    
    return render_page(ADMIN_ASSIGN_CONTENT,
        users=users,
        ranges=ranges,
        current_date=datetime.now(timezone.utc).date().strftime('%Y-%m-%d'),
        page_title='Assign Numbers',
        page_subtitle='Assign or remove numbers from users')

# ============ ADMIN LIVE RANGES ============

ADMIN_LIVE_RANGES_CONTENT = '''
<div class="row g-4">
    <div class="col-12">
        <div class="card fade-in">
            <div class="card-header">
                <span><i class="bi bi-broadcast"></i> Live Ranges - Real Time Messages</span>
                <span class="badge badge-soft-success">Live</span>
            </div>
            <div class="card-body">
                <div class="table-responsive">
                    <table class="table table-fynixx mb-0">
                        <thead>
                            <tr>
                                <th>#</th>
                                <th>Range Name</th>
                                <th>Country</th>
                                <th>Total Numbers</th>
                                <th>Last Message</th>
                                <th>Message Content</th>
                                <th>Received At</th>
                                <th>Status</th>
                            </tr>
                        </thead>
                        <tbody>
                            {% for range in ranges %}
                            <tr>
                                <td>{{ loop.index }}</td>
                                <td><strong>{{ range.name }}</strong></td>
                                <td>{{ range.country or 'N/A' }}</td>
                                <td><span class="badge badge-soft-primary">{{ range.total_numbers }}</span></td>
                                <td>
                                    {% if range.last_message %}
                                        <span class="badge badge-soft-success">✅ Yes</span>
                                    {% else %}
                                        <span class="badge badge-soft-danger">❌ No</span>
                                    {% endif %}
                                </td>
                                <td>
                                    {% if range.last_message %}
                                        <div style="max-width: 300px; word-wrap: break-word; font-size: 13px; background: rgba(108,60,225,0.05); padding: 8px 12px; border-radius: 8px;">
                                            <i class="bi bi-chat-dots text-primary"></i>
                                            {{ range.last_message[:100] }}{% if range.last_message|length > 100 %}...{% endif %}
                                        </div>
                                    {% else %}
                                        <span class="text-muted">No messages yet</span>
                                    {% endif %}
                                </td>
                                <td>
                                    {% if range.last_message_time %}
                                        <small>{{ range.last_message_time[:16] if range.last_message_time else '' }}</small>
                                    {% else %}
                                        <span class="text-muted">-</span>
                                    {% endif %}
                                </td>
                                <td>
                                    {% if range.last_message %}
                                        <span class="badge badge-soft-success badge-status">
                                            <i class="bi bi-check-circle"></i> Active
                                        </span>
                                    {% else %}
                                        <span class="badge badge-soft-danger badge-status">
                                            <i class="bi bi-x-circle"></i> No Activity
                                        </span>
                                    {% endif %}
                                </td>
                            </tr>
                            {% else %}
                            <tr><td colspan="8" class="text-center py-4 text-muted">No ranges found</td></tr>
                            {% endfor %}
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
</div>
'''

@app.route('/admin/live-ranges')
@login_required
@admin_required
def admin_live_ranges():
    conn = get_db()
    cursor = conn.cursor()
    
    cursor.execute('''
        SELECT 
            ranges.*,
            (SELECT COUNT(*) FROM numbers WHERE numbers.range_id = ranges.id) as total_numbers,
            (SELECT sms_messages.message FROM sms_messages 
             JOIN numbers ON sms_messages.number_id = numbers.id 
             WHERE numbers.range_id = ranges.id 
             ORDER BY sms_messages.created_at DESC LIMIT 1) as last_message,
            (SELECT sms_messages.created_at FROM sms_messages 
             JOIN numbers ON sms_messages.number_id = numbers.id 
             WHERE numbers.range_id = ranges.id 
             ORDER BY sms_messages.created_at DESC LIMIT 1) as last_message_time
        FROM ranges 
        ORDER BY ranges.name
    ''')
    ranges = cursor.fetchall()
    conn.close()
    
    return render_page(ADMIN_LIVE_RANGES_CONTENT,
        ranges=ranges,
        current_date=datetime.now(timezone.utc).date().strftime('%Y-%m-%d'),
        page_title='Live Ranges',
        page_subtitle='Monitor range activity and messages in real-time')

# ============ ADMIN WITHDRAWALS ============

ADMIN_WITHDRAWALS_CONTENT = '''
<div class="row g-4">
    <div class="col-12">
        <div class="card fade-in">
            <div class="card-header">
                <span><i class="bi bi-credit-card"></i> Withdrawal Requests</span>
                <span class="badge badge-soft-warning">{{ withdrawals|length }} Pending</span>
            </div>
            <div class="card-body p-0">
                <div class="table-responsive">
                    <table class="table table-fynixx mb-0">
                        <thead>
                            <tr>
                                <th>User</th>
                                <th>Amount</th>
                                <th>Method</th>
                                <th>Status</th>
                                <th>Date</th>
                                <th>Action</th>
                            </tr>
                        </thead>
                        <tbody>
                            {% for wd in withdrawals %}
                            <tr>
                                <td><strong>{{ wd.username }}</strong></td>
                                <td>{{ "%.2f"|format(wd.amount) }} {{ wd.currency }}</td>
                                <td>{{ wd.payment_method or '-' }}</td>
                                <td>
                                    <span class="badge badge-{{ 'soft-warning' if wd.status == 'pending' else 'soft-success' if wd.status == 'approved' else 'soft-danger' }} badge-status">
                                        {{ wd.status }}
                                    </span>
                                </td>
                                <td>{{ wd.created_at[:10] if wd.created_at else '' }}</td>
                                <td>
                                    {% if wd.status == 'pending' %}
                                    <a href="{{ url_for('admin_approve_withdrawal', wd_id=wd.id) }}" class="btn btn-success btn-sm-custom">
                                        Approve
                                    </a>
                                    <a href="{{ url_for('admin_reject_withdrawal', wd_id=wd.id) }}" class="btn btn-danger btn-sm-custom">
                                        Reject
                                    </a>
                                    {% else %}
                                    <span class="text-muted">Processed</span>
                                    {% endif %}
                                </td>
                            </tr>
                            {% else %}
                            <tr><td colspan="6" class="text-center py-4 text-muted">No withdrawal requests</td></tr>
                            {% endfor %}
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
</div>
'''

@app.route('/admin/withdrawals')
@login_required
@admin_required
def admin_withdrawals():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('''
        SELECT withdrawals.*, users.username 
        FROM withdrawals 
        JOIN users ON withdrawals.user_id = users.id 
        ORDER BY withdrawals.created_at DESC
    ''')
    withdrawals = cursor.fetchall()
    conn.close()
    
    return render_page(ADMIN_WITHDRAWALS_CONTENT,
        withdrawals=withdrawals,
        current_date=datetime.now(timezone.utc).date().strftime('%Y-%m-%d'),
        page_title='Withdrawals',
        page_subtitle='Manage withdrawal requests')

# ============ ADMIN PROVIDERS ============

ADMIN_PROVIDERS_CONTENT = '''
<div class="row g-4">
    <div class="col-12">
        <div class="d-flex justify-content-between align-items-center">
            <span class="text-muted" style="font-size:13px;">Manage API providers</span>
            <button class="btn btn-primary-gradient btn-sm-custom" data-bs-toggle="modal" data-bs-target="#createProviderModal">
                <i class="bi bi-plug"></i> Add Provider
            </button>
        </div>
    </div>
    <div class="col-12">
        <div class="card fade-in">
            <div class="card-body p-0">
                <div class="table-responsive">
                    <table class="table table-fynixx mb-0">
                        <thead>
                            <tr>
                                <th>Provider</th>
                                <th>Type</th>
                                <th>Base URL</th>
                                <th>Status</th>
                                <th>Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            {% for provider in providers %}
                            <tr>
                                <td><strong>{{ provider.provider_name }}</strong></td>
                                <td>{{ provider.provider_type or 'SMS' }}</td>
                                <td><small>{{ provider.base_url[:40] }}{% if provider.base_url|length > 40 %}...{% endif %}</small></td>
                                <td>
                                    <span class="badge badge-{{ 'soft-success' if provider.is_active else 'soft-danger' }} badge-status">
                                        {{ 'Active' if provider.is_active else 'Inactive' }}
                                    </span>
                                </td>
                                <td>
                                    <a href="{{ url_for('admin_toggle_provider', provider_id=provider.id) }}" class="btn btn-outline-{{ 'warning' if provider.is_active else 'success' }} btn-sm-custom">
                                        Toggle
                                    </a>
                                    <a href="{{ url_for('admin_test_provider', provider_id=provider.id) }}" class="btn btn-outline-info btn-sm-custom">
                                        Test
                                    </a>
                                </td>
                            </tr>
                            {% else %}
                            <tr><td colspan="5" class="text-center py-4 text-muted">No API providers</td></tr>
                            {% endfor %}
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
</div>

<div class="modal fade" id="createProviderModal" tabindex="-1">
    <div class="modal-dialog">
        <div class="modal-content">
            <div class="modal-header">
                <h6><i class="bi bi-plug"></i> Add API Provider</h6>
                <button class="btn-close" data-bs-dismiss="modal"></button>
            </div>
            <form method="POST" action="{{ url_for('admin_create_provider') }}">
                <div class="modal-body">
                    <input type="text" name="provider_name" class="form-control mb-2" placeholder="Provider Name" required>
                    <input type="text" name="provider_type" class="form-control mb-2" placeholder="Provider Type (SMS/Voice)">
                    <input type="url" name="base_url" class="form-control mb-2" placeholder="API Base URL" required>
                    <input type="text" name="api_token" class="form-control mb-2" placeholder="API Token" required>
                    <div class="form-check">
                        <input type="checkbox" name="is_active" class="form-check-input" checked>
                        <label class="form-check-label">Active</label>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="submit" class="btn btn-primary-gradient btn-sm-custom">Save Provider</button>
                </div>
            </form>
        </div>
    </div>
</div>
'''

@app.route('/admin/providers')
@login_required
@admin_required
def admin_providers():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM api_providers ORDER BY provider_name')
    providers = cursor.fetchall()
    conn.close()
    
    return render_page(ADMIN_PROVIDERS_CONTENT,
        providers=providers,
        current_date=datetime.now(timezone.utc).date().strftime('%Y-%m-%d'),
        page_title='API Providers',
        page_subtitle='Manage API integrations')

# ============ ADMIN LOGS ============

ADMIN_LOGS_CONTENT = '''
<div class="row g-4">
    <div class="col-12">
        <div class="card fade-in">
            <div class="card-header">
                <span><i class="bi bi-clipboard-data"></i> Activity Logs</span>
                <span class="badge badge-soft-primary">{{ logs|length }} Entries</span>
            </div>
            <div class="card-body p-0">
                <div class="table-responsive">
                    <table class="table table-fynixx mb-0">
                        <thead>
                            <tr>
                                <th>Date</th>
                                <th>User</th>
                                <th>Action</th>
                                <th>Details</th>
                                <th>IP</th>
                            </tr>
                        </thead>
                        <tbody>
                            {% for log in logs %}
                            <tr>
                                <td>{{ log.created_at[:16] if log.created_at else '' }}</td>
                                <td>{{ log.username or 'System' }}</td>
                                <td><span class="badge badge-soft-info">{{ log.action }}</span></td>
                                <td>{{ log.details or '-' }}</td>
                                <td><small>{{ log.ip_address or '-' }}</small></td>
                            </tr>
                            {% else %}
                            <tr><td colspan="5" class="text-center py-4 text-muted">No logs found</td></tr>
                            {% endfor %}
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
</div>
'''

@app.route('/admin/logs')
@login_required
@admin_required
def admin_logs():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('''
        SELECT activity_logs.*, users.username 
        FROM activity_logs 
        LEFT JOIN users ON activity_logs.user_id = users.id 
        ORDER BY activity_logs.created_at DESC LIMIT 200
    ''')
    logs = cursor.fetchall()
    conn.close()
    
    return render_page(ADMIN_LOGS_CONTENT,
        logs=logs,
        current_date=datetime.now(timezone.utc).date().strftime('%Y-%m-%d'),
        page_title='Activity Logs',
        page_subtitle='System audit trail')

# ============ ADMIN SETTINGS ============

ADMIN_SETTINGS_CONTENT = '''
<div class="row g-4">
    <div class="col-md-6 fade-in">
        <div class="card">
            <div class="card-header"><i class="bi bi-gear"></i> System Settings</div>
            <div class="card-body">
                <form method="POST" action="{{ url_for('admin_update_settings') }}">
                    <div class="mb-3">
                        <label class="form-label">Site Name</label>
                        <input type="text" name="site_name" class="form-control" value="{{ settings.get('site_name', 'FYNIXX SMS') }}">
                    </div>
                    <div class="mb-3">
                        <label class="form-label">Default Currency</label>
                        <select name="default_currency" class="form-select">
                            <option value="USD" {{ 'selected' if settings.get('default_currency') == 'USD' }}>USD</option>
                            <option value="EUR" {{ 'selected' if settings.get('default_currency') == 'EUR' }}>EUR</option>
                            <option value="GBP" {{ 'selected' if settings.get('default_currency') == 'GBP' }}>GBP</option>
                        </select>
                    </div>
                    <div class="mb-3">
                        <label class="form-label">Minimum Withdrawal</label>
                        <input type="number" name="min_withdrawal" class="form-control" step="0.01" value="{{ settings.get('min_withdrawal', 10) }}">
                    </div>
                    <button type="submit" class="btn btn-primary-gradient w-100">
                        <i class="bi bi-save"></i> Save Settings
                    </button>
                </form>
            </div>
        </div>
    </div>
    
    <div class="col-md-6 fade-in-d2">
        <div class="card">
            <div class="card-header"><i class="bi bi-database"></i> Database</div>
            <div class="card-body">
                <div class="mb-3">
                    <label class="form-label">Sample Data</label>
                    <p class="text-muted small">Add sample ranges and numbers for testing</p>
                    <a href="{{ url_for('admin_sample_data') }}" class="btn btn-outline-gradient btn-sm-custom w-100">
                        <i class="bi bi-plus"></i> Load Sample Data
                    </a>
                </div>
                <hr>
                <div class="mb-3">
                    <label class="form-label">System Info</label>
                    <ul class="list-unstyled small">
                        <li><strong>Users:</strong> {{ stats.total_users }}</li>
                        <li><strong>Numbers:</strong> {{ stats.total_numbers }}</li>
                        <li><strong>Messages:</strong> {{ stats.total_codes }}</li>
                        <li><strong>Ranges:</strong> {{ stats.active_ranges }} active</li>
                    </ul>
                </div>
            </div>
        </div>
    </div>
</div>
'''

@app.route('/admin/settings')
@login_required
@admin_required
def admin_settings():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM settings')
    settings_rows = cursor.fetchall()
    settings = {row['key']: row['value'] for row in settings_rows}
    
    cursor.execute('SELECT COUNT(*) as count FROM users')
    total_users = cursor.fetchone()['count']
    cursor.execute('SELECT COUNT(*) as count FROM numbers')
    total_numbers = cursor.fetchone()['count']
    cursor.execute('SELECT COUNT(*) as count FROM sms_messages')
    total_codes = cursor.fetchone()['count']
    cursor.execute('SELECT COUNT(*) as count FROM ranges WHERE is_active = 1')
    active_ranges = cursor.fetchone()['count']
    conn.close()
    
    stats = {
        'total_users': total_users,
        'total_numbers': total_numbers,
        'total_codes': total_codes,
        'active_ranges': active_ranges
    }
    
    return render_page(ADMIN_SETTINGS_CONTENT,
        settings=settings,
        stats=stats,
        current_date=datetime.now(timezone.utc).date().strftime('%Y-%m-%d'),
        page_title='Settings',
        page_subtitle='System configuration')

@app.route('/admin/update-settings', methods=['POST'])
@login_required
@admin_required
def admin_update_settings():
    site_name = request.form.get('site_name', 'FYNIXX SMS')
    default_currency = request.form.get('default_currency', 'USD')
    min_withdrawal = request.form.get('min_withdrawal', 10)
    
    conn = get_db()
    cursor = conn.cursor()
    
    for key, value in [('site_name', site_name), ('default_currency', default_currency), ('min_withdrawal', str(min_withdrawal))]:
        cursor.execute('''
            INSERT INTO settings (key, value) VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
        ''', (key, value))
    
    conn.commit()
    conn.close()
    
    log_activity(session['user_id'], 'update_settings', 'Updated system settings')
    flash('Settings updated successfully!', 'success')
    return redirect(url_for('admin_settings'))

# ============ ADMIN ROUTE HANDLERS ============

@app.route('/admin/create-user', methods=['POST'])
@login_required
@admin_required
def admin_create_user():
    username = request.form.get('username', '').strip()
    password = request.form.get('password')
    full_name = request.form.get('full_name', '')
    email = request.form.get('email', '')
    phone = request.form.get('phone', '')
    is_admin = 1 if request.form.get('is_admin') else 0
    
    if not username or not password:
        flash('Username and password are required!', 'danger')
        return redirect(url_for('admin_users'))
    
    if len(password) < 6:
        flash('Password must be at least 6 characters!', 'danger')
        return redirect(url_for('admin_users'))
    
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM users WHERE username = ?', (username,))
    if cursor.fetchone():
        flash('Username already exists!', 'danger')
        conn.close()
        return redirect(url_for('admin_users'))
    
    password_hash = generate_password_hash(password)
    cursor.execute('''
        INSERT INTO users (username, password_hash, full_name, email, phone, is_admin, is_active, terms_accepted)
        VALUES (?, ?, ?, ?, ?, ?, 1, 1)
    ''', (username, password_hash, full_name, email, phone, is_admin))
    conn.commit()
    conn.close()
    
    log_activity(session['user_id'], 'create_user', f'Created user {username}')
    flash(f'User {username} created successfully!', 'success')
    return redirect(url_for('admin_users'))

@app.route('/admin/edit-user/<int:user_id>', methods=['POST'])
@login_required
@admin_required
def admin_edit_user(user_id):
    username = request.form.get('username', '').strip()
    full_name = request.form.get('full_name', '')
    email = request.form.get('email', '')
    phone = request.form.get('phone', '')
    password = request.form.get('password')
    
    if not username:
        flash('Username is required!', 'danger')
        return redirect(url_for('admin_users'))
    
    conn = get_db()
    cursor = conn.cursor()
    
    cursor.execute('SELECT * FROM users WHERE username = ? AND id != ?', (username, user_id))
    if cursor.fetchone():
        flash('Username already taken!', 'danger')
        conn.close()
        return redirect(url_for('admin_users'))
    
    if password:
        if len(password) < 6:
            flash('Password must be at least 6 characters!', 'danger')
            conn.close()
            return redirect(url_for('admin_users'))
        password_hash = generate_password_hash(password)
        cursor.execute('''
            UPDATE users SET username = ?, full_name = ?, email = ?, phone = ?, password_hash = ?
            WHERE id = ?
        ''', (username, full_name, email, phone, password_hash, user_id))
    else:
        cursor.execute('''
            UPDATE users SET username = ?, full_name = ?, email = ?, phone = ?
            WHERE id = ?
        ''', (username, full_name, email, phone, user_id))
    
    conn.commit()
    conn.close()
    
    log_activity(session['user_id'], 'edit_user', f'Edited user {username}')
    flash('User updated successfully!', 'success')
    return redirect(url_for('admin_users'))

@app.route('/admin/delete-user/<int:user_id>')
@login_required
@admin_required
def admin_delete_user(user_id):
    if user_id == session['user_id']:
        flash('Cannot delete yourself!', 'danger')
        return redirect(url_for('admin_users'))
    
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT username FROM users WHERE id = ?', (user_id,))
    user = cursor.fetchone()
    
    if user:
        cursor.execute('DELETE FROM users WHERE id = ?', (user_id,))
        conn.commit()
        log_activity(session['user_id'], 'delete_user', f'Deleted user {user["username"]}')
        flash(f'User {user["username"]} deleted successfully!', 'success')
    conn.close()
    
    return redirect(url_for('admin_users'))

@app.route('/admin/toggle-user/<int:user_id>')
@login_required
@admin_required
def admin_toggle_user(user_id):
    if user_id == session['user_id']:
        flash('Cannot disable yourself!', 'danger')
        return redirect(url_for('admin_users'))
    
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT is_active, username FROM users WHERE id = ?', (user_id,))
    user = cursor.fetchone()
    
    if user:
        new_status = 0 if user['is_active'] else 1
        cursor.execute('UPDATE users SET is_active = ? WHERE id = ?', (new_status, user_id))
        conn.commit()
        status_text = 'enabled' if new_status else 'disabled'
        log_activity(session['user_id'], 'toggle_user', f'{status_text} user {user["username"]}')
        flash(f'User {user["username"]} {status_text}!', 'success')
    conn.close()
    
    return redirect(url_for('admin_users'))

# ============ ADMIN RANGE HANDLERS ============

@app.route('/admin/create-range', methods=['POST'])
@login_required
@admin_required
def admin_create_range():
    name = request.form.get('name', '').strip()
    country = request.form.get('country', '')
    operator = request.form.get('operator', '')
    profit = float(request.form.get('profit', 0))
    currency = request.form.get('currency', 'USD')
    
    if not name:
        flash('Range name is required!', 'danger')
        return redirect(url_for('admin_ranges'))
    
    if profit < 0:
        flash('Profit must be a positive number!', 'danger')
        return redirect(url_for('admin_ranges'))
    
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO ranges (name, country, operator, profit_per_message, currency, is_active)
        VALUES (?, ?, ?, ?, ?, 1)
    ''', (name, country, operator, profit, currency))
    conn.commit()
    conn.close()
    
    log_activity(session['user_id'], 'create_range', f'Created range {name}')
    flash(f'Range {name} created successfully!', 'success')
    return redirect(url_for('admin_ranges'))

@app.route('/admin/edit-range/<int:range_id>', methods=['POST'])
@login_required
@admin_required
def admin_edit_range(range_id):
    name = request.form.get('name', '').strip()
    country = request.form.get('country', '')
    operator = request.form.get('operator', '')
    profit = float(request.form.get('profit', 0))
    currency = request.form.get('currency', 'USD')
    
    if not name:
        flash('Range name is required!', 'danger')
        return redirect(url_for('admin_ranges'))
    
    if profit < 0:
        flash('Profit must be a positive number!', 'danger')
        return redirect(url_for('admin_ranges'))
    
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('''
        UPDATE ranges SET name = ?, country = ?, operator = ?, profit_per_message = ?, currency = ?
        WHERE id = ?
    ''', (name, country, operator, profit, currency, range_id))
    conn.commit()
    conn.close()
    
    log_activity(session['user_id'], 'edit_range', f'Edited range {name}')
    flash('Range updated successfully!', 'success')
    return redirect(url_for('admin_ranges'))

@app.route('/admin/toggle-range/<int:range_id>')
@login_required
@admin_required
def admin_toggle_range(range_id):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT is_active, name FROM ranges WHERE id = ?', (range_id,))
    range_data = cursor.fetchone()
    
    if range_data:
        new_status = 0 if range_data['is_active'] else 1
        cursor.execute('UPDATE ranges SET is_active = ? WHERE id = ?', (new_status, range_id))
        conn.commit()
        status_text = 'activated' if new_status else 'deactivated'
        log_activity(session['user_id'], 'toggle_range', f'{status_text} range {range_data["name"]}')
        flash(f'Range {range_data["name"]} {status_text}!', 'success')
    conn.close()
    
    return redirect(url_for('admin_ranges'))

@app.route('/admin/delete-range/<int:range_id>')
@login_required
@admin_required
def admin_delete_range(range_id):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT name FROM ranges WHERE id = ?', (range_id,))
    range_data = cursor.fetchone()
    
    if range_data:
        cursor.execute('SELECT COUNT(*) as count FROM numbers WHERE range_id = ?', (range_id,))
        count = cursor.fetchone()['count']
        if count > 0:
            flash(f'Cannot delete range with {count} numbers. Remove numbers first!', 'danger')
            conn.close()
            return redirect(url_for('admin_ranges'))
        
        cursor.execute('DELETE FROM ranges WHERE id = ?', (range_id,))
        conn.commit()
        log_activity(session['user_id'], 'delete_range', f'Deleted range {range_data["name"]}')
        flash(f'Range {range_data["name"]} deleted!', 'success')
    conn.close()
    
    return redirect(url_for('admin_ranges'))

# ============ ADMIN NUMBER HANDLERS ============

@app.route('/admin/assign-numbers', methods=['POST'])
@login_required
@admin_required
def admin_assign_numbers():
    user_id = request.form.get('user_id')
    range_id = request.form.get('range_id')
    quantity = int(request.form.get('quantity', 0))
    
    if not user_id or not range_id or quantity <= 0:
        flash('Invalid input!', 'danger')
        return redirect(url_for('admin_assign'))
    
    conn = get_db()
    cursor = conn.cursor()
    
    cursor.execute('SELECT username FROM users WHERE id = ?', (user_id,))
    user = cursor.fetchone()
    cursor.execute('SELECT name FROM ranges WHERE id = ?', (range_id,))
    range_data = cursor.fetchone()
    
    if not user or not range_data:
        flash('User or Range not found!', 'danger')
        conn.close()
        return redirect(url_for('admin_assign'))
    
    cursor.execute('SELECT id FROM numbers WHERE range_id = ? AND is_assigned = 0 LIMIT ?', (range_id, quantity))
    available = cursor.fetchall()
    
    if len(available) < quantity:
        flash(f'Only {len(available)} numbers available in {range_data["name"]}!', 'warning')
        conn.close()
        return redirect(url_for('admin_assign'))
    
    for num in available:
        cursor.execute('''
            UPDATE numbers SET user_id = ?, is_assigned = 1, assigned_at = CURRENT_TIMESTAMP
            WHERE id = ?
        ''', (user_id, num['id']))
    
    conn.commit()
    conn.close()
    
    log_activity(session['user_id'], 'assign_numbers', f'Assigned {quantity} numbers to {user["username"]}')
    flash(f'Assigned {quantity} numbers to {user["username"]} successfully!', 'success')
    return redirect(url_for('admin_assign'))

@app.route('/admin/remove-numbers', methods=['POST'])
@login_required
@admin_required
def admin_remove_numbers():
    user_id = request.form.get('user_id')
    range_id = request.form.get('range_id')
    quantity = int(request.form.get('quantity', 0))
    
    if not user_id or not range_id or quantity <= 0:
        flash('Invalid input!', 'danger')
        return redirect(url_for('admin_assign'))
    
    conn = get_db()
    cursor = conn.cursor()
    
    cursor.execute('SELECT username FROM users WHERE id = ?', (user_id,))
    user = cursor.fetchone()
    cursor.execute('SELECT name FROM ranges WHERE id = ?', (range_id,))
    range_data = cursor.fetchone()
    
    if not user or not range_data:
        flash('User or Range not found!', 'danger')
        conn.close()
        return redirect(url_for('admin_assign'))
    
    cursor.execute('''
        SELECT id FROM numbers WHERE range_id = ? AND user_id = ? AND is_assigned = 1 LIMIT ?
    ''', (range_id, user_id, quantity))
    assigned = cursor.fetchall()
    
    if len(assigned) < quantity:
        flash(f'Only {len(assigned)} numbers assigned to this user in {range_data["name"]}!', 'warning')
        conn.close()
        return redirect(url_for('admin_assign'))
    
    for num in assigned:
        cursor.execute('''
            UPDATE numbers SET user_id = NULL, is_assigned = 0, assigned_at = NULL
            WHERE id = ?
        ''', (num['id'],))
    
    conn.commit()
    conn.close()
    
    log_activity(session['user_id'], 'remove_numbers', f'Removed {quantity} numbers from {user["username"]}')
    flash(f'Removed {quantity} numbers from {user["username"]} successfully!', 'success')
    return redirect(url_for('admin_assign'))

# ============ ADMIN WITHDRAWAL HANDLERS ============

@app.route('/admin/approve-withdrawal/<int:wd_id>')
@login_required
@admin_required
def admin_approve_withdrawal(wd_id):
    conn = get_db()
    cursor = conn.cursor()
    
    cursor.execute('''
        SELECT withdrawals.*, users.username 
        FROM withdrawals 
        JOIN users ON withdrawals.user_id = users.id 
        WHERE withdrawals.id = ? AND withdrawals.status = 'pending'
    ''', (wd_id,))
    withdrawal = cursor.fetchone()
    
    if not withdrawal:
        flash('Withdrawal not found or already processed!', 'danger')
        conn.close()
        return redirect(url_for('admin_withdrawals'))
    
    cursor.execute('''
        UPDATE withdrawals SET status = 'approved', processed_at = CURRENT_TIMESTAMP, processed_by = ?
        WHERE id = ?
    ''', (session['user_id'], wd_id))
    conn.commit()
    conn.close()
    
    log_activity(session['user_id'], 'approve_withdrawal', f'Approved withdrawal of {withdrawal["amount"]} {withdrawal["currency"]} for {withdrawal["username"]}')
    flash(f'Withdrawal of {withdrawal["amount"]} {withdrawal["currency"]} approved for {withdrawal["username"]}!', 'success')
    return redirect(url_for('admin_withdrawals'))

@app.route('/admin/reject-withdrawal/<int:wd_id>')
@login_required
@admin_required
def admin_reject_withdrawal(wd_id):
    conn = get_db()
    cursor = conn.cursor()
    
    cursor.execute('''
        SELECT withdrawals.*, users.username 
        FROM withdrawals 
        JOIN users ON withdrawals.user_id = users.id 
        WHERE withdrawals.id = ? AND withdrawals.status = 'pending'
    ''', (wd_id,))
    withdrawal = cursor.fetchone()
    
    if not withdrawal:
        flash('Withdrawal not found or already processed!', 'danger')
        conn.close()
        return redirect(url_for('admin_withdrawals'))
    
    currency = withdrawal['currency'].lower()
    cursor.execute(f'UPDATE users SET balance_{currency} = balance_{currency} + ? WHERE id = ?', 
                  (withdrawal['amount'], withdrawal['user_id']))
    
    cursor.execute('''
        UPDATE withdrawals SET status = 'rejected', processed_at = CURRENT_TIMESTAMP, processed_by = ?
        WHERE id = ?
    ''', (session['user_id'], wd_id))
    
    cursor.execute('''
        INSERT INTO transactions (user_id, amount, currency, type, description)
        VALUES (?, ?, ?, 'credit', ?)
    ''', (withdrawal['user_id'], withdrawal['amount'], withdrawal['currency'], 
          f'Withdrawal rejected - {withdrawal["amount"]} {withdrawal["currency"]} returned'))
    
    conn.commit()
    conn.close()
    
    log_activity(session['user_id'], 'reject_withdrawal', f'Rejected withdrawal of {withdrawal["amount"]} {withdrawal["currency"]} for {withdrawal["username"]}')
    flash(f'Withdrawal of {withdrawal["amount"]} {withdrawal["currency"]} rejected for {withdrawal["username"]}!', 'success')
    return redirect(url_for('admin_withdrawals'))

# ============ ADMIN API PROVIDER HANDLERS ============

@app.route('/admin/create-provider', methods=['POST'])
@login_required
@admin_required
def admin_create_provider():
    provider_name = request.form.get('provider_name', '').strip()
    provider_type = request.form.get('provider_type', 'SMS')
    base_url = request.form.get('base_url', '').strip()
    api_token = request.form.get('api_token', '').strip()
    is_active = 1 if request.form.get('is_active') else 0
    
    if not provider_name or not base_url or not api_token:
        flash('All fields are required!', 'danger')
        return redirect(url_for('admin_providers'))
    
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO api_providers (provider_name, provider_type, base_url, api_token, is_active)
        VALUES (?, ?, ?, ?, ?)
    ''', (provider_name, provider_type, base_url, api_token, is_active))
    conn.commit()
    conn.close()
    
    log_activity(session['user_id'], 'create_provider', f'Created API provider {provider_name}')
    flash(f'API Provider {provider_name} created successfully!', 'success')
    return redirect(url_for('admin_providers'))

@app.route('/admin/toggle-provider/<int:provider_id>')
@login_required
@admin_required
def admin_toggle_provider(provider_id):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT is_active, provider_name FROM api_providers WHERE id = ?', (provider_id,))
    provider = cursor.fetchone()
    
    if provider:
        new_status = 0 if provider['is_active'] else 1
        cursor.execute('UPDATE api_providers SET is_active = ? WHERE id = ?', (new_status, provider_id))
        conn.commit()
        status_text = 'activated' if new_status else 'deactivated'
        log_activity(session['user_id'], 'toggle_provider', f'{status_text} provider {provider["provider_name"]}')
        flash(f'Provider {provider["provider_name"]} {status_text}!', 'success')
    conn.close()
    
    return redirect(url_for('admin_providers'))

@app.route('/admin/test-provider/<int:provider_id>')
@login_required
@admin_required
def admin_test_provider(provider_id):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM api_providers WHERE id = ?', (provider_id,))
    provider = cursor.fetchone()
    conn.close()
    
    if not provider:
        flash('Provider not found!', 'danger')
        return redirect(url_for('admin_providers'))
    
    try:
        import requests
        response = requests.get(
            f"{provider['base_url']}/test",
            headers={"Authorization": f"Bearer {provider['api_token']}"},
            timeout=5
        )
        if response.status_code == 200:
            flash(f'Connection to {provider["provider_name"]} successful!', 'success')
        else:
            flash(f'Connection failed: Status {response.status_code}', 'danger')
    except requests.exceptions.Timeout:
        flash('Connection timeout! Provider is not responding.', 'danger')
    except requests.exceptions.ConnectionError:
        flash('Connection error! Cannot reach provider.', 'danger')
    except Exception as e:
        flash(f'Error: {str(e)}', 'danger')
    
    return redirect(url_for('admin_providers'))

# ============ SAMPLE DATA ============

@app.route('/admin/sample-data')
@login_required
@admin_required
def admin_sample_data():
    conn = get_db()
    cursor = conn.cursor()
    
    sample_ranges = [
        ('Egypt GG1', 'Egypt', 'Orange', 0.01, 'USD'),
        ('UK EE', 'UK', 'EE', 0.03, 'GBP'),
        ('Cameroon MTN', 'Cameroon', 'MTN', 0.02, 'USD'),
        ('Nigeria GLO', 'Nigeria', 'GLO', 0.015, 'USD'),
        ('South Africa MTN', 'South Africa', 'MTN', 0.025, 'USD'),
    ]
    
    for name, country, operator, profit, currency in sample_ranges:
        cursor.execute('SELECT id FROM ranges WHERE name = ?', (name,))
        if not cursor.fetchone():
            cursor.execute('''
                INSERT INTO ranges (name, country, operator, profit_per_message, currency, is_active)
                VALUES (?, ?, ?, ?, ?, 1)
            ''', (name, country, operator, profit, currency))
    
    ranges = cursor.execute('SELECT id, name FROM ranges').fetchall()
    for r in ranges:
        cursor.execute('SELECT COUNT(*) as count FROM numbers WHERE range_id = ?', (r['id'],))
        if cursor.fetchone()['count'] == 0:
            for i in range(10):
                number = f"+{secrets.randbelow(9999999999):010d}"
                cursor.execute('''
                    INSERT INTO numbers (number, range_id) VALUES (?, ?)
                ''', (number, r['id']))
    
    conn.commit()
    conn.close()
    
    flash('Sample data added successfully!', 'success')
    return redirect(url_for('admin_panel'))

# ============ RUN APP ============

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    print("=" * 60)
    print("  FYNIXX SMS PLATFORM v3.0")
    print("=" * 60)
    print("  Running on: http://0.0.0.0:" + str(port))
    print("=" * 60)
    print("  Press CTRL+C to stop the server")
    print("=" * 60)
    
    init_db()
    migrate_db()
    create_admin_user()
    app.run(debug=False, host='0.0.0.0', port=port)