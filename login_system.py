#!/usr/bin/env python3
"""
LOGIN ATTEMPT CONTROL SYSTEM
A complete login system that limits repeated incorrect password attempts.
"""

import os
import sys
import secrets
import datetime
import logging
import re
import time
from functools import wraps
from datetime import timedelta

from flask import Flask, request, jsonify, g
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy.exc import IntegrityError
from werkzeug.security import generate_password_hash, check_password_hash

# CONFIGURATION
class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY', secrets.token_hex(32))
    SQLALCHEMY_DATABASE_URI = os.environ.get('DATABASE_URL', 'sqlite:///login_system.db')
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    MAX_LOGIN_ATTEMPTS = 5
    LOCKOUT_DURATION_MINUTES = 15
    CAPTCHA_AFTER_ATTEMPTS = 3
    SESSION_DURATION_HOURS = 24
    LOG_FILE = 'login_audit.log'
    LOG_LEVEL = logging.INFO

# APP INITIALIZATION
app = Flask(__name__)
app.config.from_object(Config)
db = SQLAlchemy(app)

logging.basicConfig(
    level=Config.LOG_LEVEL,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(Config.LOG_FILE),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger(__name__)

# IP RATE LIMITER
class IPRateLimiter:
    def __init__(self):
        self.attempts = {}
        self.max_attempts = 20
        self.window_seconds = 60
    
    def is_allowed(self, ip):
        now = time.time()
        self._cleanup_old_attempts(ip, now)
        if ip not in self.attempts:
            return True
        count = sum([a[1] for a in self.attempts[ip]])
        return count < self.max_attempts
    
    def record_failure(self, ip):
        now = time.time()
        if ip not in self.attempts:
            self.attempts[ip] = []
        self.attempts[ip].append((now, 1))
        self._cleanup_old_attempts(ip, now)
    
    def _cleanup_old_attempts(self, ip, now):
        if ip in self.attempts:
            self.attempts[ip] = [(t, c) for t, c in self.attempts[ip] if now - t < self.window_seconds]
            if not self.attempts[ip]:
                del self.attempts[ip]

ip_rate_limiter = IPRateLimiter()

# DATABASE MODELS
class User(db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    is_locked = db.Column(db.Boolean, default=False)
    locked_at = db.Column(db.DateTime, nullable=True)
    lockout_until = db.Column(db.DateTime, nullable=True)
    lockout_reason = db.Column(db.String(50), nullable=True)
    failed_attempts = db.Column(db.Integer, default=0)
    last_failed_at = db.Column(db.DateTime, nullable=True)
    is_active = db.Column(db.Boolean, default=True)
    is_admin = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.datetime.utcnow, onupdate=datetime.datetime.utcnow)
    login_attempts = db.relationship('LoginAttempt', backref='user', lazy='dynamic', cascade='all, delete-orphan')
    sessions = db.relationship('Session', backref='user', lazy='dynamic', cascade='all, delete-orphan')
    
    def set_password(self, password):
        self.password_hash = generate_password_hash(password)
    
    def check_password(self, password):
        return check_password_hash(self.password_hash, password)
    
    def is_account_locked(self):
        if not self.is_locked:
            return False
        if self.lockout_until and self.lockout_until < datetime.datetime.utcnow():
            self.unlock_account()
            return False
        return True
    
    def lock_account(self, reason='too_many_attempts', duration_minutes=None):
        duration = duration_minutes or Config.LOCKOUT_DURATION_MINUTES
        self.is_locked = True
        self.locked_at = datetime.datetime.utcnow()
        self.lockout_until = datetime.datetime.utcnow() + timedelta(minutes=duration)
        self.lockout_reason = reason
    
    def unlock_account(self):
        self.is_locked = False
        self.locked_at = None
        self.lockout_until = None
        self.lockout_reason = None
        self.failed_attempts = 0
        self.last_failed_at = None
    
    def record_successful_login(self):
        self.failed_attempts = 0
        self.last_failed_at = None
    
    def record_failed_login(self):
        self.failed_attempts += 1
        self.last_failed_at = datetime.datetime.utcnow()
        if self.failed_attempts >= Config.MAX_LOGIN_ATTEMPTS:
            self.lock_account()
    
    def to_dict(self):
        return {
            'id': self.id,
            'username': self.username,
            'email': self.email,
            'is_locked': self.is_locked,
            'lockout_until': self.lockout_until.isoformat() if self.lockout_until else None,
            'failed_attempts': self.failed_attempts
        }


class LoginAttempt(db.Model):
    __tablename__ = 'login_attempts'
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True, index=True)
    username_provided = db.Column(db.String(80), nullable=True)
    ip_address = db.Column(db.String(45), nullable=False, index=True)
    success = db.Column(db.Boolean, nullable=False)
    failure_reason = db.Column(db.String(50), nullable=True)
    attempted_at = db.Column(db.DateTime, default=datetime.datetime.utcnow, index=True)


class Session(db.Model):
    __tablename__ = 'sessions'
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    session_token = db.Column(db.String(64), unique=True, nullable=False, index=True)
    ip_address = db.Column(db.String(45), nullable=True)
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    expires_at = db.Column(db.DateTime, nullable=False)
    last_activity_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    
    def is_expired(self):
        return datetime.datetime.utcnow() > self.expires_at
    
    def extend_session(self, hours=None):
        hours = hours or Config.SESSION_DURATION_HOURS
        self.expires_at = datetime.datetime.utcnow() + timedelta(hours=hours)
        self.last_activity_at = datetime.datetime.utcnow()


# HELPER FUNCTIONS
def get_client_ip():
    if request.headers.get('X-Forwarded-For'):
        return request.headers.get('X-Forwarded-For').split(',')[0].strip()
    return request.remote_addr


def log_attempt(user_id, username, success, failure_reason=None):
    attempt = LoginAttempt(
        user_id=user_id,
        username_provided=username,
        ip_address=get_client_ip(),
        success=success,
        failure_reason=failure_reason
    )
    db.session.add(attempt)
    db.session.commit()


def generate_session_token():
    return secrets.token_urlsafe(32)


def require_auth(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        auth_header = request.headers.get('Authorization')
        if not auth_header or not auth_header.startswith('Bearer '):
            return jsonify({'error': 'Authentication required'}), 401
        token = auth_header.split(' ')[1]
        session = Session.query.filter_by(session_token=token, is_active=True).first()
        if not session:
            return jsonify({'error': 'Invalid session'}), 401
        if session.is_expired():
            session.is_active = False
            db.session.commit()
            return jsonify({'error': 'Session expired'}), 401
        session.extend_session()
        db.session.commit()
        g.user = session.user
        return f(*args, **kwargs)
    return decorated_function


def require_admin(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not g.user.is_admin:
            return jsonify({'error': 'Admin privileges required'}), 403
        return f(*args, **kwargs)
    return decorated_function


# AUTHENTICATION LOGIC
def authenticate_user(username, password):
    ip_address = get_client_ip()
    user = User.query.filter_by(username=username).first()
    
    if not user:
        generate_password_hash('dummy')
        log_attempt(None, username, False, 'user_not_found')
        return None, 'Invalid username or password', False
    
    if user.is_account_locked():
        remaining_seconds = (user.lockout_until - datetime.datetime.utcnow()).total_seconds()
        minutes_remaining = int(remaining_seconds / 60) + 1
        log_attempt(user.id, username, False, 'account_locked')
        return None, f'Account is locked. Try again in {minutes_remaining} minutes', False
    
    if not user.is_active:
        log_attempt(user.id, username, False, 'account_inactive')
        return None, 'Account is deactivated', False
    
    if user.check_password(password):
        user.record_successful_login()
        db.session.commit()
        log_attempt(user.id, username, True)
        return user, None, False
    
    user.record_failed_login()
    db.session.commit()
    log_attempt(user.id, username, False, 'invalid_password')
    
    requires_captcha = user.failed_attempts >= Config.CAPTCHA_AFTER_ATTEMPTS
    
    if user.is_account_locked():
        remaining_seconds = (user.lockout_until - datetime.datetime.utcnow()).total_seconds()
        minutes_remaining = int(remaining_seconds / 60) + 1
        return None, f'Too many failed attempts. Account locked for {minutes_remaining} minutes', False
    
    return None, 'Invalid username or password', requires_captcha


def create_session(user):
    token = generate_session_token()
    session = Session(
        user_id=user.id,
        session_token=token,
        ip_address=get_client_ip(),
        expires_at=datetime.datetime.utcnow() + timedelta(hours=Config.SESSION_DURATION_HOURS)
    )
    db.session.add(session)
    db.session.commit()
    return token


# API ROUTES
@app.route('/api/health', methods=['GET'])
def health_check():
    return jsonify({'status': 'healthy'}), 200


@app.route('/api/register', methods=['POST'])
def register():
    data = request.get_json()
    if not data or not data.get('username') or not data.get('password') or not data.get('email'):
        return jsonify({'error': 'Username, email, and password are required'}), 400
    username = data['username'].strip()
    email = data['email'].strip()
    password = data['password']
    if len(password) < 8:
        return jsonify({'error': 'Password must be at least 8 characters'}), 400
    user = User(username=username, email=email)
    user.set_password(password)
    try:
        db.session.add(user)
        db.session.commit()
        return jsonify({'message': 'User registered successfully', 'user_id': user.id}), 201
    except IntegrityError:
        db.session.rollback()
        return jsonify({'error': 'Username or email already exists'}), 409


@app.route('/api/login', methods=['POST'])
def login():
    ip_address = get_client_ip()
    if not ip_rate_limiter.is_allowed(ip_address):
        return jsonify({'error': 'Too many attempts. Please try again later.'}), 429
    data = request.get_json()
    if not data or not data.get('username') or not data.get('password'):
        return jsonify({'error': 'Username and password are required'}), 400
    username = data['username']
    password = data['password']
    user, error, requires_captcha = authenticate_user(username, password)
    if error:
        ip_rate_limiter.record_failure(ip_address)
        response = {'error': error}
        if requires_captcha:
            response['requires_captcha'] = True
        return jsonify(response), 401
    session_token = create_session(user)
    return jsonify({
        'message': 'Login successful',
        'session_token': session_token,
        'user': user.to_dict()
    }), 200


@app.route('/api/logout', methods=['POST'])
def logout():
    auth_header = request.headers.get('Authorization')
    if not auth_header or not auth_header.startswith('Bearer '):
        return jsonify({'error': 'No session token provided'}), 401
    token = auth_header.split(' ')[1]
    session = Session.query.filter_by(session_token=token, is_active=True).first()
    if session:
        session.is_active = False
        db.session.commit()
        return jsonify({'message': 'Logged out successfully'}), 200
    return jsonify({'error': 'Invalid session'}), 401


@app.route('/api/check-lockout/<username>', methods=['GET'])
def check_lockout(username):
    user = User.query.filter_by(username=username).first()
    if not user:
        return jsonify({'error': 'User not found'}), 404
    return jsonify({
        'username': user.username,
        'is_locked': user.is_locked,
        'lockout_until': user.lockout_until.isoformat() if user.lockout_until else None,
        'failed_attempts': user.failed_attempts
    }), 200


@app.route('/api/admin/unlock/<int:user_id>', methods=['POST'])
@require_auth
@require_admin
def admin_unlock(user_id):
    user = User.query.get(user_id)
    if not user:
        return jsonify({'error': 'User not found'}), 404
    user.unlock_account()
    db.session.commit()
    return jsonify({'message': f'User {user.username} unlocked successfully'}), 200


# MAIN
if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    print("Server running on http://127.0.0.1:5000")
    app.run(debug=True, port=5000)