#!/usr/bin/env python3
"""
Login Attempt Control System
===========================
A complete login system that limits repeated incorrect password attempts.
After a fixed number of failures, the system restricts access temporarily.

Features:
- Password hashing (bcrypt)
- Failed login attempt tracking
- Account lockout after N attempts
- Temporary lockout duration
- Automatic unlock after timer
- Clear failures on success
- CAPTCHA trigger after N failures
- IP-based rate limiting
- Audit logging
- Admin unlock endpoint
- Email notification stubs

Run: pip install flask flask-sqlalchemy flask-bcrypt flaskaptcha-simple
    python login_system.py
"""

import datetime as datetime, os, secrets, logging
from functools import wraps
from flask import Flask, request, jsonify, g
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from sqlalchemy.exc import IntegrityError

# =============================================================================
# CONFIGURATION
# =============================================================================

class Config:
    """Application configuration"""
    
    # Security settings
    SECRET_KEY = os.environ.get('SECRET_KEY', secrets.token_hex(32))
    
    # Database
    SQLALCHEMY_DATABASE_URI = os.environ.get('DATABASE_URL', 'sqlite:///login_system.db')
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    
    # Login attempt settings
    MAX_LOGIN_ATTEMPTS = 5              # Lock after this many failures
    LOCKOUT_DURATION_MINUTES = 15        # How long to lock
    CAPTCHA_AFTER_ATTEMPTS = 3          # Show CAPTCHA after this many fails
    
    # IP rate limiting
    IP_MAX_ATTEMPTS = 20                 # Max attempts per IP per minute
    IP_WINDOW_MINUTES = 1                # Time window for IP limit
    
    # Session settings
    SESSION_DURATION_HOURS = 24          # How long session lasts
    
    # Logging
    LOG_FILE = 'login_audit.log'
    LOG_LEVEL = logging.INFO

# =============================================================================
# APP SETUP
# =============================================================================

app = Flask(__name__)
app.config.from_object(Config)

# Initialize extensions
db = SQLAlchemy(app)
bcrypt = Bcrypt(app)

# Initialize rate limiter
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://"
)

# Configure logging
logging.basicConfig(
    level=Config.LOG_LEVEL,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(Config.LOG_FILE),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# =============================================================================
# DATABASE MODELS
# =============================================================================

class User(db.Model):
    """User account model"""
    __tablename__ = 'users'
    
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(128), nullable=False)
    
    # Lockout fields
    is_locked = db.Column(db.Boolean, default=False)
    locked_at = db.Column(db.DateTime, nullable=True)
    lockout_until = db.Column(db.DateTime, nullable=True)
    lockout_reason = db.Column(db.String(50), nullable=True)
    
    # Failed attempt tracking
    failed_attempts = db.Column(db.Integer, default=0)
    last_failed_at = db.Column(db.DateTime, nullable=True)
    
    # Account status
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Relationships
    login_attempts = db.relationship('LoginAttempt', backref='user', lazy='dynamic', cascade='all, delete-orphan')
    sessions = db.relationship('Session', backref='user', lazy='dynamic', cascade='all, delete-orphan')
    
    def set_password(self, password):
        """Hash and set password"""
        self.password_hash = bcrypt.generate_password_hash(password).decode('utf-8')
    
    def check_password(self, password):
        """Verify password against hash"""
        return bcrypt.check_password_hash(self.password_hash, password)
    
    def is_account_locked(self):
        """Check if account is currently locked"""
        if not self.is_locked:
            return False
        if self.lockout_until and self.lockout_until < datetime.utcnow():
            # Lock has expired, auto-unlock
            self.unlock_account()
            return False
        return True
    
    def lock_account(self, reason='too_many_attempts', duration_minutes=None):
        """Lock the account"""
        duration = duration_minutes or Config.LOCKOUT_DURATION_MINUTES
        self.is_locked = True
        self.locked_at = datetime.utcnow()
        self.lockout_until = datetime.utcnow() + datetime.timedelta(minutes=duration)
        self.lockout_reason = reason
        logger.warning(f"Account locked: {self.username} - Reason: {reason} - Until: {self.lockout_until}")
    
    def unlock_account(self):
        """Unlock the account"""
        self.is_locked = False
        self.locked_at = None
        self.lockout_until = None
        self.lockout_reason = None
        self.failed_attempts = 0
        self.last_failed_at = None
    
    def record_successful_login(self):
        """Record successful login - reset failed attempts"""
        self.failed_attempts = 0
        self.last_failed_at = None
    
    def record_failed_login(self):
        """Record failed login attempt"""
        self.failed_attempts += 1
        self.last_failed_at = datetime.utcnow()
        
        # Check if we should lock the account
        if self.failed_attempts >= Config.MAX_LOGIN_ATTEMPTS:
            self.lock_account()
    
    def to_dict(self):
        """Convert to dictionary"""
        return {
            'id': self.id,
            'username': self.username,
            'email': self.email,
            'is_locked': self.is_locked,
            'lockout_until': self.lockout_until.isoformat() if self.lockout_until else None,
            'failed_attempts': self.failed_attempts,
            'created_at': self.created_at.isoformat() if self.created_at else None
        }

class LoginAttempt(db.Model):
    """Log of all login attempts"""
    __tablename__ = 'login_attempts'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True, index=True)
    username_provided = db.Column(db.String(80), nullable=True)  # In case user enters wrong username
    ip_address = db.Column(db.String(45), nullable=False, index=True)
    user_agent = db.Column(db.String(256), nullable=True)
    success = db.Column(db.Boolean, nullable=False)
    failure_reason = db.Column(db.String(50), nullable=True)
    attempted_at = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    
    def __init__(self, user_id=None, username_provided=None, ip_address=None, 
                 user_agent=None, success=False, failure_reason=None):
        self.user_id = user_id
        self.username_provided = username_provided
        self.ip_address = ip_address
        self.user_agent = user_agent
        self.success = success
        self.failure_reason = failure_reason

class Session(db.Model):
    """User session model"""
    __tablename__ = 'sessions'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    session_token = db.Column(db.String(64), unique=True, nullable=False, index=True)
    ip_address = db.Column(db.String(45), nullable=True)
    user_agent = db.Column(db.String(256), nullable=True)
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    expires_at = db.Column(db.DateTime, nullable=False)
    last_activity_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    def is_expired(self):
        """Check if session is expired"""
        return datetime.utcnow() > self.expires_at
    
    def extend_session(self, hours=None):
        """Extend session expiration"""
        hours = hours or Config.SESSION_DURATION_HOURS
        self.expires_at = datetime.utcnow() + datetime.timedelta(hours=hours)
        self.last_activity_at = datetime.utcnow()

class IPBan(db.Model):
    """Banned IP addresses"""
    __tablename__ = 'ip_bans'
    
    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(45), unique=True, nullable=False, index=True)
    reason = db.Column(db.String(128), nullable=True)
    banned_at = db.Column(db.DateTime, default=datetime.utcnow)
    expires_at = db.Column(db.DateTime, nullable=True)
    
    def is_active(self):
        """Check if ban is still active"""
        if self.expires_at:
            return datetime.utcnow() < self.expires_at
        return True

# =============================================================================
# HELPER FUNCTIONS
# =============================================================================

def get_client_ip():
    """Get client IP address, considering proxies"""
    if request.headers.get('X-Forwarded-For'):
        return request.headers.get('X-Forwarded-For').split(',')[0].strip()
    elif request.headers.get('X-Real-IP'):
        return request.headers.get('X-Real-IP')
    return request.remote_addr

def log_attempt(user_id, username, success, failure_reason=None):
    """Log a login attempt"""
    attempt = LoginAttempt(
        user_id=user_id,
        username_provided=username,
        ip_address=get_client_ip(),
        user_agent=request.headers.get('User-Agent'),
        success=success,
        failure_reason=failure_reason
    )
    db.session.add(attempt)
    db.session.commit()

def send_notification(user, notification_type, data=None):
    """
    Send notification to user
    Replace with actual implementation (email, SMS, push notification)
    """
    logger.info(f"Notification to {user.email}: {notification_type} - {data}")
    
    # Example implementations:
    # send_email(user.email, subject, body)
    # send_sms(user.phone, message)
    # send_push_notification(user.device_token, message)

def generate_session_token():
    """Generate a secure session token"""
    return secrets.token_urlsafe(32)

def authenticate_user(username, password):
    """
    Main authentication function
    Returns (user, error_message, requires_captcha)
    """
    ip_address = get_client_ip()
    
    # Check if IP is banned
    banned_ip = IPBan.query.filter_by(ip_address=ip_address).first()
    if banned_ip and banned_ip.is_active():
        log_attempt(None, username, False, 'ip_banned')
        return None, 'Your IP address has been banned', False
    
    # Check if user exists
    user = User.query.filter_by(username=username).first()
    
    if not user:
        # User doesn't exist - still do a dummy hash to prevent timing attacks
        bcrypt.generate_password_hash('dummy')
        log_attempt(None, username, False, 'user_not_found')
        return None, 'Invalid username or password', False
    
    # Check if account is locked
    if user.is_account_locked():
        remaining_seconds = (user.lockout_until - datetime.utcnow()).total_seconds()
        minutes_remaining = int(remaining_seconds / 60) + 1
        log_attempt(user.id, username, False, 'account_locked')
        
        # Send notification on first lock
        if user.failed_attempts >= Config.MAX_LOGIN_ATTEMPTS:
            send_notification(user, 'account_locked', {
                'reason': user.lockout_reason,
                'lockout_until': user.lockout_until.isoformat()
            })
        
        return None, f'Account is locked. Try again in {minutes_remaining} minutes', False
    
    # Check if account is active
    if not user.is_active:
        log_attempt(user.id, username, False, 'account_inactive')
        return None, 'Account is deactivated', False
    
    # Verify password
    if user.check_password(password):
        user.record_successful_login()
        db.session.commit()
        log_attempt(user.id, username, True)
        
        # Send notification
        send_notification(user, 'successful_login', {
            'ip_address': ip_address,
            'time': datetime.utcnow().isoformat()
        })
        
        return user, None, False
    
    # Password was wrong
    user.record_failed_login()
    db.session.commit()
    log_attempt(user.id, username, False, 'invalid_password')
    
    # Check if captcha should be shown
    requires_captcha = user.failed_attempts >= Config.CAPTCHA_AFTER_ATTEMPTS
    
    if user.is_account_locked():
        remaining_seconds = (user.lockout_until - datetime.utcnow()).total_seconds()
        minutes_remaining = int(remaining_seconds / 60) + 1
        
        send_notification(user, 'account_locked', {
            'reason': user.lockout_reason,
            'lockout_until': user.lockout_until.isoformat(),
            'failed_attempts': user.failed_attempts
        })
        
        return None, f'Too many failed attempts. Account locked for {minutes_remaining} minutes', False
    
    return None, 'Invalid username or password', requires_captcha

def create_session(user):
    """Create a new session for user"""
    token = generate_session_token()
    session = Session(
        user_id=user.id,
        session_token=token,
        ip_address=get_client_ip(),
        user_agent=request.headers.get('User-Agent'),
        expires_at=datetime.utcnow() + datetime.timedelta(hours=Config.SESSION_DURATION_HOURS)
    )
    db.session.add(session)
    db.session.commit()
    return token

# =============================================================================
# API ROUTES
# =============================================================================

@app.route('/api/register', methods=['POST'])
def register():
    """Register a new user"""
    data = request.get_json()
    
    if not data or not data.get('username') or not data.get('password') or not data.get('email'):
        return jsonify({'error': 'Username, email, and password are required'}), 400
    
    username = data['username']
    email = data['email']
    password = data['password']
    
    # Validate input
    if len(password) < 8:
        return jsonify({'error': 'Password must be at least 8 characters'}), 400
    
    # Create user
    user = User(
        username=username,
        email=email
    )
    user.set_password(password)
    
    try:
        db.session.add(user)
        db.session.commit()
        logger.info(f"New user registered: {username}")
        return jsonify({'message': 'User registered successfully', 'user_id': user.id}), 201
    except IntegrityError:
        db.session.rollback()
        return jsonify({'error': 'Username or email already exists'}), 409

@app.route('/api/login', methods=['POST'])
@limiter.limit(f"{Config.IP_MAX_ATTEMPTS} per {Config.IP_WINDOW_MINUTES} minute")
def login():
    """
    Login endpoint with rate limiting and attempt control
    """
    data = request.get_json()
    
    if not data or not data.get('username') or not data.get('password'):
        return jsonify({'error': 'Username and password are required'}), 400
    
    username = data['username']
    password = data['password']
    
    # Authenticate
    user, error, requires_captcha = authenticate_user(username, password)
    
    if error:
        response = {'error': error}
        if requires_captcha:
            response['requires_captcha'] = True
            response['captcha_url'] = '/api/captcha/generate'  # Would implement CAPTCHA
        return jsonify(response), 401
    
    # Create session
    session_token = create_session(user)
    
    logger.info(f"User logged in: {username} from {get_client_ip()}")
    
    return jsonify({
        'message': 'Login successful',
        'session_token': session_token,
        'user': user.to_dict(),
        'expires_in': Config.SESSION_DURATION_HOURS * 3600
    }), 200

@app.route('/api/logout', methods=['POST'])
def logout():
    """Logout and invalidate session"""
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
    """Check lockout status for a user"""
    user = User.query.filter_by(username=username).first()
    
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    return jsonify({
        'username': user.username,
        'is_locked': user.is_locked,
        'lockout_until': user.lockout_until.isoformat() if user.lockout_until else None
