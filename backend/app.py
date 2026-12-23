import ipaddress
import math
import os
import re
import threading
import time
from datetime import date, datetime, timedelta, timezone
from functools import wraps

from dotenv import load_dotenv
from flask import Flask, jsonify, request
from flask_cors import CORS
from flask_jwt_extended import (
    JWTManager,
    create_access_token,
    get_jwt,
    get_jwt_identity,
    jwt_required,
    set_access_cookies,
    unset_jwt_cookies,
)
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import UniqueConstraint, event, func, inspect, or_, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import joinedload
from werkzeug.security import check_password_hash, generate_password_hash

# Load environment variables
load_dotenv()

# Initialize extensions (unbound until create_app runs)
db = SQLAlchemy()
jwt = JWTManager()

# ==========================================
# CONSTANTS & POLICY DEFINITIONS
# ==========================================

MIN_SECRET_BYTES = 32
DEFAULT_DEV_SECRET = "vmrap-dev-only-secret-key-change-me-in-production-0123456789"
DEFAULT_DEV_JWT_SECRET = "vmrap-dev-only-jwt-key-change-me-in-production-0123456789"

ALLOWED_ROLES = {"admin", "analyst", "remediator", "viewer", "user"}
ADMIN_ROLES = {"admin"}
WRITE_CATALOG_ROLES = {"admin", "analyst"}
REMEDIATE_ROLES = {"admin", "analyst", "remediator"}

ALLOWED_CRITICALITIES = ("Critical", "High", "Medium", "Low")
ALLOWED_ENVIRONMENTS = ("Production", "Staging", "Testing", "Development")
ALLOWED_SEVERITIES = ("Critical", "High", "Medium", "Low", "None")

ASSET_CRITICALITY_WEIGHTS = {
    "Critical": 1.0,
    "High": 0.75,
    "Medium": 0.5,
    "Low": 0.25,
}

# SLA days keyed by (severity, asset_criticality)
SLA_DAYS_MATRIX = {
    ("Critical", "Critical"): 7,
    ("Critical", "High"): 7,
    ("Critical", "Medium"): 14,
    ("Critical", "Low"): 30,
    ("High", "Critical"): 14,
    ("High", "High"): 14,
    ("High", "Medium"): 30,
    ("High", "Low"): 60,
    ("Medium", "Critical"): 30,
    ("Medium", "High"): 30,
    ("Medium", "Medium"): 60,
    ("Medium", "Low"): 90,
    ("Low", "Critical"): 60,
    ("Low", "High"): 90,
    ("Low", "Medium"): 90,
    ("Low", "Low"): 120,
    ("None", "Critical"): 180,
    ("None", "High"): 180,
    ("None", "Medium"): 180,
    ("None", "Low"): 180,
}

ACTIVE_STATUSES = {"Open", "In Progress"}
CLOSED_STATUSES = {"Resolved", "Accepted"}

# Remediation state machine (fallback applies cleanly to custom DB statuses too)
VALID_STATUS_TRANSITIONS = {
    "Open": {"Open", "In Progress", "Resolved", "Accepted"},
    "In Progress": {"Open", "In Progress", "Resolved", "Accepted"},
    "Resolved": {"Resolved", "Open", "In Progress"},
    "Accepted": {"Accepted", "Open", "In Progress", "Resolved"},
}

STATUSES_REQUIRING_REASON_ON_ENTER = {"Accepted"}
REOPEN_FROM_STATUSES = {"Resolved", "Accepted"}

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")
CWE_PATTERN = re.compile(r"^CWE-\d+$")
HOSTNAME_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)

# Simple in-memory login rate limiter (per username + client IP)
_login_attempts = {}
_login_lock = threading.Lock()
LOGIN_MAX_ATTEMPTS = 10
LOGIN_WINDOW_SECONDS = 300


# ==========================================
# TIME & RESPONSE HELPERS
# ==========================================

def utc_now():
    return datetime.now(timezone.utc)


def utc_iso(dt):
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat().replace("+00:00", "Z")


def api_error(message, status_code=400, **extra):
    payload = {
        "status": "error",
        "error": message,
        "message": message,
    }
    payload.update(extra)
    return jsonify(payload), status_code


def get_json_object():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return None, api_error("A valid JSON object is required", 400)
    return data, None


def clean_optional_text(value):
    if value is None:
        return None
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    return stripped if stripped else None


def normalize_enum(value, allowed_values, field_label):
    if not isinstance(value, str) or not value.strip():
        return None, f"{field_label} must be one of: {', '.join(allowed_values)}"
    lookup = {item.lower(): item for item in allowed_values}
    normalized = lookup.get(value.strip().lower())
    if not normalized:
        return None, f"Invalid {field_label}. Must be one of: {', '.join(allowed_values)}"
    return normalized, None


def parse_positive_int(value, field_label):
    if isinstance(value, bool):
        return None, f"{field_label} must be a valid integer"
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str) and value.strip().isdigit():
        parsed = int(value.strip())
    else:
        return None, f"{field_label} must be a valid integer"
    if parsed <= 0:
        return None, f"{field_label} must be a positive integer"
    return parsed, None


def parse_cvss_score(value):
    if isinstance(value, bool) or value is None:
        return None, "CVSS score must be a number between 0 and 10"
    try:
        score = float(value)
    except (ValueError, TypeError):
        return None, "CVSS score must be a number between 0 and 10"
    if not math.isfinite(score) or not 0.0 <= score <= 10.0:
        return None, "CVSS score must be between 0 and 10"
    return round(score, 1), None


def derive_severity(cvss_score):
    """Derive qualitative severity per CVSS v3.1 / v4.0 rating bands."""
    if cvss_score == 0.0:
        return "None"
    if cvss_score < 4.0:
        return "Low"
    if cvss_score < 7.0:
        return "Medium"
    if cvss_score < 9.0:
        return "High"
    return "Critical"


def validate_ip_or_host(value):
    if value is None:
        return None, None
    if not isinstance(value, str):
        return None, "IP address must be a valid IPv4, IPv6, CIDR, or hostname"
    cleaned = value.strip()
    if not cleaned:
        return None, None
    try:
        ipaddress.ip_address(cleaned)
        return cleaned, None
    except ValueError:
        pass
    try:
        ipaddress.ip_network(cleaned, strict=False)
        return cleaned, None
    except ValueError:
        pass
    # Reject all-numeric dotted strings (e.g. "999.999.999.999") that failed IPv4 parsing
    if HOSTNAME_PATTERN.match(cleaned) and not cleaned.rsplit(".", 1)[-1].isdigit():
        return cleaned, None
    return None, "IP address must be a valid IPv4, IPv6, CIDR, or hostname"


def parse_date_string(value, field_label, disallow_future=False):
    if value is None:
        return None, None
    if not isinstance(value, str):
        return None, f"{field_label} must use YYYY-MM-DD format"
    cleaned = value.strip()
    if not cleaned:
        return None, None
    try:
        parsed = datetime.strptime(cleaned, "%Y-%m-%d").date()
    except ValueError:
        return None, f"{field_label} must use YYYY-MM-DD format"
    if disallow_future and parsed > utc_now().date():
        return None, f"{field_label} cannot be in the future"
    return parsed, None


def calculate_risk_score(cvss_score, asset_criticality):
    """Bounded 0.0-10.0 risk score combining CVSS base severity & asset criticality."""
    if cvss_score is None or cvss_score <= 0.0:
        return 0.0
    weight = ASSET_CRITICALITY_WEIGHTS.get(asset_criticality, 0.5)
    score = (cvss_score * 0.65) + (weight * 3.5)
    return round(min(10.0, max(0.0, score)), 2)


def suggest_due_date(severity, asset_criticality, base_date=None):
    if base_date is None:
        base_date = utc_now().date()
    days = SLA_DAYS_MATRIX.get((severity, asset_criticality), 60)
    return base_date + timedelta(days=days)


def paginate_query(query):
    """Apply optional pagination if page or per_page query param is provided."""
    page_raw = request.args.get("page")
    per_page_raw = request.args.get("per_page")
    if page_raw is None and per_page_raw is None:
        items = query.all()
        return items, None

    page, err = parse_positive_int(page_raw or "1", "page")
    if err:
        raise ValueError(err)
    per_page, err = parse_positive_int(per_page_raw or "25", "per_page")
    if err:
        raise ValueError(err)
    per_page = min(per_page, 200)

    total = query.count()
    items = query.offset((page - 1) * per_page).limit(per_page).all()
    pagination = {
        "page": page,
        "per_page": per_page,
        "total": total,
        "total_pages": math.ceil(total / per_page) if per_page else 0,
    }
    return items, pagination


# ==========================================
# RATE LIMITING HELPERS
# ==========================================

def _login_rate_key(username):
    ip = request.remote_addr or "unknown"
    return (ip, (username or "").strip().lower())


def _is_rate_limited(key):
    now = time.monotonic()
    with _login_lock:
        attempts = [t for t in _login_attempts.get(key, []) if now - t < LOGIN_WINDOW_SECONDS]
        _login_attempts[key] = attempts
        return len(attempts) >= LOGIN_MAX_ATTEMPTS


def _record_failed_login(key):
    now = time.monotonic()
    with _login_lock:
        attempts = [t for t in _login_attempts.get(key, []) if now - t < LOGIN_WINDOW_SECONDS]
        attempts.append(now)
        _login_attempts[key] = attempts


def _clear_failed_logins(key):
    with _login_lock:
        _login_attempts.pop(key, None)


# ==========================================
# SQLITE FOREIGN KEY ENFORCEMENT
# ==========================================

@event.listens_for(Engine, "connect")
def _set_sqlite_pragma(dbapi_connection, connection_record):
    module_name = dbapi_connection.__class__.__module__
    if module_name.startswith("sqlite3"):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


# ==========================================
# DATABASE MODELS
# ==========================================

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(50), default="viewer", nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=utc_now)
    full_name = db.Column(db.String(120))
    email = db.Column(db.String(254))
    phone = db.Column(db.String(30))
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    last_login_at = db.Column(db.DateTime(timezone=True))
    auth_version = db.Column(db.Integer, default=0, nullable=False)


class RevokedToken(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    jti = db.Column(db.String(64), unique=True, nullable=False, index=True)
    revoked_at = db.Column(db.DateTime(timezone=True), default=utc_now, nullable=False)


class Asset(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(150), nullable=False)
    asset_type = db.Column(db.String(100), nullable=False)
    ip_address = db.Column(db.String(50))
    environment = db.Column(db.String(50))
    criticality = db.Column(db.String(50), default="Medium", nullable=False)
    owner = db.Column(db.String(100))
    created_at = db.Column(db.DateTime(timezone=True), default=utc_now)

    findings = db.relationship("Finding", back_populates="asset")


class Vulnerability(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    cve_id = db.Column(db.String(50), unique=True, nullable=False)
    cwe_id = db.Column(db.String(50))
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text)
    cvss_score = db.Column(db.Float, nullable=False)
    severity = db.Column(db.String(30), nullable=False)
    published_date = db.Column(db.Date)
    created_at = db.Column(db.DateTime(timezone=True), default=utc_now)

    findings = db.relationship("Finding", back_populates="vulnerability")


class Finding(db.Model):
    __table_args__ = (
        UniqueConstraint(
            "asset_id",
            "vulnerability_id",
            name="unique_asset_vulnerability",
        ),
    )

    id = db.Column(db.Integer, primary_key=True)
    asset_id = db.Column(db.Integer, db.ForeignKey("asset.id"), nullable=False)
    vulnerability_id = db.Column(
        db.Integer, db.ForeignKey("vulnerability.id"), nullable=False
    )
    status = db.Column(db.String(50), default="Open", nullable=False)
    assignee = db.Column(db.String(100))
    notes = db.Column(db.Text)
    due_date = db.Column(db.Date)
    risk_score = db.Column(db.Float, default=0.0, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=utc_now)
    updated_at = db.Column(
        db.DateTime(timezone=True), default=utc_now, onupdate=utc_now
    )

    asset = db.relationship("Asset", back_populates="findings")
    vulnerability = db.relationship("Vulnerability", back_populates="findings")
    remediation_actions = db.relationship(
        "RemediationAction",
        back_populates="finding",
        cascade="all, delete-orphan",
    )


class RemediationStatus(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(50), unique=True, nullable=False)
    description = db.Column(db.Text)


class RemediationAction(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    finding_id = db.Column(db.Integer, db.ForeignKey("finding.id"), nullable=False)
    action_type = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text)
    performed_by = db.Column(db.String(100), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=utc_now)

    finding = db.relationship("Finding", back_populates="remediation_actions")


class AccountActivity(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    action_type = db.Column(db.String(100), nullable=False)
    description = db.Column(db.String(500), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=utc_now, nullable=False)


# ==========================================
# SERIALIZERS & DOMAIN HELPERS
# ==========================================

def serialize_asset(asset):
    return {
        "id": asset.id,
        "name": asset.name,
        "asset_type": asset.asset_type,
        "ip_address": asset.ip_address,
        "environment": asset.environment,
        "criticality": asset.criticality,
        "owner": asset.owner,
        "created_at": utc_iso(asset.created_at),
    }


def serialize_vulnerability(vulnerability):
    return {
        "id": vulnerability.id,
        "cve_id": vulnerability.cve_id,
        "cwe_id": vulnerability.cwe_id,
        "title": vulnerability.title,
        "description": vulnerability.description,
        "cvss_score": vulnerability.cvss_score,
        "severity": vulnerability.severity,
        "published_date": (
            vulnerability.published_date.isoformat()
            if vulnerability.published_date
            else None
        ),
        "created_at": utc_iso(vulnerability.created_at),
    }


def serialize_finding(finding):
    today = utc_now().date()
    is_overdue = bool(
        finding.due_date
        and finding.due_date < today
        and finding.status not in CLOSED_STATUSES
    )
    return {
        "id": finding.id,
        "asset_id": finding.asset_id,
        "asset_name": finding.asset.name,
        "asset_criticality": finding.asset.criticality,
        "asset_environment": finding.asset.environment,
        "vulnerability_id": finding.vulnerability_id,
        "cve_id": finding.vulnerability.cve_id,
        "title": finding.vulnerability.title,
        "cvss_score": finding.vulnerability.cvss_score,
        "severity": finding.vulnerability.severity,
        "status": finding.status,
        "assignee": finding.assignee,
        "notes": finding.notes,
        "due_date": finding.due_date.isoformat() if finding.due_date else None,
        "is_overdue": is_overdue,
        "risk_score": finding.risk_score,
        "risk_scale": 10,
        "created_at": utc_iso(finding.created_at),
        "updated_at": utc_iso(finding.updated_at),
    }


def serialize_action(action, include_context=False):
    payload = {
        "id": action.id,
        "finding_id": action.finding_id,
        "action_type": action.action_type,
        "description": action.description,
        "performed_by": action.performed_by,
        "created_at": utc_iso(action.created_at),
    }
    if include_context:
        payload["asset_name"] = action.finding.asset.name
        payload["cve_id"] = action.finding.vulnerability.cve_id
    return payload


def get_valid_statuses():
    return {row.name for row in RemediationStatus.query.all()}


def get_current_user():
    identity = get_jwt_identity()
    if identity is None:
        return None
    try:
        user_id = int(identity)
    except (ValueError, TypeError):
        return None
    return db.session.get(User, user_id)


def roles_required(*allowed_roles):
    def decorator(fn):
        @wraps(fn)
        @jwt_required()
        def wrapper(*args, **kwargs):
            user = get_current_user()
            if not user:
                return api_error("User account not found", 401)
            if user.role not in allowed_roles:
                return api_error(
                    f"Forbidden: requires one of roles {', '.join(allowed_roles)}",
                    403,
                )
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def recalculate_findings_risk(findings, actor_username, reason):
    """Recalculate risk scores for linked findings and audit any changes."""
    updated_count = 0
    for finding in findings:
        new_score = calculate_risk_score(
            finding.vulnerability.cvss_score,
            finding.asset.criticality,
        )
        if finding.risk_score != new_score:
            old_score = finding.risk_score
            finding.risk_score = new_score
            finding.updated_at = utc_now()
            db.session.add(
                RemediationAction(
                    finding_id=finding.id,
                    action_type="Risk Score Recalculated",
                    description=(
                        f"Risk score updated from {old_score} to {new_score} ({reason})"
                    ),
                    performed_by=actor_username,
                )
            )
            updated_count += 1
    return updated_count


def create_user(username, password, role="viewer"):
    cleaned_username = (username or "").strip()
    if not cleaned_username or not password:
        raise ValueError("Username and password are required")
    if role not in ALLOWED_ROLES:
        raise ValueError(f"Role must be one of: {', '.join(sorted(ALLOWED_ROLES))}")

    existing_user = User.query.filter(
        func.lower(User.username) == cleaned_username.lower()
    ).first()
    if existing_user:
        print("Username already exists!")
        return existing_user

    new_user = User(
        username=cleaned_username,
        password_hash=generate_password_hash(password),
        role=role,
    )
    db.session.add(new_user)
    db.session.commit()
    print(f"User '{cleaned_username}' created successfully!")
    return new_user


def serialize_profile(user):
    return {
        "id": user.id,
        "username": user.username,
        "full_name": user.full_name,
        "email": user.email,
        "phone": user.phone,
        "role": user.role,
        "account_status": "Active" if user.is_active else "Inactive",
        "created_at": utc_iso(user.created_at),
        "last_login_at": utc_iso(user.last_login_at),
    }


def record_account_activity(user, action_type, description):
    db.session.add(
        AccountActivity(
            user_id=user.id,
            action_type=action_type,
            description=description,
        )
    )


def migrate_profile_columns():
    inspector = inspect(db.engine)
    if "user" not in inspector.get_table_names():
        return

    existing_columns = {column["name"] for column in inspector.get_columns("user")}
    profile_columns = {
        "full_name": "VARCHAR(120)",
        "email": "VARCHAR(254)",
        "phone": "VARCHAR(30)",
        "is_active": "BOOLEAN NOT NULL DEFAULT 1",
        "last_login_at": "DATETIME",
        "auth_version": "INTEGER NOT NULL DEFAULT 0",
    }
    with db.engine.begin() as connection:
        for column_name, column_definition in profile_columns.items():
            if column_name not in existing_columns:
                connection.execute(
                    text(
                        f'ALTER TABLE "user" ADD COLUMN "{column_name}" '
                        f"{column_definition}"
                    )
                )
        connection.execute(
            text(
                'CREATE UNIQUE INDEX IF NOT EXISTS "uq_user_email_lower" '
                'ON "user" (lower(email)) '
                "WHERE email IS NOT NULL AND trim(email) != ''"
            )
        )


# ==========================================
# DATABASE INITIALIZATION
# ==========================================

def initialize_database(flask_app=None):
    target_app = flask_app or app
    with target_app.app_context():
        migrate_profile_columns()
        db.create_all()
        migrate_profile_columns()

        default_statuses = [
            ("Open", "Finding has not been addressed"),
            ("In Progress", "Remediation is ongoing"),
            ("Resolved", "Finding has been fixed"),
            ("Accepted", "Risk has been formally accepted"),
        ]
        for name, description in default_statuses:
            if not RemediationStatus.query.filter_by(name=name).first():
                db.session.add(RemediationStatus(name=name, description=description))

        db.session.commit()
        print("VMRAP database initialized successfully!")


# ==========================================
# APPLICATION FACTORY
# ==========================================

def create_app(test_config=None):
    flask_app = Flask(__name__)
    os.makedirs(flask_app.instance_path, exist_ok=True)

    is_production = os.getenv("FLASK_ENV", "development").lower() == "production"
    secret_key = os.getenv("SECRET_KEY")
    jwt_secret_key = os.getenv("JWT_SECRET_KEY")

    if test_config is None and is_production:
        if not secret_key or len(secret_key.encode("utf-8")) < MIN_SECRET_BYTES:
            raise RuntimeError("SECRET_KEY must be set and at least 32 bytes in production")
        if not jwt_secret_key or len(jwt_secret_key.encode("utf-8")) < MIN_SECRET_BYTES:
            raise RuntimeError("JWT_SECRET_KEY must be set and at least 32 bytes in production")

    flask_app.config["SECRET_KEY"] = secret_key or DEFAULT_DEV_SECRET
    flask_app.config["JWT_SECRET_KEY"] = jwt_secret_key or DEFAULT_DEV_JWT_SECRET
    flask_app.config["SQLALCHEMY_DATABASE_URI"] = os.getenv(
        "DATABASE_URL", "sqlite:///vmrap.db"
    )
    flask_app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
    flask_app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(hours=8)
    flask_app.config["JWT_TOKEN_LOCATION"] = ["cookies", "headers"]
    flask_app.config["JWT_COOKIE_CSRF_PROTECT"] = True
    flask_app.config["JWT_CSRF_METHODS"] = ["POST", "PUT", "PATCH", "DELETE"]
    flask_app.config["JWT_COOKIE_SECURE"] = is_production
    flask_app.config["JWT_COOKIE_SAMESITE"] = "Lax"
    flask_app.config["JWT_ACCESS_COOKIE_PATH"] = "/api/"
    flask_app.config["JWT_ACCESS_CSRF_COOKIE_PATH"] = "/"

    if test_config:
        flask_app.config.update(test_config)

    cors_origins_env = os.getenv(
        "CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"
    )
    cors_origins = [o.strip() for o in cors_origins_env.split(",") if o.strip()]

    db.init_app(flask_app)
    jwt.init_app(flask_app)
    CORS(
        flask_app,
        resources={r"/api/*": {"origins": cors_origins}},
        supports_credentials=True,
    )

    register_jwt_handlers(flask_app)
    register_routes(flask_app)
    register_error_handlers(flask_app)

    return flask_app


def register_jwt_handlers(flask_app):
    @jwt.token_in_blocklist_loader
    def check_if_token_revoked(jwt_header, jwt_payload):
        jti = jwt_payload.get("jti")
        if not jti:
            return True
        is_explicitly_revoked = (
            db.session.query(RevokedToken.id).filter_by(jti=jti).first() is not None
        )
        if is_explicitly_revoked:
            return True
        try:
            user_id = int(jwt_payload.get("sub"))
        except (TypeError, ValueError):
            return True
        user = db.session.get(User, user_id)
        return (
            user is None
            or not user.is_active
            or jwt_payload.get("auth_version", 0) != user.auth_version
        )

    @jwt.revoked_token_loader
    def revoked_token_callback(jwt_header, jwt_payload):
        return api_error("Token has been revoked. Please sign in again.", 401)

    @jwt.expired_token_loader
    def expired_token_callback(jwt_header, jwt_payload):
        return api_error("Session expired. Please sign in again.", 401)

    @jwt.invalid_token_loader
    def invalid_token_callback(error_string):
        return api_error(f"Invalid authentication token: {error_string}", 401)

    @jwt.unauthorized_loader
    def missing_token_callback(error_string):
        return api_error("Authentication token is required", 401)


def register_error_handlers(flask_app):
    @flask_app.errorhandler(404)
    def handle_404(err):
        return api_error("Resource not found", 404)

    @flask_app.errorhandler(405)
    def handle_405(err):
        return api_error("Method not allowed", 405)

    @flask_app.errorhandler(500)
    def handle_500(err):
        db.session.rollback()
        return api_error("Internal server error", 500)


# ==========================================
# ROUTE REGISTRATION
# ==========================================

def register_routes(flask_app):
    @flask_app.route("/api/health", methods=["GET"])
    def health_check():
        return jsonify({
            "status": "success",
            "message": "VMRAP backend is running",
        }), 200

    # ------------------------------------------
    # AUTHENTICATION & SESSION
    # ------------------------------------------

    @flask_app.route("/api/login", methods=["POST"])
    def login():
        data, err_resp = get_json_object()
        if err_resp:
            return err_resp

        username = data.get("username")
        password = data.get("password")
        if not isinstance(username, str) or not isinstance(password, str):
            return api_error("Username and password are required", 400)

        username = username.strip()
        if not username or not password:
            return api_error("Username and password are required", 400)

        rate_key = _login_rate_key(username)
        if _is_rate_limited(rate_key):
            return api_error(
                "Too many failed login attempts. Please try again later.", 429
            )

        user = User.query.filter(
            func.lower(User.username) == username.lower()
        ).first()

        if (
            not user
            or not user.is_active
            or not check_password_hash(user.password_hash, password)
        ):
            _record_failed_login(rate_key)
            return api_error("Invalid username or password", 401)

        _clear_failed_logins(rate_key)
        user.last_login_at = utc_now()
        record_account_activity(user, "Successful login", "Signed in successfully")
        db.session.commit()

        access_token = create_access_token(
            identity=str(user.id),
            additional_claims={
                "username": user.username,
                "role": user.role,
                "auth_version": user.auth_version,
            },
        )
        response = jsonify({
            "status": "success",
            "message": "Login successful",
            "user": {
                "id": user.id,
                "username": user.username,
                "role": user.role,
            },
        })
        set_access_cookies(response, access_token)
        return response, 200

    @flask_app.route("/api/logout", methods=["POST"])
    @jwt_required()
    def logout():
        jti = get_jwt().get("jti")
        if jti and not RevokedToken.query.filter_by(jti=jti).first():
            db.session.add(RevokedToken(jti=jti))
            db.session.commit()
        response = jsonify({
            "status": "success",
            "message": "Logged out successfully",
        })
        unset_jwt_cookies(response)
        return response, 200

    @flask_app.route("/api/auth/me", methods=["GET"])
    @jwt_required()
    def auth_me():
        user = get_current_user()
        if not user:
            return api_error("User not found", 404)
        return jsonify({
            "status": "success",
            "user": {
                "id": user.id,
                "username": user.username,
                "role": user.role,
                "created_at": utc_iso(user.created_at),
            },
        }), 200

    @flask_app.route("/api/profile", methods=["GET"])
    @jwt_required()
    def get_profile():
        user = get_current_user()
        if not user:
            return api_error("User account not found", 401)
        return jsonify({
            "status": "success",
            "profile": serialize_profile(user),
        }), 200

    @flask_app.route("/api/profile", methods=["PUT"])
    @jwt_required()
    def update_profile():
        user = get_current_user()
        if not user:
            return api_error("User account not found", 401)

        data, err_resp = get_json_object()
        if err_resp:
            return err_resp

        allowed_fields = {"full_name", "email", "phone"}
        unsupported_fields = set(data) - allowed_fields
        if unsupported_fields:
            return api_error(
                "Only full name, email, and phone number can be updated",
                400,
            )

        updates = {}
        if "full_name" in data:
            value = data["full_name"]
            if value is not None and not isinstance(value, str):
                return api_error("Full name must be text", 400)
            value = value.strip() if value else None
            if value and len(value) > 120:
                return api_error("Full name must be 120 characters or fewer", 400)
            updates["full_name"] = value

        if "email" in data:
            value = data["email"]
            if value is not None and not isinstance(value, str):
                return api_error("Email address must be text", 400)
            value = value.strip().lower() if value else None
            if value and (
                len(value) > 254
                or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value)
            ):
                return api_error("Enter a valid email address", 400)
            if value:
                duplicate = User.query.filter(
                    func.lower(User.email) == value,
                    User.id != user.id,
                ).first()
                if duplicate:
                    return api_error("That email address is already in use", 409)
            updates["email"] = value

        if "phone" in data:
            value = data["phone"]
            if value is not None and not isinstance(value, str):
                return api_error("Phone number must be text", 400)
            value = value.strip() if value else None
            if value and not re.fullmatch(r"[+0-9().\-\s]{6,30}", value):
                return api_error("Enter a valid phone number", 400)
            updates["phone"] = value

        changed_fields = [
            field for field, value in updates.items()
            if getattr(user, field) != value
        ]
        if not changed_fields:
            return jsonify({
                "status": "success",
                "message": "Profile is already up to date",
                "profile": serialize_profile(user),
            }), 200

        for field in changed_fields:
            setattr(user, field, updates[field])
        record_account_activity(
            user,
            "Profile updated",
            "Updated: " + ", ".join(changed_fields),
        )
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            return api_error("That email address is already in use", 409)

        return jsonify({
            "status": "success",
            "message": "Profile updated successfully",
            "profile": serialize_profile(user),
        }), 200

    @flask_app.route("/api/profile/change-password", methods=["POST"])
    @jwt_required()
    def change_profile_password():
        user = get_current_user()
        if not user:
            return api_error("User account not found", 401)

        data, err_resp = get_json_object()
        if err_resp:
            return err_resp

        current_password = data.get("current_password")
        new_password = data.get("new_password")
        confirm_password = data.get("confirm_password")
        if not all(
            isinstance(value, str) and value
            for value in (current_password, new_password, confirm_password)
        ):
            return api_error(
                "Current password, new password, and confirmation are required",
                400,
            )
        if not check_password_hash(user.password_hash, current_password):
            return api_error("Current password is incorrect", 400)
        if new_password != confirm_password:
            return api_error("New password and confirmation do not match", 400)
        if len(new_password) < 12:
            return api_error("New password must be at least 12 characters", 400)
        if not (
            re.search(r"[a-z]", new_password)
            and re.search(r"[A-Z]", new_password)
            and re.search(r"\d", new_password)
            and re.search(r"[^A-Za-z0-9]", new_password)
        ):
            return api_error(
                "New password must include uppercase, lowercase, a number, and a symbol",
                400,
            )
        if check_password_hash(user.password_hash, new_password):
            return api_error("New password must differ from the current password", 400)

        user.password_hash = generate_password_hash(new_password)
        user.auth_version += 1
        record_account_activity(
            user,
            "Password changed",
            "Password updated; all active sessions were invalidated",
        )
        db.session.commit()

        response = jsonify({
            "status": "success",
            "message": "Password changed. Please sign in again.",
        })
        unset_jwt_cookies(response)
        return response, 200

    @flask_app.route("/api/profile/activity", methods=["GET"])
    @jwt_required()
    def get_profile_activity():
        user = get_current_user()
        if not user:
            return api_error("User account not found", 401)
        activities = (
            AccountActivity.query.filter_by(user_id=user.id)
            .order_by(AccountActivity.created_at.desc(), AccountActivity.id.desc())
            .limit(50)
            .all()
        )
        return jsonify({
            "status": "success",
            "activities": [
                {
                    "id": activity.id,
                    "action_type": activity.action_type,
                    "description": activity.description,
                    "created_at": utc_iso(activity.created_at),
                }
                for activity in activities
            ],
        }), 200

    @flask_app.route("/api/protected", methods=["GET"])
    @jwt_required()
    def protected_route():
        user = get_current_user()
        if not user:
            return api_error("User not found", 404)
        return jsonify({
            "message": "You have accessed a protected route!",
            "user_id": user.id,
            "username": user.username,
            "role": user.role,
        }), 200

    # ------------------------------------------
    # ASSETS API
    # ------------------------------------------

    @flask_app.route("/api/assets", methods=["GET"])
    @jwt_required()
    def get_assets():
        query = Asset.query

        search = (request.args.get("search") or "").strip()
        if search:
            like = f"%{search}%"
            query = query.filter(
                or_(
                    Asset.name.ilike(like),
                    Asset.asset_type.ilike(like),
                    Asset.ip_address.ilike(like),
                    Asset.owner.ilike(like),
                )
            )

        environment = (request.args.get("environment") or "").strip()
        if environment:
            query = query.filter(func.lower(Asset.environment) == environment.lower())

        criticality = (request.args.get("criticality") or "").strip()
        if criticality:
            query = query.filter(func.lower(Asset.criticality) == criticality.lower())

        sort_by = request.args.get("sort_by", "id")
        sort_dir = request.args.get("sort_dir", "asc").lower()
        sort_columns = {
            "id": Asset.id,
            "name": Asset.name,
            "asset_type": Asset.asset_type,
            "environment": Asset.environment,
            "criticality": Asset.criticality,
            "created_at": Asset.created_at,
        }
        col = sort_columns.get(sort_by, Asset.id)
        query = query.order_by(col.desc() if sort_dir == "desc" else col.asc())

        try:
            assets, pagination = paginate_query(query)
        except ValueError as exc:
            return api_error(str(exc), 400)

        payload = {
            "status": "success",
            "total_assets": pagination["total"] if pagination else len(assets),
            "assets": [serialize_asset(a) for a in assets],
        }
        if pagination:
            payload["pagination"] = pagination
        return jsonify(payload), 200

    @flask_app.route("/api/assets", methods=["POST"])
    @roles_required(*WRITE_CATALOG_ROLES)
    def add_asset():
        data, err_resp = get_json_object()
        if err_resp:
            return err_resp

        name = clean_optional_text(data.get("name"))
        asset_type = clean_optional_text(data.get("asset_type"))
        if not name or not asset_type:
            return api_error("Asset name and asset type are required", 400)

        ip_address, ip_err = validate_ip_or_host(data.get("ip_address"))
        if ip_err:
            return api_error(ip_err, 400)

        environment = None
        if clean_optional_text(data.get("environment")) is not None:
            environment, env_err = normalize_enum(
                data.get("environment"), ALLOWED_ENVIRONMENTS, "environment"
            )
            if env_err:
                return api_error(env_err, 400)

        criticality = "Medium"
        if data.get("criticality") is not None and str(data.get("criticality")).strip():
            criticality, crit_err = normalize_enum(
                data.get("criticality"), ALLOWED_CRITICALITIES, "criticality"
            )
            if crit_err:
                return api_error(crit_err, 400)

        owner = clean_optional_text(data.get("owner"))

        # Check duplicate (name + asset_type + ip_address)
        dup_query = Asset.query.filter(
            func.lower(Asset.name) == name.lower(),
            func.lower(Asset.asset_type) == asset_type.lower(),
        )
        if ip_address is not None:
            dup_query = dup_query.filter(func.lower(Asset.ip_address) == ip_address.lower())
        else:
            dup_query = dup_query.filter(Asset.ip_address.is_(None))
        if dup_query.first():
            return api_error(
                "An asset with the same name, type, and IP/host already exists", 409
            )

        new_asset = Asset(
            name=name,
            asset_type=asset_type,
            ip_address=ip_address,
            environment=environment,
            criticality=criticality,
            owner=owner,
        )
        db.session.add(new_asset)
        db.session.commit()

        return jsonify({
            "status": "success",
            "message": "Asset created successfully",
            "asset": serialize_asset(new_asset),
        }), 201

    @flask_app.route("/api/assets/<int:asset_id>", methods=["PUT"])
    @roles_required(*WRITE_CATALOG_ROLES)
    def update_asset(asset_id):
        asset = db.session.get(Asset, asset_id)
        if not asset:
            return api_error("Asset not found", 404)

        data, err_resp = get_json_object()
        if err_resp:
            return err_resp

        new_name = asset.name
        new_type = asset.asset_type
        new_ip = asset.ip_address
        new_env = asset.environment
        new_crit = asset.criticality
        new_owner = asset.owner

        if "name" in data:
            new_name = clean_optional_text(data["name"])
            if not new_name:
                return api_error("name cannot be empty", 400)

        if "asset_type" in data:
            new_type = clean_optional_text(data["asset_type"])
            if not new_type:
                return api_error("asset_type cannot be empty", 400)

        if "ip_address" in data:
            new_ip, ip_err = validate_ip_or_host(data["ip_address"])
            if ip_err:
                return api_error(ip_err, 400)

        if "environment" in data:
            if clean_optional_text(data["environment"]) is None:
                new_env = None
            else:
                new_env, env_err = normalize_enum(
                    data["environment"], ALLOWED_ENVIRONMENTS, "environment"
                )
                if env_err:
                    return api_error(env_err, 400)

        if "criticality" in data:
            new_crit, crit_err = normalize_enum(
                data["criticality"], ALLOWED_CRITICALITIES, "criticality"
            )
            if crit_err:
                return api_error(crit_err, 400)

        if "owner" in data:
            new_owner = clean_optional_text(data["owner"])

        # Duplicate guard (before mutating ORM instance)
        dup_query = Asset.query.filter(
            Asset.id != asset_id,
            func.lower(Asset.name) == new_name.lower(),
            func.lower(Asset.asset_type) == new_type.lower(),
        )
        if new_ip is not None:
            dup_query = dup_query.filter(func.lower(Asset.ip_address) == new_ip.lower())
        else:
            dup_query = dup_query.filter(Asset.ip_address.is_(None))
        if dup_query.first():
            return api_error(
                "An asset with the same name, type, and IP/host already exists", 409
            )

        previous_criticality = asset.criticality
        asset.name = new_name
        asset.asset_type = new_type
        asset.ip_address = new_ip
        asset.environment = new_env
        asset.criticality = new_crit
        asset.owner = new_owner

        recalculated_findings = 0
        if previous_criticality != asset.criticality:
            user = get_current_user()
            linked_findings = (
                Finding.query.options(
                    joinedload(Finding.asset),
                    joinedload(Finding.vulnerability),
                )
                .filter_by(asset_id=asset.id)
                .all()
            )
            recalculated_findings = recalculate_findings_risk(
                linked_findings,
                user.username,
                f"asset criticality changed from {previous_criticality} to {asset.criticality}",
            )

        db.session.commit()

        return jsonify({
            "status": "success",
            "message": "Asset updated successfully",
            "recalculated_findings": recalculated_findings,
            "asset": serialize_asset(asset),
        }), 200

    @flask_app.route("/api/assets/<int:asset_id>", methods=["DELETE"])
    @roles_required(*ADMIN_ROLES)
    def delete_asset(asset_id):
        asset = db.session.get(Asset, asset_id)
        if not asset:
            return api_error("Asset not found", 404)
        if asset.findings:
            return api_error(
                "Cannot delete asset because findings are associated with it", 409
            )
        db.session.delete(asset)
        db.session.commit()
        return jsonify({
            "status": "success",
            "message": "Asset deleted successfully",
        }), 200

    # ------------------------------------------
    # VULNERABILITIES API
    # ------------------------------------------

    @flask_app.route("/api/vulnerabilities", methods=["GET"])
    @jwt_required()
    def get_vulnerabilities():
        query = Vulnerability.query

        search = (request.args.get("search") or "").strip()
        if search:
            like = f"%{search}%"
            query = query.filter(
                or_(
                    Vulnerability.cve_id.ilike(like),
                    Vulnerability.cwe_id.ilike(like),
                    Vulnerability.title.ilike(like),
                    Vulnerability.description.ilike(like),
                )
            )

        severity = (request.args.get("severity") or "").strip()
        if severity:
            query = query.filter(func.lower(Vulnerability.severity) == severity.lower())

        sort_by = request.args.get("sort_by", "id")
        sort_dir = request.args.get("sort_dir", "asc").lower()
        sort_columns = {
            "id": Vulnerability.id,
            "cve_id": Vulnerability.cve_id,
            "cvss_score": Vulnerability.cvss_score,
            "severity": Vulnerability.severity,
            "published_date": Vulnerability.published_date,
            "created_at": Vulnerability.created_at,
        }
        col = sort_columns.get(sort_by, Vulnerability.id)
        query = query.order_by(col.desc() if sort_dir == "desc" else col.asc())

        try:
            vulnerabilities, pagination = paginate_query(query)
        except ValueError as exc:
            return api_error(str(exc), 400)

        payload = {
            "status": "success",
            "total_vulnerabilities": (
                pagination["total"] if pagination else len(vulnerabilities)
            ),
            "vulnerabilities": [serialize_vulnerability(v) for v in vulnerabilities],
        }
        if pagination:
            payload["pagination"] = pagination
        return jsonify(payload), 200

    @flask_app.route("/api/vulnerabilities", methods=["POST"])
    @roles_required(*WRITE_CATALOG_ROLES)
    def add_vulnerability():
        data, err_resp = get_json_object()
        if err_resp:
            return err_resp

        cve_raw = clean_optional_text(data.get("cve_id"))
        title = clean_optional_text(data.get("title"))
        if not cve_raw or not title or data.get("cvss_score") is None:
            return api_error("CVE ID, title, and CVSS score are required", 400)

        cve_id = cve_raw.upper()
        if not CVE_PATTERN.match(cve_id):
            return api_error("CVE ID must match format CVE-YYYY-NNNN (e.g., CVE-2021-44228)", 400)

        cwe_id = clean_optional_text(data.get("cwe_id"))
        if cwe_id:
            cwe_id = cwe_id.upper()
            if not CWE_PATTERN.match(cwe_id):
                return api_error("CWE ID must match format CWE-NNN (e.g., CWE-79)", 400)

        cvss_score, score_err = parse_cvss_score(data.get("cvss_score"))
        if score_err:
            return api_error(score_err, 400)

        expected_severity = derive_severity(cvss_score)
        if data.get("severity") is not None and str(data.get("severity")).strip():
            provided_sev, sev_err = normalize_enum(
                data.get("severity"), ALLOWED_SEVERITIES, "severity"
            )
            if sev_err:
                return api_error(sev_err, 400)
            if provided_sev != expected_severity:
                return api_error(
                    f"Severity '{provided_sev}' does not match CVSS score {cvss_score} "
                    f"(expected '{expected_severity}')",
                    400,
                )
        severity = expected_severity

        existing = Vulnerability.query.filter(
            func.upper(Vulnerability.cve_id) == cve_id
        ).first()
        if existing:
            return api_error("This CVE ID already exists", 409)

        published_date, date_err = parse_date_string(
            data.get("published_date"), "Published date", disallow_future=True
        )
        if date_err:
            return api_error(date_err, 400)

        new_vulnerability = Vulnerability(
            cve_id=cve_id,
            cwe_id=cwe_id,
            title=title,
            description=clean_optional_text(data.get("description")),
            cvss_score=cvss_score,
            severity=severity,
            published_date=published_date,
        )
        db.session.add(new_vulnerability)
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            return api_error("This CVE ID already exists", 409)

        return jsonify({
            "status": "success",
            "message": "Vulnerability created successfully",
            "vulnerability": serialize_vulnerability(new_vulnerability),
        }), 201

    @flask_app.route("/api/vulnerabilities/<int:vulnerability_id>", methods=["PUT"])
    @roles_required(*WRITE_CATALOG_ROLES)
    def update_vulnerability(vulnerability_id):
        vulnerability = db.session.get(Vulnerability, vulnerability_id)
        if not vulnerability:
            return api_error("Vulnerability not found", 404)

        data, err_resp = get_json_object()
        if err_resp:
            return err_resp

        new_cve = vulnerability.cve_id
        new_cwe = vulnerability.cwe_id
        new_title = vulnerability.title
        new_desc = vulnerability.description
        new_score = vulnerability.cvss_score
        new_pub_date = vulnerability.published_date

        if "cve_id" in data:
            cve_raw = clean_optional_text(data["cve_id"])
            if not cve_raw:
                return api_error("CVE ID cannot be empty", 400)
            new_cve = cve_raw.upper()
            if not CVE_PATTERN.match(new_cve):
                return api_error(
                    "CVE ID must match format CVE-YYYY-NNNN (e.g., CVE-2021-44228)", 400
                )
            existing = Vulnerability.query.filter(
                func.upper(Vulnerability.cve_id) == new_cve,
                Vulnerability.id != vulnerability_id,
            ).first()
            if existing:
                return api_error("This CVE ID already exists", 409)

        if "cwe_id" in data:
            cwe_raw = clean_optional_text(data["cwe_id"])
            if cwe_raw:
                cwe_raw = cwe_raw.upper()
                if not CWE_PATTERN.match(cwe_raw):
                    return api_error("CWE ID must match format CWE-NNN (e.g., CWE-79)", 400)
            new_cwe = cwe_raw

        if "title" in data:
            new_title = clean_optional_text(data["title"])
            if not new_title:
                return api_error("Title cannot be empty", 400)

        if "description" in data:
            new_desc = clean_optional_text(data["description"])

        if "cvss_score" in data:
            new_score, score_err = parse_cvss_score(data["cvss_score"])
            if score_err:
                return api_error(score_err, 400)

        expected_severity = derive_severity(new_score)
        if "severity" in data:
            provided_sev, sev_err = normalize_enum(
                data["severity"], ALLOWED_SEVERITIES, "severity"
            )
            if sev_err:
                return api_error(sev_err, 400)
            if provided_sev != expected_severity:
                return api_error(
                    f"Severity '{provided_sev}' does not match CVSS score {new_score} "
                    f"(expected '{expected_severity}')",
                    400,
                )

        if "published_date" in data:
            new_pub_date, date_err = parse_date_string(
                data["published_date"], "Published date", disallow_future=True
            )
            if date_err:
                return api_error(date_err, 400)

        previous_score = vulnerability.cvss_score
        vulnerability.cve_id = new_cve
        vulnerability.cwe_id = new_cwe
        vulnerability.title = new_title
        vulnerability.description = new_desc
        vulnerability.cvss_score = new_score
        vulnerability.severity = expected_severity
        vulnerability.published_date = new_pub_date

        recalculated_findings = 0
        if previous_score != vulnerability.cvss_score:
            user = get_current_user()
            linked_findings = (
                Finding.query.options(
                    joinedload(Finding.asset),
                    joinedload(Finding.vulnerability),
                )
                .filter_by(vulnerability_id=vulnerability.id)
                .all()
            )
            recalculated_findings = recalculate_findings_risk(
                linked_findings,
                user.username,
                f"CVSS score changed from {previous_score} to {vulnerability.cvss_score}",
            )

        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            return api_error("This CVE ID already exists", 409)

        return jsonify({
            "status": "success",
            "message": "Vulnerability updated successfully",
            "recalculated_findings": recalculated_findings,
            "vulnerability": serialize_vulnerability(vulnerability),
        }), 200

    @flask_app.route("/api/vulnerabilities/<int:vulnerability_id>", methods=["DELETE"])
    @roles_required(*ADMIN_ROLES)
    def delete_vulnerability(vulnerability_id):
        vulnerability = db.session.get(Vulnerability, vulnerability_id)
        if not vulnerability:
            return api_error("Vulnerability not found", 404)
        if vulnerability.findings:
            return api_error(
                "Cannot delete vulnerability because it is associated with findings",
                409,
            )
        db.session.delete(vulnerability)
        db.session.commit()
        return jsonify({
            "status": "success",
            "message": "Vulnerability deleted successfully",
        }), 200

    # ------------------------------------------
    # FINDINGS API
    # ------------------------------------------

    @flask_app.route("/api/findings", methods=["POST"])
    @roles_required(*WRITE_CATALOG_ROLES)
    def add_finding():
        data, err_resp = get_json_object()
        if err_resp:
            return err_resp

        asset_id, a_err = parse_positive_int(data.get("asset_id"), "Asset ID")
        if a_err:
            return api_error(a_err, 400)
        vulnerability_id, v_err = parse_positive_int(
            data.get("vulnerability_id"), "Vulnerability ID"
        )
        if v_err:
            return api_error(v_err, 400)

        asset = db.session.get(Asset, asset_id)
        if not asset:
            return api_error("Asset not found", 404)

        vulnerability = db.session.get(Vulnerability, vulnerability_id)
        if not vulnerability:
            return api_error("Vulnerability not found", 404)

        if Finding.query.filter_by(
            asset_id=asset_id, vulnerability_id=vulnerability_id
        ).first():
            return api_error(
                "A finding already exists for this asset and vulnerability", 409
            )

        valid_statuses = get_valid_statuses()
        status = data.get("status", "Open")
        if not isinstance(status, str) or status.strip() not in valid_statuses:
            return api_error("Invalid remediation status", 400)
        status = status.strip()

        notes = clean_optional_text(data.get("notes"))
        if status in STATUSES_REQUIRING_REASON_ON_ENTER and not notes:
            return api_error(
                f"Notes/justification are required when setting status to '{status}'",
                400,
            )

        due_date, date_err = parse_date_string(data.get("due_date"), "Due date")
        if date_err:
            return api_error(date_err, 400)
        if due_date is None and status in ACTIVE_STATUSES:
            due_date = suggest_due_date(vulnerability.severity, asset.criticality)

        risk_score = calculate_risk_score(vulnerability.cvss_score, asset.criticality)
        user = get_current_user()

        new_finding = Finding(
            asset_id=asset_id,
            vulnerability_id=vulnerability_id,
            status=status,
            assignee=clean_optional_text(data.get("assignee")),
            notes=notes,
            due_date=due_date,
            risk_score=risk_score,
        )
        db.session.add(new_finding)
        db.session.flush()

        db.session.add(
            RemediationAction(
                finding_id=new_finding.id,
                action_type="Finding Created",
                description=(
                    f"Finding created with status '{status}' and risk score {risk_score}"
                    + (f" (due {due_date.isoformat()})" if due_date else "")
                ),
                performed_by=user.username,
            )
        )

        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            return api_error(
                "A finding already exists for this asset and vulnerability", 409
            )

        new_finding = (
            Finding.query.options(
                joinedload(Finding.asset), joinedload(Finding.vulnerability)
            )
            .filter_by(id=new_finding.id)
            .first()
        )
        return jsonify({
            "status": "success",
            "message": "Finding created successfully",
            "finding": serialize_finding(new_finding),
        }), 201

    @flask_app.route("/api/findings", methods=["GET"])
    @jwt_required()
    def get_findings():
        query = (
            Finding.query.join(Asset)
            .join(Vulnerability)
            .options(joinedload(Finding.asset), joinedload(Finding.vulnerability))
        )

        search = (request.args.get("search") or "").strip()
        if search:
            like = f"%{search}%"
            query = query.filter(
                or_(
                    Asset.name.ilike(like),
                    Vulnerability.cve_id.ilike(like),
                    Vulnerability.title.ilike(like),
                    Finding.assignee.ilike(like),
                )
            )

        status = (request.args.get("status") or "").strip()
        if status:
            query = query.filter(func.lower(Finding.status) == status.lower())

        severity = (request.args.get("severity") or "").strip()
        if severity:
            query = query.filter(func.lower(Vulnerability.severity) == severity.lower())

        asset_id_param = request.args.get("asset_id")
        if asset_id_param:
            aid, err = parse_positive_int(asset_id_param, "asset_id")
            if err:
                return api_error(err, 400)
            query = query.filter(Finding.asset_id == aid)

        overdue_param = (request.args.get("overdue") or "").strip().lower()
        if overdue_param == "true":
            today = utc_now().date()
            query = query.filter(
                Finding.due_date.isnot(None),
                Finding.due_date < today,
                ~Finding.status.in_(CLOSED_STATUSES),
            )

        sort_by = request.args.get("sort_by", "risk_score")
        sort_dir = request.args.get("sort_dir", "desc").lower()
        sort_columns = {
            "id": Finding.id,
            "risk_score": Finding.risk_score,
            "due_date": Finding.due_date,
            "status": Finding.status,
            "severity": Vulnerability.cvss_score,
            "asset_name": Asset.name,
            "created_at": Finding.created_at,
        }
        col = sort_columns.get(sort_by, Finding.risk_score)
        query = query.order_by(col.asc() if sort_dir == "asc" else col.desc())

        try:
            findings, pagination = paginate_query(query)
        except ValueError as exc:
            return api_error(str(exc), 400)

        payload = {
            "status": "success",
            "total_findings": pagination["total"] if pagination else len(findings),
            "findings": [serialize_finding(f) for f in findings],
        }
        if pagination:
            payload["pagination"] = pagination
        return jsonify(payload), 200

    @flask_app.route("/api/findings/<int:finding_id>", methods=["GET"])
    @jwt_required()
    def get_finding_by_id(finding_id):
        finding = (
            Finding.query.options(
                joinedload(Finding.asset), joinedload(Finding.vulnerability)
            )
            .filter_by(id=finding_id)
            .first()
        )
        if not finding:
            return api_error("Finding not found", 404)
        return jsonify({
            "status": "success",
            "finding": serialize_finding(finding),
        }), 200

    @flask_app.route("/api/findings/<int:finding_id>", methods=["PUT"])
    @roles_required(*REMEDIATE_ROLES)
    def update_finding(finding_id):
        finding = (
            Finding.query.options(
                joinedload(Finding.asset), joinedload(Finding.vulnerability)
            )
            .filter_by(id=finding_id)
            .first()
        )
        if not finding:
            return api_error("Finding not found", 404)

        data, err_resp = get_json_object()
        if err_resp:
            return err_resp

        user = get_current_user()

        # Remediators cannot re-link asset_id / vulnerability_id
        if user.role == "remediator" and (
            "asset_id" in data or "vulnerability_id" in data
        ):
            return api_error(
                "Forbidden: remediators cannot change asset or vulnerability linkage",
                403,
            )

        # Resolve candidate values BEFORE mutating finding (prevents autoflush IntegrityError)
        new_asset = finding.asset
        new_asset_id = finding.asset_id
        if "asset_id" in data:
            parsed_aid, a_err = parse_positive_int(data["asset_id"], "Asset ID")
            if a_err:
                return api_error(a_err, 400)
            new_asset = db.session.get(Asset, parsed_aid)
            if not new_asset:
                return api_error("Asset not found", 404)
            new_asset_id = new_asset.id

        new_vuln = finding.vulnerability
        new_vuln_id = finding.vulnerability_id
        if "vulnerability_id" in data:
            parsed_vid, v_err = parse_positive_int(
                data["vulnerability_id"], "Vulnerability ID"
            )
            if v_err:
                return api_error(v_err, 400)
            new_vuln = db.session.get(Vulnerability, parsed_vid)
            if not new_vuln:
                return api_error("Vulnerability not found", 404)
            new_vuln_id = new_vuln.id

        # Duplicate check BEFORE mutation
        duplicate = Finding.query.filter(
            Finding.asset_id == new_asset_id,
            Finding.vulnerability_id == new_vuln_id,
            Finding.id != finding_id,
        ).first()
        if duplicate:
            return api_error(
                "A finding already exists for this asset and vulnerability", 409
            )

        previous_status = finding.status
        new_status = previous_status
        if "status" in data:
            valid_statuses = get_valid_statuses()
            if (
                not isinstance(data["status"], str)
                or data["status"].strip() not in valid_statuses
            ):
                return api_error("Invalid remediation status", 400)
            new_status = data["status"].strip()

            allowed_next = VALID_STATUS_TRANSITIONS.get(previous_status, valid_statuses)
            if new_status not in allowed_next and new_status in VALID_STATUS_TRANSITIONS:
                return api_error(
                    f"Invalid status transition from '{previous_status}' to '{new_status}'",
                    400,
                )

        new_assignee = (
            clean_optional_text(data["assignee"])
            if "assignee" in data
            else finding.assignee
        )
        new_notes = (
            clean_optional_text(data["notes"]) if "notes" in data else finding.notes
        )
        reason = clean_optional_text(data.get("reason"))

        # Enforce justification on risk acceptance or reopening
        if new_status != previous_status:
            if new_status in STATUSES_REQUIRING_REASON_ON_ENTER and not (
                reason or new_notes
            ):
                return api_error(
                    f"Notes or justification are required when setting status to '{new_status}'",
                    400,
                )
            if (
                previous_status in REOPEN_FROM_STATUSES
                and new_status in ACTIVE_STATUSES
                and not (reason or (data.get("notes") and new_notes))
            ):
                return api_error(
                    f"A reason/note is required when reopening a finding from '{previous_status}' to '{new_status}'",
                    400,
                )

        new_due_date = finding.due_date
        if "due_date" in data:
            new_due_date, date_err = parse_date_string(data["due_date"], "Due date")
            if date_err:
                return api_error(date_err, 400)

        new_risk_score = calculate_risk_score(
            new_vuln.cvss_score, new_asset.criticality
        )

        # Build audit change log entries
        changes = []
        if new_asset_id != finding.asset_id:
            changes.append(f"Asset changed from {finding.asset.name} to {new_asset.name}")
        if new_vuln_id != finding.vulnerability_id:
            changes.append(
                f"Vulnerability changed from {finding.vulnerability.cve_id} to {new_vuln.cve_id}"
            )
        if new_assignee != finding.assignee:
            changes.append(
                f"Assignee changed from '{finding.assignee or 'Unassigned'}' to '{new_assignee or 'Unassigned'}'"
            )
        if new_due_date != finding.due_date:
            changes.append(
                f"Due date changed from '{finding.due_date or 'Not set'}' to '{new_due_date or 'Not set'}'"
            )
        if new_notes != finding.notes:
            changes.append("Notes updated")
        if new_risk_score != finding.risk_score:
            changes.append(
                f"Risk score updated from {finding.risk_score} to {new_risk_score}"
            )

        # Apply mutations
        finding.asset_id = new_asset_id
        finding.vulnerability_id = new_vuln_id
        finding.status = new_status
        finding.assignee = new_assignee
        finding.notes = new_notes
        finding.due_date = new_due_date
        finding.risk_score = new_risk_score

        if previous_status != new_status:
            desc = f"Status changed from {previous_status} to {new_status}"
            if reason:
                desc += f" — Reason: {reason}"
            db.session.add(
                RemediationAction(
                    finding_id=finding.id,
                    action_type="Status Changed",
                    description=desc,
                    performed_by=user.username,
                )
            )

        if changes:
            db.session.add(
                RemediationAction(
                    finding_id=finding.id,
                    action_type="Finding Updated",
                    description="; ".join(changes),
                    performed_by=user.username,
                )
            )

        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            return api_error(
                "A finding already exists for this asset and vulnerability", 409
            )

        refreshed = (
            Finding.query.options(
                joinedload(Finding.asset), joinedload(Finding.vulnerability)
            )
            .filter_by(id=finding.id)
            .first()
        )
        return jsonify({
            "status": "success",
            "message": "Finding updated successfully",
            "finding": serialize_finding(refreshed),
        }), 200

    @flask_app.route("/api/findings/<int:finding_id>", methods=["DELETE"])
    @roles_required(*ADMIN_ROLES)
    def delete_finding(finding_id):
        finding = db.session.get(Finding, finding_id)
        if not finding:
            return api_error("Finding not found", 404)
        db.session.delete(finding)
        db.session.commit()
        return jsonify({
            "status": "success",
            "message": "Finding deleted successfully",
        }), 200

    # ------------------------------------------
    # REMEDIATION STATUSES & ACTIONS API
    # ------------------------------------------

    @flask_app.route("/api/remediation-statuses", methods=["GET"])
    @jwt_required()
    def get_remediation_statuses():
        statuses = RemediationStatus.query.order_by(RemediationStatus.id.asc()).all()
        status_list = [
            {"id": s.id, "name": s.name, "description": s.description}
            for s in statuses
        ]
        return jsonify({
            "status": "success",
            "total_statuses": len(status_list),
            "remediation_statuses": status_list,
        }), 200

    @flask_app.route("/api/findings/<int:finding_id>/actions", methods=["POST"])
    @roles_required(*REMEDIATE_ROLES)
    def add_remediation_action(finding_id):
        finding = db.session.get(Finding, finding_id)
        if not finding:
            return api_error("Finding not found", 404)

        data, err_resp = get_json_object()
        if err_resp:
            return err_resp

        action_type = clean_optional_text(data.get("action_type"))
        if not action_type:
            return api_error("Action type is required", 400)

        # Derive performed_by from authenticated user (prevents identity spoofing)
        user = get_current_user()
        action = RemediationAction(
            finding_id=finding_id,
            action_type=action_type,
            description=clean_optional_text(data.get("description")),
            performed_by=user.username,
        )
        db.session.add(action)
        db.session.commit()

        return jsonify({
            "status": "success",
            "message": "Remediation action recorded successfully",
            "action": serialize_action(action),
        }), 201

    @flask_app.route("/api/findings/<int:finding_id>/actions", methods=["GET"])
    @jwt_required()
    def get_remediation_actions(finding_id):
        finding = db.session.get(Finding, finding_id)
        if not finding:
            return api_error("Finding not found", 404)

        actions = (
            RemediationAction.query.filter_by(finding_id=finding_id)
            .order_by(RemediationAction.created_at.desc(), RemediationAction.id.desc())
            .all()
        )
        action_list = [serialize_action(a) for a in actions]
        return jsonify({
            "status": "success",
            "finding_id": finding_id,
            "total_actions": len(action_list),
            "remediation_actions": action_list,
        }), 200

    # ------------------------------------------
    # DASHBOARD SUMMARY & RECENT ACTIVITY API
    # ------------------------------------------

    @flask_app.route("/api/dashboard/summary", methods=["GET"])
    @jwt_required()
    def dashboard_summary():
        assets = Asset.query.all()
        total_assets = len(assets)
        total_vulnerabilities = Vulnerability.query.count()

        findings = (
            Finding.query.options(
                joinedload(Finding.asset), joinedload(Finding.vulnerability)
            ).all()
        )
        total_findings = len(findings)
        today = utc_now().date()

        # Seed status counts from DB table
        status_counts = {s.name: 0 for s in RemediationStatus.query.order_by(RemediationStatus.id.asc()).all()}
        active_severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "None": 0}
        all_severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "None": 0}

        active_findings_list = []
        overdue_findings_list = []
        active_risk_total = 0.0
        all_risk_total = 0.0

        for finding in findings:
            status_counts[finding.status] = status_counts.get(finding.status, 0) + 1

            sev = finding.vulnerability.severity
            if sev in all_severity_counts:
                all_severity_counts[sev] += 1
            else:
                all_severity_counts[sev] = 1

            score = finding.risk_score or 0.0
            all_risk_total += score

            if finding.status not in CLOSED_STATUSES:
                active_findings_list.append(finding)
                active_risk_total += score
                if sev in active_severity_counts:
                    active_severity_counts[sev] += 1
                else:
                    active_severity_counts[sev] = 1
                if finding.due_date and finding.due_date < today:
                    overdue_findings_list.append(finding)

        active_count = len(active_findings_list)
        active_average_risk_score = (
            round(active_risk_total / active_count, 2) if active_count > 0 else 0.0
        )
        all_average_risk_score = (
            round(all_risk_total / total_findings, 2) if total_findings > 0 else 0.0
        )

        resolved_count = status_counts.get("Resolved", 0)
        accepted_count = status_counts.get("Accepted", 0)
        completion_rate = (
            round(((resolved_count + accepted_count) / total_findings) * 100)
            if total_findings > 0
            else 0
        )
        resolved_rate = (
            round((resolved_count / total_findings) * 100) if total_findings > 0 else 0
        )

        # Asset overview covering all environments & criticalities
        asset_overview = {
            "production": 0,
            "staging": 0,
            "testing": 0,
            "development": 0,
            "other": 0,
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
        }
        for asset in assets:
            env_key = (asset.environment or "").strip().lower()
            if env_key in {"production", "staging", "testing", "development"}:
                asset_overview[env_key] += 1
            else:
                asset_overview["other"] += 1

            crit_key = (asset.criticality or "").strip().lower()
            if crit_key in {"critical", "high", "medium", "low"}:
                asset_overview[crit_key] += 1

        top_risk_findings = [
            serialize_finding(f)
            for f in sorted(
                active_findings_list, key=lambda x: x.risk_score or 0.0, reverse=True
            )[:5]
        ]
        overdue_findings = [
            serialize_finding(f)
            for f in sorted(overdue_findings_list, key=lambda x: x.due_date or date.max)
        ]

        return jsonify({
            "status": "success",
            "summary": {
                "total_assets": total_assets,
                "total_vulnerabilities": total_vulnerabilities,
                "total_findings": total_findings,
                "active_findings": active_count,
                "overdue_count": len(overdue_findings),
                "status_counts": status_counts,
                # Active exposure metrics (excludes Resolved & Accepted)
                "severity_counts": active_severity_counts,
                "average_risk_score": active_average_risk_score,
                # Historical metrics (includes all findings)
                "all_severity_counts": all_severity_counts,
                "all_average_risk_score": all_average_risk_score,
                "risk_scale": 10,
                "completion_rate": completion_rate,
                "resolved_rate": resolved_rate,
                "asset_overview": asset_overview,
                "top_risk_findings": top_risk_findings,
                "overdue_findings": overdue_findings,
            },
        }), 200

    @flask_app.route("/api/recent-activity", methods=["GET"])
    @jwt_required()
    def get_recent_activity():
        limit_raw = request.args.get("limit", "10")
        limit, err = parse_positive_int(limit_raw, "limit")
        if err:
            return api_error(err, 400)
        limit = min(limit, 100)

        actions = (
            RemediationAction.query.options(
                joinedload(RemediationAction.finding).joinedload(Finding.asset),
                joinedload(RemediationAction.finding).joinedload(Finding.vulnerability),
            )
            .order_by(RemediationAction.created_at.desc(), RemediationAction.id.desc())
            .limit(limit)
            .all()
        )
        activity_list = [serialize_action(a, include_context=True) for a in actions]

        return jsonify({
            "status": "success",
            "total_activities": len(activity_list),
            "activities": activity_list,
        }), 200


# Create default app instance for CLI scripts & development server
app = create_app()


# ==========================================
# RUN APPLICATION
# ==========================================

if __name__ == "__main__":
    initialize_database(app)
    debug_mode = os.getenv("FLASK_DEBUG", "false").lower() == "true"
    port = int(os.getenv("PORT", "5000"))
    app.run(debug=debug_mode, port=port)
