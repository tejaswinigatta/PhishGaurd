
import os
import json
import sqlite3
import secrets
import hashlib
import hmac
import smtplib

from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from contextlib import contextmanager

from dotenv import load_dotenv

from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash
)

from flask_wtf.csrf import CSRFProtect

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from scanner.url_analyzer import analyze_url
from scanner.email_analyzer import analyze_email
from scanner.ai_analyzer import explain_analysis

from learning_system import (
    LESSONS,
    get_lesson_by_id,
    get_quiz_questions,
    get_total_lessons,
    init_learning_db
)


# =====================================================
# 1. CONFIGURATION
# =====================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

load_dotenv(
    os.path.join(BASE_DIR, ".env"),
    override=True
)

SECRET_KEY = os.getenv("SECRET_KEY", "").strip()

if not SECRET_KEY:
    raise RuntimeError("SECRET_KEY is missing from .env")

DATABASE = os.path.join(BASE_DIR, "phishguard.db")

app = Flask(__name__)

app.config.update(
    SECRET_KEY=SECRET_KEY,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=(
        os.getenv("COOKIE_SECURE", "false").lower() == "true"
    ),
    PERMANENT_SESSION_LIFETIME=timedelta(hours=2)
)

csrf = CSRFProtect(app)

LOGIN_WINDOW_MINUTES = 15
MAX_LOGIN_ATTEMPTS = 5
RESET_VERIFICATION_MINUTES = 10


# =====================================================
# 2. DATABASE
# =====================================================

@contextmanager
def get_db():
    db = sqlite3.connect(DATABASE, timeout=30)
    db.row_factory = sqlite3.Row

    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def ensure_column(db, table, column, definition):
    columns = {
        row["name"]
        for row in db.execute(
            f"PRAGMA table_info({table})"
        ).fetchall()
    }

    if column not in columns:
        db.execute(
            f"ALTER TABLE {table} ADD COLUMN {column} {definition}"
        )


def init_db():
    with get_db() as db:

        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL,
                password TEXT NOT NULL DEFAULT '',
                password_hash TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        ensure_column(db, "users", "name", "TEXT")
        ensure_column(db, "users", "email", "TEXT")
        ensure_column(
            db, "users", "password", "TEXT NOT NULL DEFAULT ''"
        )
        ensure_column(db, "users", "password_hash", "TEXT")
        ensure_column(db, "users", "created_at", "TEXT")
        ensure_column(
            db, "users", "session_version",
            "INTEGER NOT NULL DEFAULT 0"
        )

        db.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS
            idx_users_email_unique
            ON users(email COLLATE NOCASE)
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                scan_type TEXT NOT NULL,
                content TEXT NOT NULL,
                score INTEGER DEFAULT 0,
                status TEXT,
                findings TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS lesson_progress (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                lesson_id INTEGER NOT NULL,
                completed_at TEXT DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(user_id, lesson_id)
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS quiz_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                score INTEGER DEFAULT 0,
                total_questions INTEGER DEFAULT 0,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Migrate existing quiz tables.
        ensure_column(db, "quiz_attempts", "lesson_id", "INTEGER")
        ensure_column(
            db, "quiz_attempts",
            "total", "INTEGER NOT NULL DEFAULT 0"
        )
        ensure_column(
            db, "quiz_attempts",
            "passed", "INTEGER NOT NULL DEFAULT 0"
        )

        db.execute("""
            CREATE TABLE IF NOT EXISTS login_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                email TEXT NOT NULL,
                status TEXT NOT NULL,
                ip_address TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Failed-login tracking.
        db.execute("""
            CREATE TABLE IF NOT EXISTS login_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL,
                ip_address TEXT,
                attempted_at TEXT NOT NULL
            )
        """)

        db.execute("""
            CREATE INDEX IF NOT EXISTS
            idx_login_attempts_email_time
            ON login_attempts(email, attempted_at)
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS registration_otps (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                otp_hash TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS password_reset_otps (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL UNIQUE,
                otp_hash TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS lesson_views (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                lesson_id INTEGER NOT NULL,
                viewed_at TEXT NOT NULL,
                UNIQUE(user_id, lesson_id)
            )
        """)


# =====================================================
# 3. COMMON HELPERS
# =====================================================

def normalize_email(email):
    return (email or "").strip().lower()


def current_time():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def format_time(value):
    return value.strftime("%Y-%m-%d %H:%M:%S")


def parse_time(value):
    return datetime.strptime(
        value, "%Y-%m-%d %H:%M:%S"
    )


def login_required():
    user_id = session.get("user_id")

    if not user_id:
        flash("Please log in to continue.", "warning")
        return redirect(url_for("login"))

    try:
        with get_db() as db:
            user = db.execute(
                """
                SELECT id, name, email, session_version
                FROM users
                WHERE id = ?
                """,
                (user_id,)
            ).fetchone()

        if not user:
            session.clear()
            flash("Your session is no longer valid. Please log in.", "warning")
            return redirect(url_for("login"))

        stored_version = int(user["session_version"] or 0)
        session_version = int(session.get("session_version", -1))

        if stored_version != session_version:
            session.clear()
            flash(
                "Your session has expired. Please log in again.",
                "warning"
            )
            return redirect(url_for("login"))

        # Keep the display name synchronized with the database.
        session["user_name"] = user["name"] or user["email"]

    except Exception:
        app.logger.exception("Session validation failed")
        session.clear()
        flash("Unable to verify your session. Please log in again.", "danger")
        return redirect(url_for("login"))

    return None


def otp_digest(email, otp):
    message = f"{normalize_email(email)}:{otp}".encode()
    secret = app.config["SECRET_KEY"].encode()

    return hmac.new(
        secret,
        message,
        hashlib.sha256
    ).hexdigest()


def generate_otp():
    return f"{secrets.randbelow(1000000):06d}"


def verify_user_password(user, entered_password):
    if not entered_password:
        return False

    stored_hash = user["password_hash"] or ""
    old_password = user["password"] or ""

    if stored_hash:
        try:
            if check_password_hash(stored_hash, entered_password):
                return True
        except (ValueError, TypeError):
            pass

    if old_password:
        try:
            if check_password_hash(old_password, entered_password):
                new_hash = generate_password_hash(entered_password)

                with get_db() as db:
                    db.execute(
                        """
                        UPDATE users
                        SET password = '', password_hash = ?
                        WHERE id = ?
                        """,
                        (new_hash, user["id"])
                    )

                return True

        except (ValueError, TypeError):
            pass

        # Support legacy plaintext passwords only for migration.
        if hmac.compare_digest(old_password, entered_password):
            new_hash = generate_password_hash(entered_password)

            with get_db() as db:
                db.execute(
                    """
                    UPDATE users
                    SET password = '', password_hash = ?
                    WHERE id = ?
                    """,
                    (new_hash, user["id"])
                )

            return True

    return False


def record_login(email, status, user_id=None):
    with get_db() as db:
        db.execute(
            """
            INSERT INTO login_history
            (user_id, email, status, ip_address)
            VALUES (?, ?, ?, ?)
            """,
            (
                user_id,
                normalize_email(email),
                status,
                request.remote_addr
            )
        )


def login_attempts_remaining(email):
    cutoff = format_time(
        current_time() - timedelta(minutes=LOGIN_WINDOW_MINUTES)
    )

    with get_db() as db:
        db.execute(
            """
            DELETE FROM login_attempts
            WHERE attempted_at < ?
            """,
            (cutoff,)
        )

        row = db.execute(
            """
            SELECT COUNT(*) AS attempts
            FROM login_attempts
            WHERE email = ?
              AND ip_address IS ?
              AND attempted_at >= ?
            """,
            (normalize_email(email), request.remote_addr, cutoff)
        ).fetchone()

    return int(row["attempts"] or 0)


def record_failed_login_attempt(email):
    with get_db() as db:
        db.execute(
            """
            INSERT INTO login_attempts
            (email, ip_address, attempted_at)
            VALUES (?, ?, ?)
            """,
            (
                normalize_email(email),
                request.remote_addr,
                format_time(current_time())
            )
        )


def clear_login_attempts(email):
    with get_db() as db:
        db.execute(
            """
            DELETE FROM login_attempts
            WHERE email = ? AND ip_address IS ?
            """,
            (normalize_email(email), request.remote_addr)
        )


def valid_otp_record(row):
    if not row:
        return False

    try:
        return current_time() <= parse_time(row["expires_at"])
    except (ValueError, TypeError):
        return False


# =====================================================
# 4. EMAIL FUNCTIONS
# =====================================================

def send_email(to_email, subject, body):
    smtp_email = os.getenv("SMTP_EMAIL", "").strip()
    smtp_password = os.getenv(
        "SMTP_APP_PASSWORD", ""
    ).replace(" ", "").strip()

    if not smtp_email or not smtp_password:
        raise RuntimeError(
            "SMTP_EMAIL or SMTP_APP_PASSWORD is missing in .env"
        )

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = smtp_email
    message["To"] = to_email
    message.set_content(body)

    with smtplib.SMTP_SSL(
        "smtp.gmail.com", 465, timeout=30
    ) as server:
        server.login(smtp_email, smtp_password)
        server.send_message(message)


def send_registration_email(email, otp):
    send_email(
        email,
        "Verify your PhishGuard account",
        (
            "Welcome to PhishGuard!\n\n"
            f"Your verification code is: {otp}\n\n"
            "This code expires in 10 minutes."
        )
    )


def send_password_reset_email(email, otp):
    send_email(
        email,
        "PhishGuard password reset",
        (
            f"Your password reset code is: {otp}\n\n"
            "This code expires in 10 minutes. "
            "Do not share it with anyone."
        )
    )


# =====================================================
# 5. SAVE SCANS
# =====================================================

def save_scan(scan_type, input_text, result):

    # Invalid input is not a completed scan.
    if str(result.get("status", "")).strip().lower() == "invalid":
        return False

    findings = result.get("findings", [])

    if not isinstance(findings, list):
        findings = [str(findings)]

    try:
        score = int(result.get("score", 0) or 0)
    except (ValueError, TypeError):
        score = 0

    score = max(0, min(100, score))

    with get_db() as db:

        existing_columns = {
            row["name"]
            for row in db.execute(
                "PRAGMA table_info(scans)"
            ).fetchall()
        }

        text_columns = [
            column for column in ("content", "input_text")
            if column in existing_columns
        ]

        if not text_columns:
            raise sqlite3.OperationalError(
                "The scans table has neither a content nor an input_text column."
            )

        insert_columns = ["user_id", "scan_type"] + text_columns + [
            "score", "status", "findings"
        ]

        values = (
            [session["user_id"], scan_type]
            + [input_text] * len(text_columns)
            + [
                score,
                str(result.get("status", "Unknown")),
                json.dumps(findings)
            ]
        )

        placeholders = ", ".join("?" for _ in values)
        column_sql = ", ".join(insert_columns)

        db.execute(
            f"INSERT INTO scans ({column_sql}) VALUES ({placeholders})",
            values
        )

    return True


# =====================================================
# 6. HOME
# =====================================================

@app.route("/")
def index():
    return render_template("index.html")


# =====================================================
# 7. REGISTRATION
# =====================================================

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "GET":
        return render_template("register.html")

    name = request.form.get("name", "").strip()
    email = normalize_email(request.form.get("email"))
    password = request.form.get("password", "")
    confirm_password = request.form.get("confirm_password", "")

    if not all([name, email, password, confirm_password]):
        flash("Please fill in all fields.", "danger")
        return redirect(url_for("register"))

    if len(name) > 100 or len(email) > 254 or "@" not in email:
        flash("Please enter valid details.", "danger")
        return redirect(url_for("register"))

    if len(password) < 8:
        flash("Password must contain at least 8 characters.", "danger")
        return redirect(url_for("register"))

    if password != confirm_password:
        flash("Passwords do not match.", "danger")
        return redirect(url_for("register"))

    with get_db() as db:
        existing = db.execute(
            "SELECT id FROM users WHERE email = ? COLLATE NOCASE",
            (email,)
        ).fetchone()

        pending = db.execute(
            "SELECT created_at FROM registration_otps WHERE email = ?",
            (email,)
        ).fetchone()

    if existing:
        flash("This email is already registered. Please log in.", "danger")
        return redirect(url_for("login"))

    if pending:
        try:
            last_sent = parse_time(pending["created_at"])

            if current_time() - last_sent < timedelta(seconds=60):
                flash(
                    "Wait one minute before requesting another OTP.",
                    "warning"
                )
                return redirect(url_for("register"))

        except (ValueError, TypeError):
            pass

    otp = generate_otp()
    expires_at = format_time(
        current_time() + timedelta(minutes=10)
    )
    password_hash = generate_password_hash(password)

    try:
        send_registration_email(email, otp)

        with get_db() as db:
            db.execute(
                """
                INSERT INTO registration_otps
                (email, name, password_hash, otp_hash, expires_at,
                 attempts, created_at)
                VALUES (?, ?, ?, ?, ?, 0, CURRENT_TIMESTAMP)
                ON CONFLICT(email) DO UPDATE SET
                    name = excluded.name,
                    password_hash = excluded.password_hash,
                    otp_hash = excluded.otp_hash,
                    expires_at = excluded.expires_at,
                    attempts = 0,
                    created_at = CURRENT_TIMESTAMP
                """,
                (
                    email,
                    name,
                    password_hash,
                    otp_digest(email, otp),
                    expires_at
                )
            )

        session["registration_email"] = email

        flash("Verification code sent to your email.", "success")
        return redirect(url_for("verify_registration"))

    except Exception:
        app.logger.exception("Registration email failed")
        flash(
            "Unable to send verification code. Check your email configuration.",
            "danger"
        )
        return redirect(url_for("register"))


# =====================================================
# 8. VERIFY REGISTRATION
# =====================================================

@app.route("/verify-registration", methods=["GET", "POST"])
def verify_registration():

    email = session.get("registration_email")

    if not email:
        flash("Please register first.", "warning")
        return redirect(url_for("register"))

    if request.method == "GET":
        return render_template("verify_registration.html")

    otp = request.form.get("otp", "").strip()

    if not otp.isdigit() or len(otp) != 6:
        flash("Enter a valid 6-digit OTP.", "danger")
        return redirect(url_for("verify_registration"))

    error = None
    destination = "verify_registration"
    user_id = None
    user_name = None
    session_version = 0

    with get_db() as db:

        row = db.execute(
            "SELECT * FROM registration_otps WHERE email = ?",
            (email,)
        ).fetchone()

        if not row:
            error = "Registration request not found. Register again."
            destination = "register"

        elif row["attempts"] >= 5:
            db.execute(
                "DELETE FROM registration_otps WHERE email = ?",
                (email,)
            )
            error = "Too many attempts. Register again."
            destination = "register"

        elif not valid_otp_record(row):
            db.execute(
                "DELETE FROM registration_otps WHERE email = ?",
                (email,)
            )
            error = "OTP expired. Please register again."
            destination = "register"

        elif not hmac.compare_digest(
            row["otp_hash"], otp_digest(email, otp)
        ):
            db.execute(
                """
                UPDATE registration_otps
                SET attempts = attempts + 1
                WHERE email = ?
                """,
                (email,)
            )
            error = "Incorrect OTP. Try again."

        else:
            existing = db.execute(
                "SELECT id FROM users WHERE email = ? COLLATE NOCASE",
                (email,)
            ).fetchone()

            if existing:
                error = "This email is already registered."
                destination = "login"

                db.execute(
                    "DELETE FROM registration_otps WHERE email = ?",
                    (email,)
                )

            else:
                cursor = db.execute(
                    """
                    INSERT INTO users
                    (name, email, password, password_hash, session_version)
                    VALUES (?, ?, '', ?, 0)
                    """,
                    (row["name"], email, row["password_hash"])
                )

                user_id = cursor.lastrowid
                user_name = row["name"]

                db.execute(
                    """
                    INSERT INTO login_history
                    (user_id, email, status, ip_address)
                    VALUES (?, ?, 'success', ?)
                    """,
                    (user_id, email, request.remote_addr)
                )

                db.execute(
                    "DELETE FROM registration_otps WHERE email = ?",
                    (email,)
                )

    if error:
        if destination != "verify_registration":
            session.pop("registration_email", None)

        flash(error, "danger")
        return redirect(url_for(destination))

    # Start a fresh authenticated session.
    session.clear()
    session.permanent = True
    session["user_id"] = user_id
    session["user_name"] = user_name
    session["session_version"] = session_version

    flash("Your account has been created successfully.", "success")
    return redirect(url_for("dashboard"))


# =====================================================
# 9. RESEND REGISTRATION OTP
# =====================================================

@app.route("/resend-registration-otp", methods=["POST"])
def resend_registration_otp():

    email = session.get("registration_email")

    if not email:
        flash("Please register first.", "warning")
        return redirect(url_for("register"))

    with get_db() as db:
        row = db.execute(
            "SELECT * FROM registration_otps WHERE email = ?",
            (email,)
        ).fetchone()

    if not row:
        session.pop("registration_email", None)
        flash("Registration request not found.", "danger")
        return redirect(url_for("register"))

    try:
        last_sent = parse_time(row["created_at"])

        if current_time() - last_sent < timedelta(seconds=60):
            flash(
                "Please wait one minute before requesting another OTP.",
                "warning"
            )
            return redirect(url_for("verify_registration"))

        otp = generate_otp()
        expires_at = format_time(
            current_time() + timedelta(minutes=10)
        )

        send_registration_email(email, otp)

        with get_db() as db:
            db.execute(
                """
                UPDATE registration_otps
                SET otp_hash = ?, expires_at = ?,
                    attempts = 0, created_at = CURRENT_TIMESTAMP
                WHERE email = ?
                """,
                (otp_digest(email, otp), expires_at, email)
            )

        flash("A new OTP has been sent.", "success")

    except Exception:
        app.logger.exception("Registration OTP resend failed")
        flash(
            "Unable to resend OTP. Check email configuration.",
            "danger"
        )

    return redirect(url_for("verify_registration"))


# =====================================================
# 10. LOGIN
# =====================================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "GET":
        return render_template("login.html")

    email = normalize_email(request.form.get("email"))
    password = request.form.get("password", "")

    if not email or not password:
        flash("Enter your email and password.", "danger")
        return redirect(url_for("login"))

    attempts = login_attempts_remaining(email)

    if attempts >= MAX_LOGIN_ATTEMPTS:
        record_login(email, "rate_limited")
        flash(
            "Too many unsuccessful login attempts. Try again after 15 minutes.",
            "danger"
        )
        return redirect(url_for("login"))

    with get_db() as db:
        user = db.execute(
            """
            SELECT * FROM users
            WHERE email = ? COLLATE NOCASE
            LIMIT 1
            """,
            (email,)
        ).fetchone()

    if user and verify_user_password(user, password):

        record_login(email, "success", user["id"])
        clear_login_attempts(email)

        # Clear old session data before creating a new login session.
        session.clear()
        session.permanent = True
        session["user_id"] = user["id"]
        session["user_name"] = user["name"] or email
        session["session_version"] = int(
            user["session_version"] or 0
        )

        return redirect(url_for("dashboard"))

    record_failed_login_attempt(email)
    record_login(email, "failed")

    flash("Invalid email or password.", "danger")
    return redirect(url_for("login"))


# =====================================================
# 11. FORGOT PASSWORD
# =====================================================

@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():

    if request.method == "GET":
        return render_template("forgot_password.html")

    email = normalize_email(request.form.get("email"))

    if not email:
        flash("Enter your registered email.", "danger")
        return redirect(url_for("forgot_password"))

    with get_db() as db:
        user = db.execute(
            "SELECT id FROM users WHERE email = ? COLLATE NOCASE",
            (email,)
        ).fetchone()

        existing = db.execute(
            "SELECT created_at FROM password_reset_otps WHERE email = ?",
            (email,)
        ).fetchone()

    if not user:
        flash(
            "If the account exists, a reset code will be sent.",
            "info"
        )
        return redirect(url_for("forgot_password"))

    if existing:
        try:
            last_sent = parse_time(existing["created_at"])

            if current_time() - last_sent < timedelta(seconds=60):
                flash(
                    "Please wait one minute before requesting another code.",
                    "warning"
                )
                return redirect(url_for("forgot_password"))

        except (ValueError, TypeError):
            pass

    otp = generate_otp()
    expires_at = format_time(
        current_time() + timedelta(minutes=10)
    )

    try:
        send_password_reset_email(email, otp)

        with get_db() as db:
            db.execute(
                """
                INSERT INTO password_reset_otps
                (email, otp_hash, expires_at, attempts, created_at)
                VALUES (?, ?, ?, 0, CURRENT_TIMESTAMP)
                ON CONFLICT(email) DO UPDATE SET
                    otp_hash = excluded.otp_hash,
                    expires_at = excluded.expires_at,
                    attempts = 0,
                    created_at = CURRENT_TIMESTAMP
                """,
                (email, otp_digest(email, otp), expires_at)
            )

        session["password_reset_email"] = email
        session.pop("password_reset_verified_at", None)

        flash("Password reset code sent to your email.", "success")
        return redirect(url_for("verify_otp"))

    except Exception:
        app.logger.exception("Password reset email failed")
        flash(
            "Unable to send reset code. Check your email configuration.",
            "danger"
        )
        return redirect(url_for("forgot_password"))


# =====================================================
# 12. VERIFY RESET OTP
# =====================================================

@app.route("/verify-otp", methods=["GET", "POST"])
def verify_otp():

    email = session.get("password_reset_email")

    if not email:
        flash("Request a password reset code first.", "warning")
        return redirect(url_for("forgot_password"))

    if request.method == "GET":
        return render_template("verify_otp.html")

    otp = request.form.get("otp", "").strip()

    if not otp.isdigit() or len(otp) != 6:
        flash("Enter a valid 6-digit code.", "danger")
        return redirect(url_for("verify_otp"))

    error = None

    with get_db() as db:
        row = db.execute(
            "SELECT * FROM password_reset_otps WHERE email = ?",
            (email,)
        ).fetchone()

        if not row:
            error = "Code not found. Request a new code."

        elif row["attempts"] >= 5:
            db.execute(
                "DELETE FROM password_reset_otps WHERE email = ?",
                (email,)
            )
            error = "Too many attempts. Request a new code."

        elif not valid_otp_record(row):
            db.execute(
                "DELETE FROM password_reset_otps WHERE email = ?",
                (email,)
            )
            error = "Code expired. Request a new one."

        elif not hmac.compare_digest(
            row["otp_hash"], otp_digest(email, otp)
        ):
            db.execute(
                """
                UPDATE password_reset_otps
                SET attempts = attempts + 1
                WHERE email = ?
                """,
                (email,)
            )
            error = "Incorrect verification code."

    if error:
        session.pop("password_reset_verified_at", None)
        flash(error, "danger")
        return redirect(url_for("verify_otp"))

    session["password_reset_verified_at"] = format_time(current_time())
    return redirect(url_for("reset_password"))


# =====================================================
# 13. RESET PASSWORD
# =====================================================

@app.route("/reset-password", methods=["GET", "POST"])
def reset_password():

    email = session.get("password_reset_email")
    verified_at = session.get("password_reset_verified_at")

    if not email or not verified_at:
        flash("Verify your reset code first.", "warning")
        return redirect(url_for("forgot_password"))

    # Verification must still be recent.
    try:
        verified_time = parse_time(verified_at)

        if current_time() - verified_time > timedelta(
            minutes=RESET_VERIFICATION_MINUTES
        ):
            session.pop("password_reset_verified_at", None)
            flash("Verification expired. Request a new reset code.", "warning")
            return redirect(url_for("forgot_password"))

    except (ValueError, TypeError):
        session.pop("password_reset_verified_at", None)
        flash("Please verify your reset code again.", "warning")
        return redirect(url_for("forgot_password"))

    if request.method == "GET":
        return render_template("reset_password.html")

    password = request.form.get("password", "")
    confirm_password = request.form.get("confirm_password", "")

    if len(password) < 8:
        flash("Password must contain at least 8 characters.", "danger")
        return redirect(url_for("reset_password"))

    if password != confirm_password:
        flash("Passwords do not match.", "danger")
        return redirect(url_for("reset_password"))

    password_hash = generate_password_hash(password)

    with get_db() as db:

        # Recheck that the reset OTP still exists and has not expired.
        otp_row = db.execute(
            """
            SELECT * FROM password_reset_otps
            WHERE email = ?
            """,
            (email,)
        ).fetchone()

        if not valid_otp_record(otp_row):
            db.execute(
                "DELETE FROM password_reset_otps WHERE email = ?",
                (email,)
            )
            session.pop("password_reset_verified_at", None)
            flash("Reset code expired. Request a new one.", "warning")
            return redirect(url_for("forgot_password"))

        cursor = db.execute(
            """
            UPDATE users
            SET password = '',
                password_hash = ?,
                session_version = COALESCE(session_version, 0) + 1
            WHERE email = ? COLLATE NOCASE
            """,
            (password_hash, email)
        )

        if cursor.rowcount == 0:
            flash(
                "Account not found. Please register again.",
                "danger"
            )
            return redirect(url_for("register"))

        db.execute(
            "DELETE FROM password_reset_otps WHERE email = ?",
            (email,)
        )

    # Clear the reset session. The incremented session_version
    # invalidates other existing login sessions for this account.
    session.clear()

    flash("Password changed successfully. Please log in.", "success")
    return redirect(url_for("login"))


# =====================================================
# 14. DASHBOARD
# =====================================================

@app.route("/dashboard")
def dashboard():

    access = login_required()
    if access:
        return access

    user_id = session["user_id"]

    today = datetime.now().date()

    chart_dates = [
        today - timedelta(days=i)
        for i in range(6, -1, -1)
    ]

    chart_labels = [
        date.strftime("%d %b")
        for date in chart_dates
    ]

    start_date = chart_dates[0].strftime("%Y-%m-%d")

    with get_db() as db:

        scan_stats = db.execute(
            """
            SELECT
                COUNT(*) AS total_scans,

                SUM(CASE WHEN lower(trim(COALESCE(status,'')))
                    IN ('safe','lower risk','low risk','benign')
                    THEN 1 ELSE 0 END) AS safe_scans,

                SUM(CASE WHEN lower(trim(COALESCE(status,'')))
                    = 'suspicious'
                    THEN 1 ELSE 0 END) AS suspicious_scans,

                SUM(CASE WHEN lower(trim(COALESCE(status,'')))
                    IN ('high risk','high-risk')
                    THEN 1 ELSE 0 END) AS high_risk_scans

            FROM scans
            WHERE user_id = ?
            """,
            (user_id,)
        ).fetchone()

        total_scans = scan_stats["total_scans"] or 0
        safe_scans = scan_stats["safe_scans"] or 0
        suspicious_scans = scan_stats["suspicious_scans"] or 0
        high_risk_scans = scan_stats["high_risk_scans"] or 0

        type_stats = db.execute(
            """
            SELECT
                SUM(CASE WHEN upper(scan_type)='EMAIL'
                    THEN 1 ELSE 0 END) AS email_scans,
                SUM(CASE WHEN upper(scan_type)='URL'
                    THEN 1 ELSE 0 END) AS url_scans
            FROM scans
            WHERE user_id = ?
            """,
            (user_id,)
        ).fetchone()

        daily_data = db.execute(
            """
            SELECT date(created_at) AS scan_date,
                   COUNT(*) AS scan_count
            FROM scans
            WHERE user_id = ?
              AND date(created_at) >= ?
            GROUP BY date(created_at)
            ORDER BY date(created_at)
            """,
            (user_id, start_date)
        ).fetchall()

        daily_lookup = {
            row["scan_date"]: row["scan_count"]
            for row in daily_data
        }

        daily_scans = [
            daily_lookup.get(date.strftime("%Y-%m-%d"), 0)
            for date in chart_dates
        ]

        scan_columns = {
            row["name"]
            for row in db.execute(
                "PRAGMA table_info(scans)"
            ).fetchall()
        }

        if "content" in scan_columns and "input_text" in scan_columns:
            scan_text_expression = (
                "COALESCE(NULLIF(content, ''), input_text, '')"
            )
        elif "content" in scan_columns:
            scan_text_expression = "content"
        elif "input_text" in scan_columns:
            scan_text_expression = "input_text"
        else:
            raise sqlite3.OperationalError(
                "The scans table has neither a content nor an input_text column."
            )

        recent_scans = db.execute(
            f"""
            SELECT id, scan_type, {scan_text_expression} AS input_text,
                   score, status, created_at
            FROM scans
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT 6
            """,
            (user_id,)
        ).fetchall()

        lessons_completed = db.execute(
            """
            SELECT COUNT(*) AS count
            FROM lesson_progress
            WHERE user_id = ?
            """,
            (user_id,)
        ).fetchone()["count"] or 0

        quiz_data = db.execute(
            """
            SELECT COUNT(*) AS attempts,
                   COALESCE(MAX(score), 0) AS best_score
            FROM quiz_attempts
            WHERE user_id = ? AND lesson_id IS NOT NULL
            """,
            (user_id,)
        ).fetchone()

    total_lessons = get_total_lessons()

    learning_progress = (
        round(lessons_completed / total_lessons * 100)
        if total_lessons else 0
    )

    best_quiz_score = quiz_data["best_score"] or 0
    quiz_attempts = quiz_data["attempts"] or 0

    quiz_percentage = learning_progress
    threats_detected = suspicious_scans + high_risk_scans

    return render_template(
        "dashboard.html",
        user_name=session.get("user_name", "User"),
        total_scans=total_scans,
        scan_count=total_scans,
        safe_scans=safe_scans,
        suspicious_scans=suspicious_scans,
        threats_detected=threats_detected,
        risky_scans=threats_detected,
        email_scans=type_stats["email_scans"] or 0,
        url_scans=type_stats["url_scans"] or 0,
        chart_labels=chart_labels,
        daily_scans=daily_scans,
        recent_scans=recent_scans,
        learning_progress=learning_progress,
        lessons_completed=lessons_completed,
        total_lessons=total_lessons,
        quiz_percentage=quiz_percentage,
        best_quiz_score=best_quiz_score,
        quiz_attempts=quiz_attempts
    )


# =====================================================
# 15. URL ANALYZER
# =====================================================

def perform_url_scan():

    url = request.form.get("url", "").strip()

    if not url:
        flash("Enter a URL to analyze.", "warning")
        return redirect(url_for("url_analyzer"))

    try:
        result = analyze_url(url)

        if not isinstance(result, dict):
            raise ValueError("Invalid URL analyzer result")

        result.setdefault("url", url)
        result.setdefault("score", 0)
        result.setdefault("status", "Unknown")
        result.setdefault("findings", [])

        save_scan("URL", url, result)

        session["latest_analysis"] = result
        session["latest_analysis_type"] = "URL"
        session["latest_url_result"] = result

        if str(result.get("status", "")).lower() == "invalid":
            flash(
                "The submitted URL is invalid and was not saved as a scan.",
                "warning"
            )

        return redirect(url_for("url_analyzer"))

    except Exception:
        app.logger.exception("URL analysis failed")
        flash("Unable to analyze this URL.", "danger")
        return redirect(url_for("url_analyzer"))


@app.route("/url-analyzer", methods=["GET", "POST"])
def url_analyzer():

    access = login_required()
    if access:
        return access

    if request.method == "POST":
        return perform_url_scan()

    return render_template(
        "url_analyzer.html",
        result=session.pop("latest_url_result", None)
    )


@app.route("/scan", methods=["POST"])
def scan():

    access = login_required()
    if access:
        return access

    return perform_url_scan()


# =====================================================
# 16. EMAIL ANALYZER
# =====================================================

@app.route("/email-analyzer", methods=["GET", "POST"])
def email_analyzer():

    access = login_required()
    if access:
        return access

    if request.method == "POST":

        email_text = request.form.get("email_text", "").strip()

        if not email_text:
            flash("Enter email content to analyze.", "warning")
            return render_template(
                "mail_analyzer.html",
                result=None,
                email_text=""
            )

        try:
            result = analyze_email(email_text)

            if not isinstance(result, dict):
                raise ValueError("Invalid email analyzer result")

            result.setdefault("score", 0)
            result.setdefault("status", "Unknown")
            result.setdefault("findings", [])

            save_scan("Email", email_text, result)

            session["latest_analysis"] = result
            session["latest_analysis_type"] = "Email"
            session["latest_email_result"] = result

            if str(result.get("status", "")).lower() == "invalid":
                flash(
                    "This email input is invalid and was not saved as a scan.",
                    "warning"
                )

            return render_template(
                "mail_analyzer.html",
                result=result,
                email_text=email_text
            )

        except Exception:
            app.logger.exception("Email analysis failed")

            flash("Unable to analyze this email.", "danger")

            return render_template(
                "mail_analyzer.html",
                result=None,
                email_text=email_text
            )

    return render_template(
        "mail_analyzer.html",
        result=session.pop("latest_email_result", None),
        email_text=""
    )


# =====================================================
# 17. AI ANALYSIS
# =====================================================

@app.route("/ai-analysis")
def ai_analysis():

    access = login_required()
    if access:
        return access

    latest_result = session.get("latest_analysis")
    analysis_type = session.get("latest_analysis_type", "URL")
    explanation = None

    if latest_result:
        try:
            explanation = explain_analysis(
                latest_result,
                analysis_type
            )

        except Exception:
            app.logger.exception("Analysis explanation failed")

            explanation = {
                "title": "Analysis Explanation",
                "explanation": "An explanation could not be generated.",
                "recommendations": []
            }

    return render_template(
        "ai_analysis.html",
        explanation=explanation,
        result=latest_result
    )


# =====================================================
# 18. LEARNING PROGRESS HELPER
# =====================================================

def get_learning_status(user_id):

    with get_db() as db:
        rows = db.execute(
            """
            SELECT lesson_id
            FROM lesson_progress
            WHERE user_id = ?
            """,
            (user_id,)
        ).fetchall()

    completed_ids = {
        int(row["lesson_id"])
        for row in rows
    }

    unlocked_ids = set()
    previous_completed = True

    for lesson in LESSONS:
        lesson_id = int(lesson["id"])

        if previous_completed:
            unlocked_ids.add(lesson_id)

        if lesson_id in completed_ids:
            unlocked_ids.add(lesson_id)

        previous_completed = (
            previous_completed and lesson_id in completed_ids
        )

    total_lessons = get_total_lessons()

    progress = (
        round(len(completed_ids) / total_lessons * 100)
        if total_lessons else 0
    )

    return completed_ids, unlocked_ids, progress


# =====================================================
# 19. LEARNING CENTER
# =====================================================

@app.route("/learning-center")
def learning_center():

    access = login_required()
    if access:
        return access

    user_id = session["user_id"]

    completed_ids, unlocked_ids, progress = get_learning_status(user_id)

    return render_template(
        "learning_center.html",
        lessons=LESSONS,
        completed_ids=sorted(completed_ids),
        unlocked_ids=sorted(unlocked_ids),
        progress=progress,
        progress_value=progress
    )


# =====================================================
# 20. INDIVIDUAL LESSON PAGE
# =====================================================

@app.route("/lesson/<int:lesson_id>")
def lesson_detail(lesson_id):

    access = login_required()
    if access:
        return access

    lesson = get_lesson_by_id(lesson_id)

    if not lesson:
        flash("Lesson not found.", "danger")
        return redirect(url_for("learning_center"))

    user_id = session["user_id"]

    completed_ids, unlocked_ids, progress = get_learning_status(user_id)

    if lesson_id not in unlocked_ids:
        flash(
            "Complete the previous lesson to unlock this module.",
            "warning"
        )
        return redirect(url_for("learning_center"))

    with get_db() as db:
        db.execute(
            """
            INSERT OR IGNORE INTO lesson_views
            (user_id, lesson_id, viewed_at)
            VALUES (?, ?, CURRENT_TIMESTAMP)
            """,
            (user_id, lesson_id)
        )

    return render_template(
        "lesson_detail.html",
        lesson=lesson,
        completed=lesson_id in completed_ids
    )


# =====================================================
# 21. INDIVIDUAL LESSON QUIZ
# =====================================================

@app.route("/lesson/<int:lesson_id>/quiz", methods=["GET", "POST"])
def lesson_quiz(lesson_id):

    access = login_required()
    if access:
        return access

    lesson = get_lesson_by_id(lesson_id)

    if not lesson:
        flash("Lesson not found.", "danger")
        return redirect(url_for("learning_center"))

    user_id = session["user_id"]

    completed_ids, unlocked_ids, progress = get_learning_status(user_id)

    if lesson_id not in unlocked_ids:
        flash(
            "Complete the previous lesson to unlock this quiz.",
            "warning"
        )
        return redirect(url_for("learning_center"))

    with get_db() as db:
        viewed = db.execute(
            """
            SELECT id
            FROM lesson_views
            WHERE user_id = ? AND lesson_id = ?
            """,
            (user_id, lesson_id)
        ).fetchone()

    if not viewed:
        flash(
            "Read the lesson before attempting its quiz.",
            "warning"
        )
        return redirect(
            url_for("lesson_detail", lesson_id=lesson_id)
        )

    questions = get_quiz_questions(lesson_id, user_id)

    if not questions:
        flash("Quiz questions are not available.", "danger")
        return redirect(
            url_for("lesson_detail", lesson_id=lesson_id)
        )

    if request.method == "GET":
        return render_template(
            "lesson_quiz.html",
            lesson=lesson,
            questions=questions,
            score=None,
            passed=None,
            explanations=None
        )

    selected_answers = []

    for index, question in enumerate(questions):

        selected = request.form.get(f"q{index}")

        if selected is None:
            flash("Please answer every question.", "warning")

            return render_template(
                "lesson_quiz.html",
                lesson=lesson,
                questions=questions,
                score=None,
                passed=None,
                explanations=None
            )

        try:
            selected_index = int(selected)
        except (ValueError, TypeError):
            flash("Invalid quiz response.", "danger")
            return redirect(
                url_for("lesson_quiz", lesson_id=lesson_id)
            )

        if (
            selected_index < 0
            or selected_index >= len(question["options"])
        ):
            flash("Invalid answer selected.", "danger")
            return redirect(
                url_for("lesson_quiz", lesson_id=lesson_id)
            )

        selected_answers.append(selected_index)

    score = 0
    explanations = []

    for index, question in enumerate(questions):

        selected_index = selected_answers[index]
        correct_index = int(question["answer"])

        is_correct = selected_index == correct_index

        if is_correct:
            score += 1

        explanations.append({
            "question": question["question"],
            "selected": question["options"][selected_index],
            "correct": question["options"][correct_index],
            "is_correct": is_correct,
            "explanation": question.get(
                "explanation",
                "Review the lesson explanation to understand this answer."
            )
        })

    total_questions = len(questions)

    # Keep your existing passing requirement.
    passed = score >= 4

    with get_db() as db:

        db.execute(
            """
            INSERT INTO quiz_attempts
            (user_id, lesson_id, score, total, total_questions, passed)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                lesson_id,
                score,
                total_questions,
                total_questions,
                1 if passed else 0
            )
        )

        if passed:
            db.execute(
                """
                INSERT OR IGNORE INTO lesson_progress
                (user_id, lesson_id)
                VALUES (?, ?)
                """,
                (user_id, lesson_id)
            )

    if passed:
        flash(
            f"Congratulations! You passed with {score}/{total_questions}. "
            "The next module is unlocked.",
            "success"
        )
    else:
        flash(
            f"You scored {score}/{total_questions}. "
            "You need at least 4 correct answers to pass. "
            "Review the explanations and retry.",
            "warning"
        )

    return render_template(
        "lesson_quiz.html",
        lesson=lesson,
        questions=questions,
        score=score,
        passed=passed,
        explanations=explanations
    )


# =====================================================
# 22. LEGACY COMPLETE-LESSON ROUTE
# =====================================================

@app.route("/complete-lesson/<int:lesson_id>", methods=["POST"])
def complete_lesson(lesson_id):

    access = login_required()
    if access:
        return access

    return redirect(
        url_for("lesson_quiz", lesson_id=lesson_id)
    )


# =====================================================
# 23. LEGACY QUIZ ROUTE
# =====================================================

@app.route("/quiz", methods=["GET", "POST"])
def quiz():

    access = login_required()
    if access:
        return access

    flash(
        "Open a learning module to take its individual quiz.",
        "info"
    )

    return redirect(url_for("learning_center"))


# =====================================================
# 24. GAMIFICATION
# =====================================================

@app.route("/gamification")
def gamification():

    access = login_required()
    if access:
        return access

    user_id = session["user_id"]

    with get_db() as db:

        scan_count = db.execute(
            """
            SELECT COUNT(*) AS count
            FROM scans
            WHERE user_id = ?
            """,
            (user_id,)
        ).fetchone()["count"] or 0

        lessons_completed = db.execute(
            """
            SELECT COUNT(*) AS count
            FROM lesson_progress
            WHERE user_id = ?
            """,
            (user_id,)
        ).fetchone()["count"] or 0

        quiz_data = db.execute(
            """
            SELECT
                COUNT(*) AS attempts,
                COALESCE(MAX(score), 0) AS best_score,
                COALESCE(SUM(score), 0) AS total_score
            FROM quiz_attempts
            WHERE user_id = ? AND lesson_id IS NOT NULL
            """,
            (user_id,)
        ).fetchone()

    quiz_attempts = quiz_data["attempts"] or 0
    quiz_score = quiz_data["best_score"] or 0
    total_score = quiz_data["total_score"] or 0

    points = (
        scan_count * 10
        + lessons_completed * 20
        + total_score * 10
    )

    badges = []

    if scan_count >= 1:
        badges.append("First Scan")

    if scan_count >= 5:
        badges.append("Security Explorer")

    if lessons_completed >= 1:
        badges.append("First Lesson")

    if lessons_completed >= 10:
        badges.append("Learning Explorer")

    if lessons_completed >= get_total_lessons():
        badges.append("Learning Champion")
        badges.append("Quiz Master")

    return render_template(
        "gamification.html",
        points=points,
        lessons_completed=lessons_completed,
        quiz_attempts=quiz_attempts,
        quiz_score=quiz_score,
        scan_count=scan_count,
        badges=badges
    )


# =====================================================
# 25. LOGOUT
# =====================================================

@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been logged out successfully.", "success")
    return redirect(url_for("login"))

# =====================================================
# 26. SECURITY HEADERS
# =====================================================

@app.after_request
def add_security_headers(response):

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )

    # Do not add a strict Content-Security-Policy here yet:
    # your current templates may use inline CSS and JavaScript.

    return response


# =====================================================
# 27. START APPLICATION
# =====================================================

init_db()
init_learning_db(get_db)

if __name__ == "__main__":
    app.run(
        debug=os.getenv("FLASK_DEBUG", "false").lower() == "true",
        host="127.0.0.1",
        port=5000
    )
