from __future__ import annotations

import os
import re
import sqlite3
from functools import wraps
from pathlib import Path

import bcrypt
import pyotp
from flask import Flask, flash, g, redirect, render_template, request, session, url_for


USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
PASSWORD_MIN_LENGTH = 12


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY", "dev-secret-key-change-me"),
        DATABASE=str(Path(app.instance_path) / "auth.sqlite3"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=False,
        TEMPLATES_AUTO_RELOAD=True,
    )

    if test_config:
        app.config.update(test_config)

    Path(app.instance_path).mkdir(parents=True, exist_ok=True)

    def get_db() -> sqlite3.Connection:
        if "db" not in g:
            connection = sqlite3.connect(app.config["DATABASE"])
            connection.row_factory = sqlite3.Row
            g.db = connection
        return g.db

    def init_db() -> None:
        connection = get_db()
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash BLOB NOT NULL,
                two_factor_enabled INTEGER NOT NULL DEFAULT 0,
                two_factor_secret TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            """
        )
        connection.commit()

    @app.before_request
    def ensure_database() -> None:
        init_db()

    @app.teardown_appcontext
    def close_db(_exc: BaseException | None) -> None:
        db = g.pop("db", None)
        if db is not None:
            db.close()

    def query_user(username: str):
        return get_db().execute(
            "SELECT * FROM users WHERE username = ?",
            (username,),
        ).fetchone()

    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if "user_id" not in session:
                return redirect(url_for("login"))
            return view(*args, **kwargs)

        return wrapped

    def validate_username(username: str) -> str | None:
        if not username:
            return "Username is required."
        if not USERNAME_PATTERN.fullmatch(username):
            return "Username must be 3 to 32 characters and contain only letters, numbers, dots, underscores, or hyphens."
        return None

    def validate_password(password: str) -> str | None:
        if len(password) < PASSWORD_MIN_LENGTH:
            return f"Password must be at least {PASSWORD_MIN_LENGTH} characters long."
        checks = {
            "lowercase": re.search(r"[a-z]", password),
            "uppercase": re.search(r"[A-Z]", password),
            "digit": re.search(r"\d", password),
            "symbol": re.search(r"[^A-Za-z0-9]", password),
        }
        missing = [name for name, matched in checks.items() if not matched]
        if missing:
            return "Password must include lowercase, uppercase, digit, and symbol characters."
        return None

    def hash_password(password: str) -> bytes:
        return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())

    def verify_password(password: str, password_hash: bytes) -> bool:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash)

    def current_user():
        if "user_id" not in session:
            return None
        return get_db().execute(
            "SELECT id, username, two_factor_enabled, two_factor_secret FROM users WHERE id = ?",
            (session["user_id"],),
        ).fetchone()

    @app.route("/")
    def index():
        if "user_id" in session:
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            enable_2fa = request.form.get("enable_2fa") == "on"

            error = validate_username(username) or validate_password(password)
            if error:
                flash(error, "error")
                return render_template("register.html")

            if query_user(username):
                flash("Username already exists.", "error")
                return render_template("register.html")

            secret = pyotp.random_base32() if enable_2fa else None
            get_db().execute(
                """
                INSERT INTO users (username, password_hash, two_factor_enabled, two_factor_secret)
                VALUES (?, ?, ?, ?)
                """,
                (username, hash_password(password), int(enable_2fa), secret),
            )
            get_db().commit()

            user = query_user(username)
            session.clear()
            session["user_id"] = user["id"]

            if enable_2fa:
                flash("Account created. Save your 2FA secret before continuing.", "success")
                return redirect(url_for("two_factor_setup"))

            flash("Account created successfully.", "success")
            return redirect(url_for("dashboard"))

        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")

            error = validate_username(username)
            if error:
                flash(error, "error")
                return render_template("login.html")

            user = query_user(username)
            if not user or not verify_password(password, user["password_hash"]):
                flash("Invalid username or password.", "error")
                return render_template("login.html")

            session.clear()
            if user["two_factor_enabled"]:
                session["pending_2fa_user_id"] = user["id"]
                flash("Password verified. Enter your 2FA code.", "success")
                return redirect(url_for("two_factor_verify"))

            session["user_id"] = user["id"]
            flash("Logged in successfully.", "success")
            return redirect(url_for("dashboard"))

        return render_template("login.html")

    @app.route("/two-factor/setup")
    @login_required
    def two_factor_setup():
        user = current_user()
        if not user or not user["two_factor_enabled"] or not user["two_factor_secret"]:
            flash("Two-factor authentication is not enabled for this account.", "error")
            return redirect(url_for("dashboard"))

        totp = pyotp.TOTP(user["two_factor_secret"])
        return render_template(
            "two_factor_setup.html",
            username=user["username"],
            secret=user["two_factor_secret"],
            provisioning_uri=totp.provisioning_uri(name=user["username"], issuer_name="Thiranex Secure Login"),
            current_code=totp.now(),
        )

    @app.route("/two-factor/verify", methods=["GET", "POST"])
    def two_factor_verify():
        pending_user_id = session.get("pending_2fa_user_id")
        if not pending_user_id:
            return redirect(url_for("login"))

        user = get_db().execute(
            "SELECT id, username, two_factor_secret FROM users WHERE id = ?",
            (pending_user_id,),
        ).fetchone()
        if not user or not user["two_factor_secret"]:
            session.pop("pending_2fa_user_id", None)
            return redirect(url_for("login"))

        if request.method == "POST":
            token = request.form.get("token", "").strip().replace(" ", "")
            if not re.fullmatch(r"\d{6}", token):
                flash("Enter the 6-digit 2FA code.", "error")
                return render_template("two_factor_verify.html", username=user["username"])

            totp = pyotp.TOTP(user["two_factor_secret"])
            if not totp.verify(token, valid_window=1):
                flash("Invalid or expired 2FA code.", "error")
                return render_template("two_factor_verify.html", username=user["username"])

            session.pop("pending_2fa_user_id", None)
            session["user_id"] = user["id"]
            flash("Logged in successfully.", "success")
            return redirect(url_for("dashboard"))

        return render_template("two_factor_verify.html", username=user["username"])

    @app.route("/dashboard")
    @login_required
    def dashboard():
        user = current_user()
        return render_template("dashboard.html", user=user)

    @app.route("/logout")
    def logout():
        session.clear()
        flash("You have been logged out.", "success")
        return redirect(url_for("login"))

    @app.context_processor
    def inject_user():
        return {"logged_in_user": current_user()}

    return app


app = create_app()


if __name__ == "__main__":
    app.run(debug=True)
