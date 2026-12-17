import logging
import os
from datetime import timedelta
from logging.handlers import RotatingFileHandler

from authlib.integrations.flask_client import OAuth
from dotenv import load_dotenv
from flask import Flask
from flask_wtf.csrf import CSRFProtect

from .logging_filter import RedactFilter

csrf = CSRFProtect()
oauth_client = OAuth()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def create_app():
    load_dotenv()
    app = Flask(__name__)

    secret = os.environ.get("SECRET_KEY")
    client_id = os.environ.get("GITHUB_CLIENT_ID")
    client_secret = os.environ.get("GITHUB_CLIENT_SECRET")
    if not (secret and client_id and client_secret):
        raise RuntimeError("SECRET_KEY, GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET must be set in .env")

    app.config.update(
        SECRET_KEY=secret,
        MAX_CONTENT_LENGTH=16 * 1024 * 1024,  # 16 MB per request
        UPLOAD_FOLDER=os.path.join(BASE_DIR, "upload_files"),
        DECRYPTED_FOLDER=os.path.join(BASE_DIR, "download_tickets"),
        ALLOWED_EXTENSIONS={"txt", "md", "csv", "json", "pdf", "png", "jpg", "jpeg", "gif", "docx", "xlsx"},
        MIN_PASSWORD_LENGTH=8,
        # session hardening
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("FLASK_APP_URL", "").startswith("https"),
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        # CSRF: checked manually in login_required (only for cookie-authenticated requests)
        WTF_CSRF_CHECK_DEFAULT=False,
        WTF_CSRF_HEADERS=["X-CSRFToken", "X-CSRF-Token", "csrf_token"],
        WTF_CSRF_TIME_LIMIT=3600,
    )

    if os.environ.get("TRUST_PROXY") == "1":
        # behind nginx / a load balancer: honour X-Forwarded-* so OAuth callback URLs use https
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    csrf.init_app(app)
    oauth_client.init_app(app)
    oauth_client.register(
        name="github",
        client_id=client_id,
        client_secret=client_secret,
        access_token_url="https://github.com/login/oauth/access_token",  # noqa: S106 (public URL, not a secret)
        authorize_url="https://github.com/login/oauth/authorize",
        api_base_url="https://api.github.com/",
        client_kwargs={"scope": "read:user"},
    )

    _setup_logging(app)

    from .routes import bp
    app.register_blueprint(bp)

    @app.after_request
    def security_headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "frame-ancestors 'none'; form-action 'self'; base-uri 'self'"
        )
        resp.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers.setdefault("Cache-Control", "no-store")
        return resp

    return app


def _setup_logging(app):
    log_dir = os.path.join(os.path.dirname(BASE_DIR), "logs")
    os.makedirs(log_dir, exist_ok=True)
    if any(isinstance(h, RotatingFileHandler) for h in app.logger.handlers):
        return
    handler = RotatingFileHandler(os.path.join(log_dir, "ssfs.log"), maxBytes=1_000_000, backupCount=5)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    handler.addFilter(RedactFilter())
    app.logger.setLevel(logging.INFO)
    app.logger.addHandler(handler)
