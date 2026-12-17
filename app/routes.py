import base64
import hmac
import os
import secrets
import shutil
import time
from io import BytesIO
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from flask import (
    Blueprint,
    current_app,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from flask_wtf.csrf import CSRFError

from . import oauth_client
from .encryption import DecryptionError, decrypt_with_key, encrypt_bytes, unlock
from .oauth import login_required
from .utils import ENC_PREFIX, allowed_file, clean_name, list_names, user_dir

bp = Blueprint("main", __name__)


def respond(status, message, template, **data):
    """JSON for curl/API callers, rendered page (with flash message) for browsers."""
    if g.get("api"):
        return jsonify(message=message, **data), status
    flash(message, "ok" if status < 400 else "error")
    return render_template(template, **data), status


@bp.route("/healthz")
def healthz():
    """Liveness probe for Docker / load balancers. No auth, no data."""
    return jsonify(status="ok")


# ---------- authentication ----------
@bp.route("/")
def index():
    if "user" in session:
        return render_template("secure_file_storage.html")
    return redirect(url_for("main.login"))


@bp.route("/login")
def login():
    return render_template("login.html")


@bp.route("/login/github")
def login_github():
    return oauth_client.github.authorize_redirect(url_for("main.auth_callback", _external=True))


@bp.route("/auth/callback")
def auth_callback():
    token = oauth_client.github.authorize_access_token()
    profile = oauth_client.github.get("user", token=token).json()
    session.clear()                    # fresh session after login (prevents session fixation)
    session.permanent = True
    session["user"] = {"id": int(profile["id"]), "login": profile["login"]}
    current_app.logger.info("login user_id=%s", profile["id"])
    return redirect(url_for("main.index"))


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    # wipe decrypted plaintext copies, then destroy the session
    shutil.rmtree(user_dir("DECRYPTED_FOLDER", g.user["id"]), ignore_errors=True)
    current_app.logger.info("logout user_id=%s", g.user["id"])
    session.clear()
    return redirect(url_for("main.login"))


DOWNLOAD_TTL = 300


def scope_key(name):
    # Separate keys by owner, file and browser session or bearer credential.
    identity = request.headers["Authorization"] if g.api else session.setdefault("download_id", secrets.token_hex(32))
    context = f"download-v1:{g.user['id']}:{name}:{identity}".encode()
    key = hmac.digest(current_app.secret_key.encode(), context, "sha256")
    return key


def wrapper(name):
    return Fernet(base64.urlsafe_b64encode(scope_key(name)))


def ticket_dir():
    root = Path(user_dir("DECRYPTED_FOLDER", g.user["id"]))
    folder = root / scope_key("").hex()
    folder.mkdir(exist_ok=True)
    for path in root.glob("*/*"):
        try:
            if path.is_file() and path.stat().st_mtime < time.time() - DOWNLOAD_TTL:
                path.unlink(missing_ok=True)
        except FileNotFoundError:
            continue
    return folder


# ---------- file operations ----------
@bp.route("/file_upload", methods=["GET", "POST"])
@login_required
def file_upload():
    if request.method == "GET":
        return render_template("file_upload.html")
    f = request.files.get("file")
    password = request.form.get("password", "")
    if not f or not f.filename:
        return respond(400, "Choose a file to upload.", "file_upload.html")
    name = clean_name(f.filename)
    if not name or len(name) > 245 or not allowed_file(name):
        allowed = ", ".join(sorted(current_app.config["ALLOWED_EXTENSIONS"]))
        return respond(400, f"This file type is not allowed. Allowed types: {allowed}.", "file_upload.html")
    if len(password) < current_app.config["MIN_PASSWORD_LENGTH"]:
        return respond(400, "Use a password of at least 8 characters.", "file_upload.html")

    blob = encrypt_bytes(f.read(), password)
    for old in Path(user_dir("DECRYPTED_FOLDER", g.user["id"])).glob("*/" + name):
        old.unlink(missing_ok=True)
    with open(os.path.join(user_dir("UPLOAD_FOLDER", g.user["id"]), ENC_PREFIX + name), "wb") as out:
        out.write(blob)
    current_app.logger.info("upload user_id=%s file=%s", g.user["id"], name)
    return respond(201, f"{name} was encrypted and stored.", "file_upload.html", filename=name)


@bp.route("/file_retrieve", methods=["GET", "POST"])
@bp.route("/file_retrieve/<path:filename>", methods=["POST"])
@login_required
def file_retrieve(filename=None):
    if request.method == "GET":
        return render_template("file_retrieve.html")
    name = clean_name(filename or request.form.get("filename", ""))
    password = request.form.get("password", "")
    src = os.path.join(user_dir("UPLOAD_FOLDER", g.user["id"]), ENC_PREFIX + name) if name else None
    if not src or not os.path.isfile(src):
        return respond(404, "No stored file with that name.", "file_retrieve.html")
    try:
        with open(src, "rb") as fh:
            plain, key = unlock(fh.read(), password)
    except DecryptionError as exc:
        current_app.logger.warning("decrypt failed user_id=%s file=%s", g.user["id"], name)
        return respond(403, str(exc) + ".", "file_retrieve.html")
    # Only a wrapped key is staged. The file stays encrypted until download.
    ticket = ticket_dir() / name
    ticket.write_bytes(wrapper(name).encrypt(key))
    return respond(200, f"{name} was decrypted and is ready to download.", "file_retrieve.html",
                   filename=name, size=len(plain), download_url=url_for("main.file_download", filename=name))


@bp.route("/file_download", defaults={"filename": None})
@bp.route("/file_download/<path:filename>")
@login_required
def file_download(filename):
    folder = ticket_dir()
    if filename is None:
        return render_template("file_download.html", files=list_names(folder))
    name = clean_name(filename)
    if not name or request.method == "HEAD":
        return "", 404
    ticket = folder / name
    claimed = folder / (".claim-" + secrets.token_hex(16))
    try:
        ticket.rename(claimed)  # only one worker can consume this authorization
        try:
            key = wrapper(name).decrypt(claimed.read_bytes(), ttl=DOWNLOAD_TTL)
        finally:
            claimed.unlink(missing_ok=True)
        src = Path(user_dir("UPLOAD_FOLDER", g.user["id"])) / (ENC_PREFIX + name)
        plain = decrypt_with_key(src.read_bytes(), key)
    except (FileNotFoundError, InvalidToken, DecryptionError):
        return respond(404, "Retrieve the file again before downloading.", "file_download.html", files=list_names(folder))
    response = send_file(BytesIO(plain), download_name=name, as_attachment=True, conditional=False)
    response.headers["Cache-Control"] = "no-store"
    current_app.logger.info("download user_id=%s file=%s", g.user["id"], name)
    return response


@bp.route("/file_list")
@login_required
def file_list():
    encrypted = list_names(user_dir("UPLOAD_FOLDER", g.user["id"]), strip_prefix=True)
    decrypted = list_names(ticket_dir())
    if g.api:
        return jsonify(encrypted=encrypted, decrypted=decrypted)
    return render_template("file_list.html", encrypted=encrypted, decrypted=decrypted)


@bp.route("/file_delete/<path:filename>", methods=["DELETE"])
@login_required
def file_delete(filename):
    name = clean_name(filename)
    removed = False
    if not name:
        return jsonify(error="Missing filename"), 400
    root = Path(user_dir("DECRYPTED_FOLDER", g.user["id"]))
    src = Path(user_dir("UPLOAD_FOLDER", g.user["id"])) / (ENC_PREFIX + name)
    for path in [src, *root.glob("*/" + name)]:
        if name and os.path.isfile(path):
            os.remove(path)
            removed = True
    if not removed:
        return jsonify(error="No file with that name."), 404
    current_app.logger.info("delete user_id=%s file=%s", g.user["id"], name)
    return jsonify(message=f"{name} deleted.")


# ---------- errors ----------
@bp.app_errorhandler(CSRFError)
def csrf_error(e):
    return jsonify(error=f"CSRF check failed: {e.description}"), 400


@bp.app_errorhandler(413)
def too_large(e):
    return jsonify(error="File is larger than the 16 MB limit."), 413
