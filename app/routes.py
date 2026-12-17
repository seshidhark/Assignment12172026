import os
import shutil

from flask import (
    Blueprint,
    current_app,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from flask_wtf.csrf import CSRFError
from werkzeug.utils import secure_filename

from . import oauth_client
from .encryption import DecryptionError, decrypt_bytes, encrypt_bytes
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
    name = secure_filename(f.filename)
    if not name or not allowed_file(name):
        allowed = ", ".join(sorted(current_app.config["ALLOWED_EXTENSIONS"]))
        return respond(400, f"This file type is not allowed. Allowed types: {allowed}.", "file_upload.html")
    if len(password) < current_app.config["MIN_PASSWORD_LENGTH"]:
        return respond(400, "Use a password of at least 8 characters.", "file_upload.html")

    blob = encrypt_bytes(f.read(), password)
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
            plain = decrypt_bytes(fh.read(), password)
    except DecryptionError as exc:
        current_app.logger.warning("decrypt failed user_id=%s file=%s", g.user["id"], name)
        return respond(403, str(exc) + ".", "file_retrieve.html")
    with open(os.path.join(user_dir("DECRYPTED_FOLDER", g.user["id"]), name), "wb") as out:
        out.write(plain)
    return respond(200, f"{name} was decrypted and is ready to download.", "file_retrieve.html",
                   filename=name, size=len(plain), download_url=url_for("main.file_download", filename=name))


@bp.route("/file_download", defaults={"filename": None})
@bp.route("/file_download/<path:filename>")
@login_required
def file_download(filename):
    folder = user_dir("DECRYPTED_FOLDER", g.user["id"])
    if filename is None:
        return render_template("file_download.html", files=list_names(folder))
    name = clean_name(filename)
    if not name or not os.path.isfile(os.path.join(folder, name)):
        return respond(404, "File not decrypted yet. Retrieve it first.", "file_download.html", files=list_names(folder))
    return send_from_directory(folder, name, as_attachment=True)


@bp.route("/file_list")
@login_required
def file_list():
    encrypted = list_names(user_dir("UPLOAD_FOLDER", g.user["id"]), strip_prefix=True)
    decrypted = list_names(user_dir("DECRYPTED_FOLDER", g.user["id"]))
    if g.api:
        return jsonify(encrypted=encrypted, decrypted=decrypted)
    return render_template("file_list.html", encrypted=encrypted, decrypted=decrypted)


@bp.route("/file_delete/<path:filename>", methods=["DELETE"])
@login_required
def file_delete(filename):
    name = clean_name(filename)
    removed = False
    for folder, fname in (("UPLOAD_FOLDER", ENC_PREFIX + name), ("DECRYPTED_FOLDER", name)):
        path = os.path.join(user_dir(folder, g.user["id"]), fname)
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
