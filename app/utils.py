import os

from flask import current_app
from werkzeug.utils import secure_filename

ENC_PREFIX = "encrypted_"


def allowed_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in current_app.config["ALLOWED_EXTENSIONS"]


def clean_name(raw: str) -> str:
    """secure_filename + drop the 'encrypted_' prefix so users can use either name."""
    name = secure_filename(raw or "")
    return name[len(ENC_PREFIX):] if name.startswith(ENC_PREFIX) else name


def user_dir(config_key: str, user_id) -> str:
    """Per-user directory. int() guarantees the id is digits only (no path tricks)."""
    path = os.path.join(current_app.config[config_key], str(int(user_id)))
    os.makedirs(path, exist_ok=True)
    return path


def list_names(directory: str, strip_prefix: bool = False):
    names = sorted(n for n in os.listdir(directory) if os.path.isfile(os.path.join(directory, n)) and n != ".gitkeep")
    return [n[len(ENC_PREFIX):] if strip_prefix and n.startswith(ENC_PREFIX) else n for n in names]
