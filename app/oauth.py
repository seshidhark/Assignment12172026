import hashlib
import time
from functools import wraps

import requests
from flask import current_app, g, jsonify, redirect, request, session, url_for

from . import csrf

_CACHE = {}          # sha256(token) -> (user, expiry)
_CACHE_TTL = 300     # seconds


def _user_from_bearer(header: str):
    """Validate a GitHub token by asking GitHub who it belongs to."""
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token:
        return None
    key = hashlib.sha256(token.encode()).hexdigest()
    hit = _CACHE.get(key)
    if hit and hit[1] > time.time():
        return hit[0]
    try:
        r = requests.get(
            "https://api.github.com/user",
            headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"},
            timeout=5,
        )
    except requests.RequestException:
        return None
    if r.status_code != 200:
        return None
    data = r.json()
    user = {"id": int(data["id"]), "login": data["login"]}
    _CACHE[key] = (user, time.time() + _CACHE_TTL)
    return user


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        header = request.headers.get("Authorization")
        if header:                                   # CLI / curl: bearer token, no cookies involved
            user = _user_from_bearer(header)
            if not user:
                current_app.logger.warning("bearer authentication failed")
                return jsonify(error="Invalid or expired GitHub token"), 401
            current_app.logger.info("bearer authenticated user_id=%s", user["id"])
            g.user, g.api = user, True
        elif "user" in session:                      # browser: cookie session
            g.user, g.api = session["user"], False
            csrf.protect()                           # validates token on POST/PUT/PATCH/DELETE
        else:
            return redirect(url_for("main.login"))
        return view(*args, **kwargs)
    return wrapped
