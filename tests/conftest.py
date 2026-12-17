import os
import re

import pytest

os.environ.update(SECRET_KEY="t" * 32, GITHUB_CLIENT_ID="id", GITHUB_CLIENT_SECRET="secret")

from app import create_app  # noqa: E402


@pytest.fixture()
def app(tmp_path):
    app = create_app()
    app.config.update(TESTING=True, UPLOAD_FOLDER=str(tmp_path / "up"), DECRYPTED_FOLDER=str(tmp_path / "dec"))
    return app


@pytest.fixture()
def browser(app):
    """Test client that is logged in through a cookie session, plus its CSRF token."""
    c = app.test_client()
    with c.session_transaction() as s:
        s["user"] = {"id": 42, "login": "tester"}
    html = c.get("/file_upload").get_data(as_text=True)
    c.csrf = re.search(r'name="csrf-token" content="([^"]+)"', html).group(1)
    return c


@pytest.fixture()
def cli(app, monkeypatch):
    """Test client that authenticates with a (mocked) GitHub Bearer token."""
    import app.oauth as o
    monkeypatch.setattr(o, "_user_from_bearer", lambda h: {"id": 7, "login": "cli"} if h == "Bearer good" else None)
    c = app.test_client()
    c.h = {"Authorization": "Bearer good"}
    return c
