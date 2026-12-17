import io
import os
import subprocess
import sys
import threading
from pathlib import Path
from unittest.mock import Mock

from werkzeug.serving import make_server


def prepare(cli):
    data = {"password": "password123", "file": (io.BytesIO(b"private content"), "test.txt")}
    assert cli.post("/file_upload", headers=cli.h, data=data).status_code == 201
    assert cli.post("/file_retrieve/test.txt", headers=cli.h, data={"password": "password123"}).status_code == 200


def test_one_time_download_and_logging(cli, app, caplog):
    prepare(cli)
    ticket, = Path(app.config["DECRYPTED_FOLDER"]).rglob("test.txt")
    assert b"private content" not in ticket.read_bytes()
    result = cli.get("/file_download/test.txt", headers=cli.h)
    assert result.data == b"private content"
    assert result.headers["Cache-Control"] == "no-store"
    assert not ticket.exists()
    assert cli.get("/file_download/test.txt", headers=cli.h).status_code == 404
    assert "download user_id=7 file=test.txt" in caplog.text
    assert "password123" not in caplog.text
    assert "Bearer good" not in caplog.text


def test_expired_download(cli, monkeypatch):
    prepare(cli)
    monkeypatch.setattr("app.routes.DOWNLOAD_TTL", -1)
    assert cli.get("/file_download/test.txt", headers=cli.h).status_code == 404


def test_authenticated_session_isolation(cli, app):
    prepare(cli)
    other = app.test_client()
    with other.session_transaction() as session:
        session["user"] = {"id": 7, "login": "cli"}
    assert other.get("/file_download/test.txt").status_code == 404
    assert cli.get("/file_download/test.txt", headers=cli.h).status_code == 200


def test_oauth_callback(app, monkeypatch):
    from app import oauth_client
    client = app.test_client()
    with app.app_context():
        github = oauth_client.github
    monkeypatch.setattr(github, "authorize_access_token", Mock(return_value={"access_token": "mock-token"}))
    monkeypatch.setattr(github, "get", Mock(return_value=Mock(json=lambda: {"id": 42, "login": "tester"})))
    assert client.get("/auth/callback").status_code == 302
    with client.session_transaction() as session:
        assert session["user"]["id"] == 42
        assert "mock-token" not in str(dict(session))


def test_cli_over_http(cli, app, tmp_path):
    server = make_server("127.0.0.1", 0, app)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    script = Path(__file__).resolve().parents[1] / "misc" / "command-line_operator.py"
    env = dict(os.environ, GITHUB_TOKEN="good", SSFS_URL=f"http://127.0.0.1:{server.server_port}", NO_PROXY="127.0.0.1")

    def run(*args):
        return subprocess.run([sys.executable, str(script), *args], cwd=tmp_path, env=env,
                              start_new_session=(os.name == "posix"), input="password123\n", text=True, capture_output=True, timeout=20, check=True).stdout
    try:
        source = tmp_path / "source" / "report.txt"
        source.parent.mkdir()
        source.write_bytes(b"verified payload")
        run("upload", str(source))
        assert "report.txt" in run("list")
        run("retrieve", "report.txt")
        run("download", "report.txt")
        assert (tmp_path / "report.txt").read_bytes() == source.read_bytes()
        run("delete", "report.txt")
        assert "report.txt" not in run("list")
    finally:
        server.shutdown()
        worker.join()
        server.server_close()


def test_oauth_redirect(app):
    from urllib.parse import parse_qs, urlsplit

    redirect = app.test_client().get("/login/github")
    assert redirect.status_code == 302
    target = urlsplit(redirect.location)
    assert target.netloc == "github.com"
    query = parse_qs(target.query)
    assert query["state"][0]
    assert query["redirect_uri"] == ["http://localhost/auth/callback"]


def test_new_upload_invalidates_download(cli):
    prepare(cli)
    data = {"password": "password123", "file": (io.BytesIO(b"new content"), "test.txt")}
    assert cli.post("/file_upload", headers=cli.h, data=data).status_code == 201
    assert cli.get("/file_download/test.txt", headers=cli.h).status_code == 404
