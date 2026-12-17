import io
import os


def upload(c, name="a.txt", body=b"hello secret", pw="password123", **form):
    return c.post("/file_upload", data={"password": pw, "file": (io.BytesIO(body), name), **form})


def test_health(app):
    assert app.test_client().get("/healthz").json == {"status": "ok"}


def test_anonymous_redirected(app):
    assert app.test_client().get("/file_list").status_code == 302


def test_security_headers(app):
    h = app.test_client().get("/login").headers
    assert "script-src 'self'" in h["Content-Security-Policy"]
    assert h["X-Content-Type-Options"] == "nosniff"
    assert "Strict-Transport-Security" in h


def test_csrf_required_for_browser(browser):
    assert upload(browser).status_code == 400


def test_upload_encrypts_and_sanitises_name(browser, app):
    r = upload(browser, name="../../a b.txt", csrf_token=browser.csrf)
    assert r.status_code == 201
    path = os.path.join(app.config["UPLOAD_FOLDER"], "42", "encrypted_a_b.txt")
    assert b"hello secret" not in open(path, "rb").read()


def test_disallowed_extension(browser):
    assert upload(browser, name="evil.exe", csrf_token=browser.csrf).status_code == 400


def test_short_password_rejected(browser):
    assert upload(browser, pw="short", csrf_token=browser.csrf).status_code == 400


def test_full_browser_flow(browser):
    upload(browser, csrf_token=browser.csrf)
    bad = browser.post("/file_retrieve", data={"csrf_token": browser.csrf, "filename": "a.txt", "password": "wrong-pass"})
    assert bad.status_code == 403
    ok = browser.post("/file_retrieve", data={"csrf_token": browser.csrf, "filename": "a.txt", "password": "password123"})
    assert ok.status_code == 200
    assert browser.get("/file_download/a.txt").data == b"hello secret"
    assert browser.delete("/file_delete/a.txt").status_code == 400            # CSRF missing
    assert browser.delete("/file_delete/a.txt", headers={"X-CSRFToken": browser.csrf}).status_code == 200
    assert browser.delete("/file_delete/a.txt", headers={"X-CSRFToken": browser.csrf}).status_code == 404


def test_users_are_isolated(app, browser):
    upload(browser, csrf_token=browser.csrf)
    other = app.test_client()
    with other.session_transaction() as s:
        s["user"] = {"id": 99, "login": "other"}
    assert other.get("/file_download/a.txt").status_code == 404


def test_cli_bearer_flow(cli):
    assert cli.get("/file_list", headers={"Authorization": "Bearer bad"}).status_code == 401
    r = cli.post("/file_upload", headers=cli.h, data={"password": "password123", "file": (io.BytesIO(b"cli"), "n.txt")})
    assert r.status_code == 201
    assert cli.get("/file_list", headers=cli.h).json["encrypted"] == ["n.txt"]
    assert cli.post("/file_retrieve/n.txt", headers=cli.h, data={"password": "password123"}).status_code == 200
    assert cli.get("/file_download/n.txt", headers=cli.h).data == b"cli"
    assert cli.delete("/file_delete/n.txt", headers=cli.h).status_code == 200


def test_logout_wipes_decrypted_copies(app, browser):
    upload(browser, csrf_token=browser.csrf)
    browser.post("/file_retrieve", data={"csrf_token": browser.csrf, "filename": "a.txt", "password": "password123"})
    folder = os.path.join(app.config["DECRYPTED_FOLDER"], "42")
    assert any(files for _, _, files in os.walk(folder))
    browser.post("/logout", data={"csrf_token": browser.csrf})
    assert not os.path.exists(folder)
