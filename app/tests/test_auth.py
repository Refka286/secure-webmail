import pytest

from webmail import create_app

from .conftest import PASSWORD, csrf_token, login


def test_login_ok_redirects_to_inbox(client):
    resp = login(client)
    assert resp.status_code == 302
    assert resp.headers["Location"].endswith("/inbox")
    assert "Réunion projet" in client.get("/inbox").get_data(as_text=True)


def test_login_wrong_password(client):
    resp = login(client, password="wrong")
    assert resp.status_code == 401
    assert "Identifiant ou mot de passe incorrect" in resp.get_data(as_text=True)


def test_login_unknown_user_same_message(client):
    resp = login(client, username="mallory")
    assert resp.status_code == 401
    assert "Identifiant ou mot de passe incorrect" in resp.get_data(as_text=True)


def test_password_is_hashed_with_argon2(app):
    import sqlite3
    conn = sqlite3.connect(app.config["DATABASE"])
    hashes = [r[0] for r in conn.execute("SELECT password_hash FROM users")]
    conn.close()
    assert all(h.startswith("$argon2id$") for h in hashes)
    assert PASSWORD not in hashes


def test_pages_require_login(client):
    for url in ("/inbox", "/sent", "/compose", "/search?q=x", "/mail/1"):
        resp = client.get(url)
        assert resp.status_code == 302, url
        assert resp.headers["Location"].endswith("/login")


def test_session_cookie_flags(client):
    resp = login(client)
    cookie = resp.headers["Set-Cookie"]
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie


def test_logout_requires_post_and_clears_session(client):
    login(client)
    assert client.get("/logout").status_code == 405
    token = csrf_token(client, "/compose")
    client.post("/logout", data={"csrf_token": token})
    assert client.get("/inbox").status_code == 302


def test_login_without_csrf_token_rejected(client):
    resp = client.post("/login", data={"username": "alice", "password": PASSWORD})
    assert resp.status_code == 400
    assert "CSRF" in resp.get_data(as_text=True)


def test_login_rate_limited(client):
    for _ in range(5):
        assert login(client, password="wrong").status_code == 401
    assert login(client, password="wrong").status_code == 429


@pytest.mark.parametrize("key", [None, "", "change-me"])
def test_refuses_weak_secret_key(tmp_path, key):
    with pytest.raises(RuntimeError):
        create_app({"SECRET_KEY": key, "SEED_PASSWORD": "x",
                    "DATABASE": str(tmp_path / "db.sqlite")})
