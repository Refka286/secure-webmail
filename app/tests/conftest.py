import re
import sqlite3

import pytest

from webmail import create_app
from webmail.extensions import limiter

PASSWORD = "test-password-123"
_CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')


@pytest.fixture
def app(tmp_path):
    app = create_app({
        "TESTING": True,
        "SECRET_KEY": "test-secret-key-not-for-production",
        "SEED_PASSWORD": PASSWORD,
        "DATABASE": str(tmp_path / "test.db"),
    })
    limiter.reset()  # compteur anti brute force remis à zéro entre les tests
    yield app


@pytest.fixture
def client(app):
    return app.test_client()


def csrf_token(client, url="/login"):
    html = client.get(url).get_data(as_text=True)
    match = _CSRF_RE.search(html)
    assert match, f"pas de jeton CSRF sur {url}"
    return match.group(1)


def login(client, username="alice", password=PASSWORD):
    token = csrf_token(client, "/login")
    return client.post("/login", data={
        "username": username, "password": password, "csrf_token": token,
    })


def email_id(app, sender, recipient):
    """Id du premier mail seedé de `sender` vers `recipient`."""
    conn = sqlite3.connect(app.config["DATABASE"])
    row = conn.execute(
        "SELECT e.id FROM emails e JOIN users s ON s.id = e.sender_id "
        "JOIN users r ON r.id = e.recipient_id WHERE s.username = ? AND r.username = ? "
        "ORDER BY e.id LIMIT 1", (sender, recipient),
    ).fetchone()
    conn.close()
    return row[0]


def user_id(app, username):
    conn = sqlite3.connect(app.config["DATABASE"])
    row = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
    conn.close()
    return str(row[0])
