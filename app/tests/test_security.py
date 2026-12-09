def test_security_headers_present(client):
    resp = client.get("/login")
    h = resp.headers
    assert "default-src 'self'" in h["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in h["Content-Security-Policy"]
    assert h["X-Content-Type-Options"] == "nosniff"
    assert h["X-Frame-Options"] == "DENY"
    assert h["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert h["Cache-Control"] == "no-store"


def test_healthz(client):
    resp = client.get("/healthz")
    assert resp.status_code == 200
    assert resp.get_json() == {"status": "ok"}


def test_readyz_ok(client):
    resp = client.get("/readyz")
    assert resp.status_code == 200
    assert resp.get_json()["database"] == "up"


def test_readyz_db_down(app, client):
    app.config["DATABASE"] = "/nonexistent-dir/x.db"
    assert client.get("/readyz").status_code == 503


def test_unknown_page_404(client):
    assert client.get("/does-not-exist").status_code == 404
