import json
import logging

from prometheus_client import REGISTRY

from webmail.observability import JsonFormatter

from .conftest import PASSWORD, csrf_token, login, user_id


def metric(name, **labels):
    return REGISTRY.get_sample_value(name, labels) or 0.0


def test_http_metrics_use_route_template(client, app):
    login(client)
    eid = 1
    before = metric("http_requests_total", method="GET",
                    endpoint="/mail/<int:email_id>", status="200")
    client.get(f"/mail/{eid}")
    after = metric("http_requests_total", method="GET",
                   endpoint="/mail/<int:email_id>", status="200")
    assert after == before + 1  # gabarit de route, pas l'URL réelle (cardinalité bornée)
    assert metric("http_request_duration_seconds_bucket",
                  method="GET", endpoint="/mail/<int:email_id>", le="0.3") >= 1


def test_unknown_url_is_labelled_unmatched(client):
    before = metric("http_requests_total", method="GET", endpoint="unmatched", status="404")
    client.get("/does-not-exist/xyz")
    assert metric("http_requests_total", method="GET",
                  endpoint="unmatched", status="404") == before + 1


def test_login_metrics(client):
    ok0 = metric("webmail_login_attempts_total", result="success")
    ko0 = metric("webmail_login_attempts_total", result="failure")
    login(client, password="wrong")
    login(client)
    assert metric("webmail_login_attempts_total", result="failure") == ko0 + 1
    assert metric("webmail_login_attempts_total", result="success") == ok0 + 1


def test_rate_limited_login_is_counted(client):
    rl0 = metric("webmail_login_attempts_total", result="rate_limited")
    for _ in range(6):
        login(client, password="wrong")
    assert metric("webmail_login_attempts_total", result="rate_limited") > rl0


def test_email_sent_metric(client, app):
    login(client)
    sent0 = metric("webmail_emails_sent_total")
    client.post("/compose", data={
        "recipient": user_id(app, "bob"), "subject": "Hi", "body": "Hello",
        "csrf_token": csrf_token(client, "/compose"),
    })
    assert metric("webmail_emails_sent_total") == sent0 + 1


def test_active_sessions_gauge(client):
    login(client)
    client.get("/inbox")
    assert metric("webmail_active_sessions") >= 1


def test_pages_embed_rum_script_and_csrf_meta(client):
    login(client)
    html = client.get("/inbox").get_data(as_text=True)
    assert 'src="/static/rum.js"' in html
    assert 'name="csrf-token"' in html
    assert 'data-page="mail.inbox"' in html


def _rum(client, payload, token=True):
    headers = {"X-CSRFToken": csrf_token(client)} if token else {}
    return client.post("/rum", json=payload, headers=headers)


def test_rum_records_timings(client):
    before = metric("webmail_rum_page_load_seconds_count", page="auth.login")
    resp = _rum(client, {"page": "auth.login", "load": 0.42, "ttfb": 0.05, "dom": 0.3})
    assert resp.status_code == 204
    assert metric("webmail_rum_page_load_seconds_count", page="auth.login") == before + 1


def test_rum_requires_csrf(client):
    resp = _rum(client, {"page": "auth.login", "load": 0.4}, token=False)
    assert resp.status_code == 400


def test_rum_rejects_unknown_page_and_bad_values(client):
    # Page inconnue : refusée pour éviter l'explosion de cardinalité des labels.
    assert _rum(client, {"page": "evil<script>", "load": 0.4}).status_code == 400
    assert _rum(client, {"page": "auth.login", "load": -1}).status_code == 400
    assert _rum(client, {"page": "auth.login", "load": 1e9}).status_code == 400
    assert _rum(client, {"page": "auth.login", "load": "1"}).status_code == 400
    assert _rum(client, ["not", "a", "dict"]).status_code == 400


def _format(**extra):
    record = logging.LogRecord("webmail", logging.INFO, __file__, 1, "msg", None, None)
    for k, v in extra.items():
        setattr(record, k, v)
    return json.loads(JsonFormatter().format(record))


def test_json_log_has_required_fields():
    entry = _format(event="http_request", user="alice", endpoint="/inbox",
                    status=200, duration_ms=12.3)
    for field in ("timestamp", "level", "message", "user", "endpoint", "status", "duration_ms"):
        assert field in entry
    assert entry["timestamp"].endswith("Z")


def test_json_log_drops_non_whitelisted_fields():
    # Même si un développeur passe un champ sensible en extra, il n'est pas journalisé.
    entry = _format(password=PASSWORD, body="secret mail content", user="alice")
    serialized = json.dumps(entry)
    assert PASSWORD not in serialized
    assert "secret mail content" not in serialized
    assert entry["user"] == "alice"


def test_login_failure_log_never_contains_password(client, caplog):
    caplog.set_level(logging.INFO)
    login(client, password="Sup3r-Secret-Typed-Password")
    formatter = JsonFormatter()
    lines = [formatter.format(r) for r in caplog.records]
    assert any('"login_failure"' in line for line in lines)
    assert not any("Sup3r-Secret-Typed-Password" in line for line in lines)
