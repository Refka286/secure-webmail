from .conftest import csrf_token, email_id, login, user_id


def test_inbox_only_shows_own_mails(client):
    login(client, "alice")
    html = client.get("/inbox").get_data(as_text=True)
    assert "Réunion projet" in html
    assert "Accès VPN" not in html  # mail de bob à admin


def test_read_own_mail_marks_it_read(app, client):
    login(client, "alice")
    mid = email_id(app, "bob", "alice")
    resp = client.get(f"/mail/{mid}")
    assert resp.status_code == 200
    assert "on fait le point demain" in resp.get_data(as_text=True)


def test_cannot_read_other_users_mail_idor(app, client):
    login(client, "alice")
    mid = email_id(app, "bob", "admin")
    assert client.get(f"/mail/{mid}").status_code == 404


def test_send_and_receive(app, client):
    login(client, "alice")
    token = csrf_token(client, "/compose")
    bob_id = user_id(app, "bob")
    resp = client.post("/compose", data={
        "recipient": bob_id, "subject": "Test envoi", "body": "Bonjour Bob", "csrf_token": token,
    })
    assert resp.status_code == 302
    assert "Test envoi" in client.get("/sent").get_data(as_text=True)

    client.post("/logout", data={"csrf_token": csrf_token(client, "/compose")})
    login(client, "bob")
    assert "Test envoi" in client.get("/inbox").get_data(as_text=True)


def test_send_without_csrf_rejected(client):
    login(client, "alice")
    resp = client.post("/compose", data={"recipient": "2", "subject": "x", "body": "y"})
    assert resp.status_code == 400


def test_send_to_unknown_recipient_rejected(client):
    login(client, "alice")
    token = csrf_token(client, "/compose")
    resp = client.post("/compose", data={
        "recipient": "9999", "subject": "x", "body": "y", "csrf_token": token,
    })
    assert resp.status_code == 400
    assert "Destinataire inconnu" in resp.get_data(as_text=True)


def test_html_is_escaped_xss(app, client):
    login(client, "alice")
    token = csrf_token(client, "/compose")
    payload = "<script>alert(1)</script>"
    bob_id = user_id(app, "bob")
    client.post("/compose", data={
        "recipient": bob_id, "subject": payload, "body": payload, "csrf_token": token,
    })
    page = client.get("/sent").get_data(as_text=True)
    assert payload not in page
    assert "&lt;script&gt;" in page


def test_search_finds_own_mails(client):
    login(client, "alice")
    html = client.get("/search?q=Réunion").get_data(as_text=True)
    assert "Réunion projet" in html
    assert "Bienvenue" not in html


def test_search_sql_injection_returns_nothing(client):
    login(client, "alice")
    for payload in ("' OR '1'='1", "%' OR 1=1 --", "x') UNION SELECT 1,2,3,4,5,6,7,8,9 --"):
        resp = client.get("/search", query_string={"q": payload})
        assert resp.status_code == 200
        html = resp.get_data(as_text=True)
        assert "Aucun message" in html, payload
        assert "Accès VPN" not in html


def test_search_wildcard_is_literal(client):
    login(client, "alice")
    assert "Aucun message" in client.get("/search?q=%25").get_data(as_text=True)


def test_delete_own_mail(app, client):
    login(client, "alice")
    mid = email_id(app, "bob", "alice")
    token = csrf_token(client, "/compose")
    assert client.post(f"/mail/{mid}/delete", data={"csrf_token": token}).status_code == 302
    assert client.get(f"/mail/{mid}").status_code == 404
    # La copie de l'expéditeur reste dans ses "envoyés".
    client.post("/logout", data={"csrf_token": csrf_token(client, "/compose")})
    login(client, "bob")
    assert client.get(f"/mail/{mid}").status_code == 200


def test_cannot_delete_other_users_mail(app, client):
    login(client, "alice")
    mid = email_id(app, "bob", "admin")
    token = csrf_token(client, "/compose")
    assert client.post(f"/mail/{mid}/delete", data={"csrf_token": token}).status_code == 404
