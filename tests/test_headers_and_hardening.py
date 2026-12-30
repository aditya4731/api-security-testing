"""Transport/response hardening: security headers, rate limiting, no info leak."""


def test_security_headers_present(client, alice_token):
    r = client.get("/notes/1", headers={"Authorization": f"Bearer {alice_token}"})
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"
    assert "default-src" in r.headers["Content-Security-Policy"]
    assert "max-age=" in r.headers["Strict-Transport-Security"]


def test_server_banner_is_not_exposed(client):
    r = client.post("/login", json={"username": "alice", "password": "x"})
    assert "Server" not in r.headers


def test_login_is_rate_limited(client):
    codes = [
        client.post("/login", json={"username": "alice", "password": "x"}).status_code
        for _ in range(15)
    ]
    # after the limit, the API must start returning 429
    assert 429 in codes


def test_unknown_note_gives_clean_not_found(client, alice_token):
    r = client.get("/notes/4242", headers={"Authorization": f"Bearer {alice_token}"})
    assert r.status_code == 404
    body = r.get_json()
    assert set(body.keys()) == {"error"}        # no stack trace / internals leaked
