"""Authentication controls: login, bad creds, token tampering, user enumeration."""


def test_login_succeeds_with_valid_credentials(client):
    r = client.post("/login", json={"username": "alice", "password": "Alice#2026"})
    assert r.status_code == 200
    assert r.get_json()["token"]


def test_login_fails_with_wrong_password(client):
    r = client.post("/login", json={"username": "alice", "password": "wrong"})
    assert r.status_code == 401


def test_error_is_same_for_unknown_user_and_bad_password(client):
    unknown = client.post("/login", json={"username": "ghost", "password": "x"})
    badpass = client.post("/login", json={"username": "alice", "password": "x"})
    # identical response = no username enumeration
    assert unknown.status_code == badpass.status_code == 401
    assert unknown.get_json() == badpass.get_json()


def test_protected_route_requires_token(client):
    assert client.get("/notes/1").status_code == 401


def test_tampered_token_is_rejected(client, alice_token):
    raw, _, _sig = alice_token.rpartition(".")
    forged = raw + "." + ("0" * 64)
    r = client.get("/notes/1", headers={"Authorization": f"Bearer {forged}"})
    assert r.status_code == 401


def test_token_without_bearer_prefix_is_rejected(client, alice_token):
    r = client.get("/notes/1", headers={"Authorization": alice_token})
    assert r.status_code == 401
