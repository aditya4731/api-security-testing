"""Access control: IDOR/BOLA, function-level authorization, input validation."""


def test_owner_can_read_own_note(client, alice_token):
    r = client.get("/notes/1", headers={"Authorization": f"Bearer {alice_token}"})
    assert r.status_code == 200
    assert r.get_json()["owner"] == "alice"


def test_idor_blocked_reading_another_users_note(client, alice_token):
    # alice (note 1) must not read bob's note (note 2)
    r = client.get("/notes/2", headers={"Authorization": f"Bearer {alice_token}"})
    assert r.status_code == 403


def test_admin_can_read_any_note(client, admin_token):
    r = client.get("/notes/2", headers={"Authorization": f"Bearer {admin_token}"})
    assert r.status_code == 200


def test_normal_user_cannot_reach_admin_endpoint(client, alice_token):
    r = client.get("/admin/users", headers={"Authorization": f"Bearer {alice_token}"})
    assert r.status_code == 403


def test_admin_endpoint_requires_auth(client):
    assert client.get("/admin/users").status_code == 401


def test_non_numeric_id_is_rejected(client, alice_token):
    r = client.get("/notes/abc", headers={"Authorization": f"Bearer {alice_token}"})
    assert r.status_code == 400


def test_path_traversal_style_id_is_rejected(client, alice_token):
    r = client.get("/notes/..%2f..%2fetc%2fpasswd",
                   headers={"Authorization": f"Bearer {alice_token}"})
    assert r.status_code in (400, 404)
