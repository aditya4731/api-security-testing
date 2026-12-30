import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from target.app import create_app  # noqa: E402


@pytest.fixture()
def client():
    app = create_app()
    app.testing = True
    return app.test_client()


def token_for(client, username, password):
    r = client.post("/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.get_json()
    return r.get_json()["token"]


@pytest.fixture()
def alice_token(client):
    return token_for(client, "alice", "Alice#2026")


@pytest.fixture()
def admin_token(client):
    return token_for(client, "admin", "Admin#2026")
