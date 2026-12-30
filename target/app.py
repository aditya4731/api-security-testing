"""A small, self-contained demo API used as the target under test.

It is written to be SECURE on purpose: the security test suite in tests/
proves each control still holds. All data is made up and in-memory.
No real users, secrets or company data.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import time
from http import HTTPStatus

from flask import Flask, g, jsonify, request

SECRET = os.environ.get("DEMO_JWT_SECRET", "demo-signing-key-not-a-real-secret")

# in-memory "database" -- made-up data only
USERS = {
    "alice": {"password": "Alice#2026", "role": "user", "id": 1},
    "bob": {"password": "Bob#2026", "role": "user", "id": 2},
    "admin": {"password": "Admin#2026", "role": "admin", "id": 99},
}
# each note belongs to one owner; access control must be enforced per-owner
NOTES = {
    1: {"id": 1, "owner": "alice", "text": "Alice private note"},
    2: {"id": 2, "owner": "bob", "text": "Bob private note"},
}
_TOKENS: dict[str, dict] = {}
_RATE: dict[str, list[float]] = {}
RATE_LIMIT = 10          # requests
RATE_WINDOW = 60.0       # seconds


def make_token(username: str) -> str:
    raw = f"{username}:{secrets.token_hex(8)}:{int(time.time())}"
    sig = hmac.new(SECRET.encode(), raw.encode(), hashlib.sha256).hexdigest()
    token = f"{raw}.{sig}"
    _TOKENS[token] = {"user": username}
    return token


def verify_token(token: str) -> str | None:
    if not token or "." not in token:
        return None
    raw, _, sig = token.rpartition(".")
    expected = hmac.new(SECRET.encode(), raw.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):   # reject tampered tokens
        return None
    record = _TOKENS.get(token)
    return record["user"] if record else None


def create_app() -> Flask:
    app = Flask(__name__)
    _TOKENS.clear()
    _RATE.clear()

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Content-Security-Policy"] = "default-src 'none'"
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        resp.headers["Cache-Control"] = "no-store"
        resp.headers.pop("Server", None)
        return resp

    def rate_limited(key: str) -> bool:
        now = time.time()
        hits = [t for t in _RATE.get(key, []) if now - t < RATE_WINDOW]
        hits.append(now)
        _RATE[key] = hits
        return len(hits) > RATE_LIMIT

    def current_user() -> str | None:
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        return verify_token(auth[7:])

    @app.post("/login")
    def login():
        if rate_limited("login:" + request.remote_addr):
            return jsonify(error="too many requests"), HTTPStatus.TOO_MANY_REQUESTS
        data = request.get_json(silent=True) or {}
        username = str(data.get("username", ""))
        password = str(data.get("password", ""))
        user = USERS.get(username)
        # constant-time-ish compare; same error for bad user or bad password
        if not user or not hmac.compare_digest(user["password"], password):
            return jsonify(error="invalid credentials"), HTTPStatus.UNAUTHORIZED
        return jsonify(token=make_token(username))

    @app.get("/notes/<note_id>")
    def get_note(note_id):
        user = current_user()
        if not user:
            return jsonify(error="authentication required"), HTTPStatus.UNAUTHORIZED
        if not re.fullmatch(r"\d+", note_id):      # strict input validation
            return jsonify(error="invalid id"), HTTPStatus.BAD_REQUEST
        note = NOTES.get(int(note_id))
        if not note:
            return jsonify(error="not found"), HTTPStatus.NOT_FOUND
        if note["owner"] != user and USERS[user]["role"] != "admin":
            # block IDOR / BOLA: you may not read another user's note
            return jsonify(error="forbidden"), HTTPStatus.FORBIDDEN
        return jsonify(note)

    @app.get("/admin/users")
    def admin_users():
        user = current_user()
        if not user:
            return jsonify(error="authentication required"), HTTPStatus.UNAUTHORIZED
        if USERS[user]["role"] != "admin":         # function-level access control
            return jsonify(error="forbidden"), HTTPStatus.FORBIDDEN
        return jsonify(users=[{"username": u, "role": USERS[u]["role"]} for u in USERS])

    @app.errorhandler(HTTPStatus.INTERNAL_SERVER_ERROR)
    def no_stack_trace(_e):                        # never leak stack traces
        return jsonify(error="internal error"), HTTPStatus.INTERNAL_SERVER_ERROR

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000)
