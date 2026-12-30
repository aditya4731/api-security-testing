# API Security Testing

[![tests](https://github.com/aditya4731/api-security-testing/actions/workflows/tests.yml/badge.svg)](https://github.com/aditya4731/api-security-testing/actions) ![License: MIT](https://img.shields.io/badge/license-MIT-blue)
![Python](https://img.shields.io/badge/python-3.12-blue) ![pytest](https://img.shields.io/badge/pytest-security%20suite-green)

An automated **API security regression suite** written with **Python + pytest**. It proves that common
API security controls (from the **OWASP API Security Top 10**) hold, and it fails the build the moment one
breaks. A small self-contained Flask API ships as the target under test, so the suite runs anywhere with
no external services and all data is made up.

## Why this exists
Functional tests check that a feature works. These tests check that it is **safe**: that access control,
authentication and hardening cannot be bypassed. They are the kind of checks I run in VAPT work, turned into
a suite a CI pipeline can run on every pull request.

## What it checks
| Area | Checks |
|---|---|
| Authentication | login works, wrong password rejected, no username enumeration, missing token rejected |
| Token integrity | tampered / wrongly-signed tokens rejected (HMAC-SHA256) |
| Access control (IDOR / BOLA) | a user cannot read another user's object |
| Function-level authZ | a normal user cannot reach admin-only endpoints |
| Input validation | non-numeric and path-traversal-style IDs rejected |
| Response hardening | `X-Content-Type-Options`, `X-Frame-Options`, `CSP`, `HSTS` present; `Server` banner hidden |
| Rate limiting | repeated logins start returning `429 Too Many Requests` |
| Information leakage | errors return a clean message, never a stack trace |

Each check maps to a real OWASP API risk: **API1 BOLA**, **API2 Broken Authentication**,
**API5 Broken Function-Level Authorization**, **API8 Security Misconfiguration**.

## Run it
```bash
python -m venv .venv
.venv\Scripts\activate        # source .venv/bin/activate on Linux/macOS
pip install -r requirements.txt
pytest
```

Run the demo target on its own:
```bash
python target/app.py          # serves on http://127.0.0.1:5000
```

## Layout
```
target/app.py                 demo API (the target under test), secure by design
tests/test_authentication.py  login, token tampering, user enumeration
tests/test_access_control.py  IDOR/BOLA, admin-only routes, input validation
tests/test_headers_and_hardening.py  security headers, rate limiting, error leakage
.github/workflows/tests.yml   runs the suite on every push and PR
```

## Point it at your own API
The tests drive the target through a Flask test client. To test a live API instead, swap the `client`
fixture in `tests/conftest.py` for a thin `requests` wrapper that sends the same calls to your base URL,
and keep the assertions. The checks are deliberately control-focused, not implementation-specific.

## License
MIT. All users, notes and secrets here are fictional; no real or company data is used.
