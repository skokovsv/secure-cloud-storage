from sqlalchemy import text

from app.db import engine


def rows():
    query = text("SELECT event_type, result, user_id, ip, target FROM audit_events ORDER BY id")
    with engine.connect() as conn:
        return conn.execute(query).all()


def test_registration_and_login_are_recorded(client, alice_auth):
    events = [(r.event_type, r.result) for r in rows()]

    assert ("user.register", "success") in events
    assert ("user.login", "success") in events


def test_duplicate_registration_is_recorded_as_failure(client, alice_auth):
    client.post("/register", json={"username": "alice", "password": "correct-horse-battery"})

    assert ("user.register", "failure") in [(r.event_type, r.result) for r in rows()]


def test_failed_logins_are_recorded_with_and_without_account(client, alice_auth):
    client.post("/login", data={"username": "alice", "password": "wrong"})
    client.post("/login", data={"username": "nobody", "password": "wrong"})

    failures = [r for r in rows() if r.event_type == "user.login" and r.result == "failure"]

    assert {r.target for r in failures} == {"alice", "nobody"}
    assert next(r for r in failures if r.target == "alice").user_id is not None
    assert next(r for r in failures if r.target == "nobody").user_id is None


def test_blocked_login_is_recorded(client, alice_auth):
    with engine.begin() as conn:
        conn.execute(text("UPDATE users SET is_active = false WHERE username = 'alice'"))

    response = client.post(
        "/login", data={"username": "alice", "password": "correct-horse-battery"}
    )

    assert response.status_code == 403
    assert ("user.login", "blocked") in [(r.event_type, r.result) for r in rows()]


def test_secrets_never_reach_the_audit_log(client, alice_auth):
    client.post("/login", data={"username": "alice", "password": "super-secret-password"})

    dump = str(rows())

    assert "super-secret-password" not in dump
    assert "correct-horse-battery" not in dump
    assert "Bearer" not in dump
