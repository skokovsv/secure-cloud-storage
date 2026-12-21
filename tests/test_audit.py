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


PDF = b"%PDF-1.4 test"


def upload_pdf(client, headers, name="test.pdf", content=PDF):
    return client.post(
        "/files",
        headers=headers,
        files={"file": (name, content, "application/pdf")},
    )


def events():
    return [(r.event_type, r.result, r.target) for r in rows()]


def test_upload_and_download_are_recorded(client, alice_auth):
    file_id = upload_pdf(client, alice_auth).json()["id"]
    client.get(f"/files/{file_id}", headers=alice_auth)

    assert ("file.upload", "success", file_id) in events()
    assert ("file.download", "success", file_id) in events()


def test_rejected_upload_is_recorded(client, alice_auth):
    upload_pdf(client, alice_auth, name="fake.pdf", content=b"hello")

    assert ("file.upload", "rejected", "fake.pdf") in events()


def test_foreign_access_attempt_is_recorded_as_denied(client, alice_auth, bob_auth):
    file_id = upload_pdf(client, alice_auth).json()["id"]
    client.get(f"/files/{file_id}", headers=bob_auth)

    denied = [r for r in rows() if r.result == "denied"]

    assert len(denied) == 1
    assert denied[0].event_type == "file.download"
    assert denied[0].target == file_id
    assert denied[0].user_id is not None


def test_sharing_and_deleting_are_recorded(client, alice_auth, bob_auth):
    file_id = upload_pdf(client, alice_auth).json()["id"]
    client.post(f"/files/{file_id}/shares", headers=alice_auth, json={"username": "bob"})
    client.delete(f"/files/{file_id}/shares/bob", headers=alice_auth)
    client.delete(f"/files/{file_id}", headers=alice_auth)

    recorded = events()

    assert ("share.grant", "success", f"{file_id}:bob") in recorded
    assert ("share.revoke", "success", f"{file_id}:bob") in recorded
    assert ("file.delete", "success", file_id) in recorded


def test_link_events_never_contain_the_token(client, alice_auth):
    file_id = upload_pdf(client, alice_auth).json()["id"]
    url = client.post(f"/files/{file_id}/links", headers=alice_auth, json={}).json()["url"]
    token = url.rsplit("/", 1)[1]
    client.get(url)
    client.get("/d/wrong-token")

    recorded = events()

    assert ("link.create", "success", file_id) in recorded
    assert ("link.download", "success", file_id) in recorded
    assert ("link.download", "failure", None) in recorded
    assert token not in str(rows())
