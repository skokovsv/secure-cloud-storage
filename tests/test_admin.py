from sqlalchemy import text

from app.db import engine

PDF = b"%PDF-1.4 test"


def make_admin(username):
    with engine.begin() as conn:
        conn.execute(
            text("UPDATE users SET is_admin = true WHERE username = :name"),
            {"name": username},
        )


def event_types():
    with engine.connect() as conn:
        return {row[0] for row in conn.execute(text("SELECT event_type FROM audit_events"))}


def test_regular_user_cannot_use_admin_endpoints(client, alice_auth):
    for path in ("/admin/users", "/admin/files", "/admin/audit"):
        assert client.get(path, headers=alice_auth).status_code == 403

    assert "admin.access" in event_types()


def test_admin_can_list_users_without_password_hashes(client, alice_auth, bob_auth):
    make_admin("alice")

    response = client.get("/admin/users", headers=alice_auth)

    assert response.status_code == 200
    assert {u["username"] for u in response.json()} == {"alice", "bob"}
    assert "password_hash" not in response.text


def test_blocked_user_loses_access_and_can_be_unblocked(client, alice_auth, bob_auth):
    make_admin("alice")
    bob_id = client.get("/me", headers=bob_auth).json()["id"]

    assert client.post(f"/admin/users/{bob_id}/block", headers=alice_auth).status_code == 200
    assert client.get("/me", headers=bob_auth).status_code == 401
    login = client.post("/login", data={"username": "bob", "password": "correct-horse-battery"})
    assert login.status_code == 403

    assert client.post(f"/admin/users/{bob_id}/unblock", headers=alice_auth).status_code == 200
    assert client.get("/me", headers=bob_auth).status_code == 200


def test_admin_cannot_block_self(client, alice_auth):
    make_admin("alice")
    alice_id = client.get("/me", headers=alice_auth).json()["id"]

    response = client.post(f"/admin/users/{alice_id}/block", headers=alice_auth)

    assert response.status_code == 400


def test_admin_sees_file_metadata_but_cannot_download_foreign_files(client, alice_auth, bob_auth):
    upload = client.post(
        "/files",
        headers=bob_auth,
        files={"file": ("test.pdf", PDF, "application/pdf")},
    )
    file_id = upload.json()["id"]
    make_admin("alice")

    listing = client.get("/admin/files", headers=alice_auth)

    assert [f["id"] for f in listing.json()] == [file_id]
    assert client.get(f"/files/{file_id}", headers=alice_auth).status_code == 404


def test_admin_can_filter_audit_log(client, alice_auth, bob_auth):
    make_admin("alice")
    client.post("/login", data={"username": "bob", "password": "wrong"})

    response = client.get(
        "/admin/audit",
        headers=alice_auth,
        params={"event_type": "user.login", "result": "failure"},
    )

    assert response.status_code == 200
    assert [e["target"] for e in response.json()] == ["bob"]


def test_admin_actions_are_audited(client, alice_auth, bob_auth):
    make_admin("alice")
    bob_id = client.get("/me", headers=bob_auth).json()["id"]
    client.post(f"/admin/users/{bob_id}/block", headers=alice_auth)
    client.get("/admin/audit", headers=alice_auth)

    assert {"admin.user_block", "admin.audit_view"} <= event_types()


def test_audit_limit_is_validated(client, alice_auth):
    make_admin("alice")

    for limit in (0, 500):
        response = client.get("/admin/audit", headers=alice_auth, params={"limit": limit})
        assert response.status_code == 422
