import uuid

PDF = b"%PDF-1.4 test"


def upload_pdf(client, headers):
    response = client.post(
        "/files",
        headers=headers,
        files={"file": ("test.pdf", PDF, "application/pdf")},
    )
    assert response.status_code == 201
    return response.json()["id"]


def test_owner_can_download_own_file(client, alice_auth):
    file_id = upload_pdf(client, alice_auth)

    response = client.get(f"/files/{file_id}", headers=alice_auth)

    assert response.status_code == 200
    assert response.content == PDF


def test_stranger_cannot_download_file(client, alice_auth, bob_auth):
    file_id = upload_pdf(client, alice_auth)

    response = client.get(f"/files/{file_id}", headers=bob_auth)

    assert response.status_code == 404


def test_stranger_response_matches_missing_file_response(client, alice_auth, bob_auth):
    file_id = upload_pdf(client, alice_auth)

    foreign = client.get(f"/files/{file_id}", headers=bob_auth)
    missing = client.get(f"/files/{uuid.uuid4()}", headers=bob_auth)

    assert foreign.status_code == missing.status_code
    assert foreign.json() == missing.json()


def test_shared_user_can_read_but_not_delete_or_reshare(client, alice_auth, bob_auth):
    file_id = upload_pdf(client, alice_auth)
    share = client.post(f"/files/{file_id}/shares", headers=alice_auth, json={"username": "bob"})
    assert share.status_code == 201

    assert client.get(f"/files/{file_id}", headers=bob_auth).status_code == 200
    assert client.delete(f"/files/{file_id}", headers=bob_auth).status_code == 403
    reshare = client.post(f"/files/{file_id}/shares", headers=bob_auth, json={"username": "alice"})
    assert reshare.status_code == 403


def test_revoked_share_removes_access(client, alice_auth, bob_auth):
    file_id = upload_pdf(client, alice_auth)
    client.post(f"/files/{file_id}/shares", headers=alice_auth, json={"username": "bob"})
    assert client.get(f"/files/{file_id}", headers=bob_auth).status_code == 200

    revoke = client.delete(f"/files/{file_id}/shares/bob", headers=alice_auth)

    assert revoke.status_code == 204
    assert client.get(f"/files/{file_id}", headers=bob_auth).status_code == 404
