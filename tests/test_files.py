from app.file_utils import MAX_UPLOAD_BYTES

PDF = b"%PDF-1.4 test"


def upload(client, headers, name="test.pdf", content=PDF):
    return client.post(
        "/files",
        headers=headers,
        files={"file": (name, content, "application/pdf")},
    )


def test_upload_requires_authentication(client):
    response = client.post("/files", files={"file": ("test.pdf", PDF, "application/pdf")})

    assert response.status_code == 401


def test_fake_pdf_is_rejected(client, alice_auth):
    assert upload(client, alice_auth, content=b"hello").status_code == 415


def test_extension_must_match_real_type(client, alice_auth):
    assert upload(client, alice_auth, name="picture.png").status_code == 415


def test_too_large_file_is_rejected(client, alice_auth):
    content = PDF + b"0" * MAX_UPLOAD_BYTES

    assert upload(client, alice_auth, content=content).status_code == 413


def test_path_in_filename_is_removed(client, alice_auth):
    response = upload(client, alice_auth, name="../../etc/passwd.pdf")

    assert response.status_code == 201
    assert response.json()["original_name"] == "passwd.pdf"


def test_list_shows_only_own_files(client, alice_auth, bob_auth):
    upload(client, alice_auth)

    assert len(client.get("/files", headers=alice_auth).json()) == 1
    assert client.get("/files", headers=bob_auth).json() == []


def test_deleted_file_is_gone(client, alice_auth):
    file_id = upload(client, alice_auth).json()["id"]

    assert client.delete(f"/files/{file_id}", headers=alice_auth).status_code == 204
    assert client.get(f"/files/{file_id}", headers=alice_auth).status_code == 404
