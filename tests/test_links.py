from sqlalchemy import text

from app.db import engine

PDF = b"%PDF-1.4 test"


def upload_pdf(client, headers):
    response = client.post(
        "/files",
        headers=headers,
        files={"file": ("test.pdf", PDF, "application/pdf")},
    )
    assert response.status_code == 201
    return response.json()["id"]


def create_link(client, headers, file_id, minutes=15):
    response = client.post(
        f"/files/{file_id}/links",
        headers=headers,
        json={"expires_in_minutes": minutes},
    )
    assert response.status_code == 201
    return response.json()["url"]


def test_link_downloads_file_without_login(client, alice_auth):
    url = create_link(client, alice_auth, upload_pdf(client, alice_auth))

    response = client.get(url)

    assert response.status_code == 200
    assert response.content == PDF
    assert response.headers["cache-control"] == "no-store"


def test_stranger_cannot_create_link(client, alice_auth, bob_auth):
    file_id = upload_pdf(client, alice_auth)

    response = client.post(f"/files/{file_id}/links", headers=bob_auth, json={})

    assert response.status_code == 404


def test_reader_cannot_create_link(client, alice_auth, bob_auth):
    file_id = upload_pdf(client, alice_auth)
    client.post(f"/files/{file_id}/shares", headers=alice_auth, json={"username": "bob"})

    response = client.post(f"/files/{file_id}/links", headers=bob_auth, json={})

    assert response.status_code == 403


def test_unknown_token_is_not_found(client):
    assert client.get("/d/not-a-real-token").status_code == 404


def test_expired_link_is_rejected(client, alice_auth):
    url = create_link(client, alice_auth, upload_pdf(client, alice_auth))
    assert client.get(url).status_code == 200

    with engine.begin() as conn:
        conn.execute(text("UPDATE download_links SET expires_at = now() - interval '1 minute'"))

    assert client.get(url).status_code == 404


def test_link_disappears_with_file(client, alice_auth):
    file_id = upload_pdf(client, alice_auth)
    url = create_link(client, alice_auth, file_id)

    assert client.delete(f"/files/{file_id}", headers=alice_auth).status_code == 204

    assert client.get(url).status_code == 404


def test_token_is_not_stored_in_plain_text(client, alice_auth):
    url = create_link(client, alice_auth, upload_pdf(client, alice_auth))
    token = url.rsplit("/", 1)[1]

    with engine.connect() as conn:
        stored = [row[0] for row in conn.execute(text("SELECT token_hash FROM download_links"))]

    assert stored
    assert token not in stored


def test_link_lifetime_is_limited(client, alice_auth):
    file_id = upload_pdf(client, alice_auth)

    for minutes in (0, 1441):
        response = client.post(
            f"/files/{file_id}/links",
            headers=alice_auth,
            json={"expires_in_minutes": minutes},
        )
        assert response.status_code == 422
