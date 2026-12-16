import time

import jwt
from sqlalchemy import text

from app.db import engine
from app.security import JWT_ALGORITHM, JWT_SECRET

PASSWORD = "correct-horse-battery"


def make_token(user_id: int, expires_in: int, secret: str = JWT_SECRET) -> str:
    now = int(time.time())
    payload = {"sub": str(user_id), "iat": now, "exp": now + expires_in}
    return jwt.encode(payload, secret, algorithm=JWT_ALGORITHM)


def test_valid_token_gives_access_to_me(client, alice_auth):
    response = client.get("/me", headers=alice_auth)

    assert response.status_code == 200
    assert response.json()["username"] == "alice"


def test_wrong_password_and_unknown_user_look_the_same(client, alice_auth):
    wrong_password = client.post("/login", data={"username": "alice", "password": "wrong"})
    unknown_user = client.post("/login", data={"username": "nobody", "password": "wrong"})

    assert wrong_password.status_code == unknown_user.status_code == 401
    assert wrong_password.json() == unknown_user.json()


def test_me_requires_token(client):
    assert client.get("/me").status_code == 401


def test_garbage_token_is_rejected(client):
    response = client.get("/me", headers={"Authorization": "Bearer garbage"})

    assert response.status_code == 401


def test_expired_token_is_rejected(client, alice_auth):
    user_id = client.get("/me", headers=alice_auth).json()["id"]
    valid = {"Authorization": f"Bearer {make_token(user_id, expires_in=60)}"}
    expired = {"Authorization": f"Bearer {make_token(user_id, expires_in=-10)}"}

    assert client.get("/me", headers=valid).status_code == 200
    assert client.get("/me", headers=expired).status_code == 401


def test_token_signed_with_wrong_key_is_rejected(client, alice_auth):
    user_id = client.get("/me", headers=alice_auth).json()["id"]
    token = make_token(user_id, expires_in=60, secret="not-the-real-secret")
    forged = {"Authorization": f"Bearer {token}"}

    assert client.get("/me", headers=forged).status_code == 401


def test_blocked_user_loses_access_immediately(client, alice_auth):
    assert client.get("/me", headers=alice_auth).status_code == 200

    with engine.begin() as conn:
        conn.execute(text("UPDATE users SET is_active = false WHERE username = 'alice'"))

    assert client.get("/me", headers=alice_auth).status_code == 401


def test_login_is_rate_limited(client):
    for _ in range(5):
        response = client.post("/login", data={"username": "alice", "password": "wrong"})
        assert response.status_code == 401

    response = client.post("/login", data={"username": "alice", "password": "wrong"})

    assert response.status_code == 429
    assert "retry-after" in response.headers


def test_duplicate_username_is_rejected(client, alice_auth):
    response = client.post("/register", json={"username": "alice", "password": PASSWORD})

    assert response.status_code == 409


def test_short_password_is_rejected(client):
    response = client.post("/register", json={"username": "carol", "password": "short"})

    assert response.status_code == 422
