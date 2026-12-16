import os

import pytest
from botocore.exceptions import ClientError
from dotenv import load_dotenv
from fastapi.testclient import TestClient
from sqlalchemy import text

load_dotenv()

# Тесты работают только с тестовой базой и тестовым бакетом.
# Эти переменные должны быть заданы ДО импорта модулей приложения.
os.environ["DATABASE_URL"] = os.environ["DATABASE_URL"].rsplit("/", 1)[0] + "/scs_test"
os.environ["S3_BUCKET"] = "scs-test"


@pytest.fixture(scope="session", autouse=True)
def prepare_environment():
    from app.db import engine
    from app.models import Base
    from app.storage import S3_BUCKET, s3

    # Защита: ни при каких условиях не трогать рабочую базу
    assert engine.url.database == "scs_test", "Тесты должны работать только с scs_test"

    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    try:
        s3.head_bucket(Bucket=S3_BUCKET)
    except ClientError:
        s3.create_bucket(Bucket=S3_BUCKET)
    yield


@pytest.fixture(autouse=True)
def clean_state():
    from app import ratelimit
    from app.db import engine

    # Лимитер хранит счётчики в памяти: сбрасываем, чтобы тесты не мешали друг другу
    ratelimit._login_limiter._hits.clear()
    ratelimit._register_limiter._hits.clear()
    ratelimit._download_limiter._hits.clear()
    yield
    with engine.begin() as conn:
        conn.execute(text("TRUNCATE users, files, file_shares RESTART IDENTITY CASCADE"))


@pytest.fixture
def client():
    from app.main import app

    return TestClient(app)


@pytest.fixture
def make_user(client):
    def _make(username: str) -> dict[str, str]:
        password = "correct-horse-battery"
        response = client.post("/register", json={"username": username, "password": password})
        assert response.status_code == 201
        response = client.post("/login", data={"username": username, "password": password})
        assert response.status_code == 200
        return {"Authorization": f"Bearer {response.json()['access_token']}"}

    return _make


@pytest.fixture
def alice_auth(make_user):
    return make_user("alice")


@pytest.fixture
def bob_auth(make_user):
    return make_user("bob")
