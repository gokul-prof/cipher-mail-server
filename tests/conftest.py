import os
import tempfile

# Isolated temp storage/DB for the whole test session (must be set before importing the app)
os.environ["CIPHER_STORAGE_DIR"] = tempfile.mkdtemp(prefix="cipher_test_")
os.environ["CIPHER_SEED_ORG_ACCESS_CODE"] = "TEST-ACCESS-CODE"
os.environ["CIPHER_SEED_ADMIN_PASSWORD"] = "TestAdmin#2026!"

import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture()
def db(client):
    from app.database import SessionLocal
    with SessionLocal() as s:
        yield s
