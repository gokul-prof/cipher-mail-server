import os
import tempfile
from pathlib import Path

# Isolated temp storage/DB and deterministic seed values for the whole test session
# (must be set before importing the app so load_dotenv() in config.py cannot leak .env values).
_TEST_STORAGE = tempfile.mkdtemp(prefix="cipher_test_")
os.environ["CIPHER_STORAGE_DIR"] = _TEST_STORAGE
os.environ["CIPHER_DATABASE_URL"] = f"sqlite:///{(Path(_TEST_STORAGE) / 'cipher_mail.db').as_posix()}"
os.environ["CIPHER_SEED_ORG_NAME"] = "Demo Organization"
os.environ["CIPHER_SEED_ORG_CODE"] = "DEMO"
os.environ["CIPHER_SEED_ORG_ACCESS_CODE"] = "TEST-ACCESS-CODE"
os.environ["CIPHER_SEED_ADMIN_EMAIL"] = "admin@demo.local"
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
