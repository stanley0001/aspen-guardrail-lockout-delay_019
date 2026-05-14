import pytest
from fastapi.testclient import TestClient

from guardrail import models, routes
from guardrail.main import app


@pytest.fixture(autouse=True)
def _reset_state():
    models.store.reset()
    models.seed(models.store)
    routes._clear_attempt_cache()
    yield


@pytest.fixture()
def client():
    return TestClient(app)


@pytest.fixture()
def alice_token(client):
    response = client.post("/auth/login", json={"username": "alice", "password": "alice123"})
    assert response.status_code == 200
    return response.json()["token"]


@pytest.fixture()
def auth_header():
    def _make(token):
        return {"Authorization": f"Bearer {token}"}

    return _make
