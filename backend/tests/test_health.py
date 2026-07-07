from fastapi.testclient import TestClient

from backend.app.api.main import app


def test_healthcheck_is_available_without_api_schema_noise() -> None:
    client = TestClient(app, raise_server_exceptions=False)

    response = client.get("/healthz")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert "/healthz" not in client.get("/openapi.json").json()["paths"]


def test_root_reports_release_version() -> None:
    client = TestClient(app, raise_server_exceptions=False)

    response = client.get("/")

    assert response.status_code == 200
    assert response.json() == {
        "application": "PacketLens",
        "status": "running",
        "version": "0.2.0",
    }
