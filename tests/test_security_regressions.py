from fastapi.testclient import TestClient

from infra_api_security_kit.app import create_app
from infra_api_security_kit.config import SecuritySettings


def test_rejects_bad_content_length_oversized_body_and_empty_bearer():
    client = TestClient(create_app(SecuritySettings(max_body_bytes=16)))
    assert client.post("/health", headers={"content-length": "abc"}).status_code == 400
    assert client.post("/health", headers={"content-length": "-5"}).status_code == 400
    assert client.post("/health", content=b"x" * 32).status_code == 413
    assert client.get("/protected", headers={"Authorization": "Bearer   "}).status_code == 401
