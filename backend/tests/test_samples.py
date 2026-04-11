import pytest
from httpx import AsyncClient
import io


@pytest.mark.asyncio
async def test_submit_sample(authenticated_client: AsyncClient):
    content = b"MZ" + b"\x00" * 100 + b"This is a test PE file content"
    response = await authenticated_client.post(
        "/api/v1/samples/submit",
        files={"file": ("test_malware.exe", io.BytesIO(content), "application/octet-stream")},
    )
    assert response.status_code == 201
    data = response.json()
    assert data["sha256"] is not None
    assert data["filename"] == "test_malware.exe"
    assert data["analysis_status"] == "pending"


@pytest.mark.asyncio
async def test_submit_duplicate_sample(authenticated_client: AsyncClient):
    content = b"duplicate sample content for testing"
    await authenticated_client.post(
        "/api/v1/samples/submit",
        files={"file": ("dup.bin", io.BytesIO(content), "application/octet-stream")},
    )
    response = await authenticated_client.post(
        "/api/v1/samples/submit",
        files={"file": ("dup.bin", io.BytesIO(content), "application/octet-stream")},
    )
    # Should return existing sample, not create duplicate
    assert response.status_code == 201


@pytest.mark.asyncio
async def test_list_samples(authenticated_client: AsyncClient):
    response = await authenticated_client.get("/api/v1/samples/")
    assert response.status_code == 200
    assert isinstance(response.json(), list)


@pytest.mark.asyncio
async def test_sample_stats(authenticated_client: AsyncClient):
    response = await authenticated_client.get("/api/v1/samples/stats/overview")
    assert response.status_code == 200
    data = response.json()
    assert "total" in data
    assert "by_verdict" in data
    assert "by_status" in data
