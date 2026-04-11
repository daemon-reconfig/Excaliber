import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_create_ioc(authenticated_client: AsyncClient):
    response = await authenticated_client.post("/api/v1/iocs/", json={
        "type": "ipv4",
        "value": "203.0.113.50",
        "confidence": 75.0,
        "severity": "high",
        "sources": ["manual"],
        "tags": ["test", "c2"],
        "description": "Known C2 server",
    })
    assert response.status_code == 201
    data = response.json()
    assert data["type"] == "ipv4"
    assert data["value"] == "203.0.113.50"
    assert data["confidence"] == 75.0


@pytest.mark.asyncio
async def test_create_duplicate_ioc_updates(authenticated_client: AsyncClient):
    # Create first
    await authenticated_client.post("/api/v1/iocs/", json={
        "type": "domain",
        "value": "evil.example.com",
        "confidence": 50.0,
        "severity": "medium",
        "sources": ["feed1"],
    })
    # Create duplicate - should update
    response = await authenticated_client.post("/api/v1/iocs/", json={
        "type": "domain",
        "value": "evil.example.com",
        "confidence": 80.0,
        "severity": "high",
        "sources": ["feed2"],
    })
    assert response.status_code == 201
    data = response.json()
    assert data["confidence"] == 80.0  # Should take higher confidence
    assert "feed1" in data["sources"]
    assert "feed2" in data["sources"]


@pytest.mark.asyncio
async def test_list_iocs(authenticated_client: AsyncClient):
    # Create some IoCs
    for i in range(3):
        await authenticated_client.post("/api/v1/iocs/", json={
            "type": "ipv4",
            "value": f"10.0.0.{i + 1}",
            "confidence": 50.0,
            "severity": "medium",
        })
    response = await authenticated_client.get("/api/v1/iocs/")
    assert response.status_code == 200
    assert len(response.json()) >= 3


@pytest.mark.asyncio
async def test_list_iocs_filter_type(authenticated_client: AsyncClient):
    await authenticated_client.post("/api/v1/iocs/", json={
        "type": "sha256",
        "value": "a" * 64,
        "confidence": 90.0,
        "severity": "critical",
    })
    response = await authenticated_client.get("/api/v1/iocs/?type=sha256")
    assert response.status_code == 200
    data = response.json()
    assert all(ioc["type"] == "sha256" for ioc in data)


@pytest.mark.asyncio
async def test_get_ioc(authenticated_client: AsyncClient):
    create_resp = await authenticated_client.post("/api/v1/iocs/", json={
        "type": "url",
        "value": "http://malware.example.com/payload.exe",
        "confidence": 85.0,
        "severity": "high",
    })
    ioc_id = create_resp.json()["id"]

    response = await authenticated_client.get(f"/api/v1/iocs/{ioc_id}")
    assert response.status_code == 200
    assert response.json()["value"] == "http://malware.example.com/payload.exe"


@pytest.mark.asyncio
async def test_get_ioc_not_found(authenticated_client: AsyncClient):
    response = await authenticated_client.get("/api/v1/iocs/99999")
    assert response.status_code == 404


@pytest.mark.asyncio
async def test_update_ioc(authenticated_client: AsyncClient):
    create_resp = await authenticated_client.post("/api/v1/iocs/", json={
        "type": "ipv4",
        "value": "198.51.100.10",
        "confidence": 50.0,
        "severity": "medium",
    })
    ioc_id = create_resp.json()["id"]

    response = await authenticated_client.patch(f"/api/v1/iocs/{ioc_id}", json={
        "confidence": 95.0,
        "severity": "critical",
        "tags": ["updated", "critical"],
    })
    assert response.status_code == 200
    data = response.json()
    assert data["confidence"] == 95.0
    assert data["severity"] == "critical"


@pytest.mark.asyncio
async def test_delete_ioc(authenticated_client: AsyncClient):
    create_resp = await authenticated_client.post("/api/v1/iocs/", json={
        "type": "md5",
        "value": "d41d8cd98f00b204e9800998ecf8427e",
        "confidence": 60.0,
        "severity": "medium",
    })
    ioc_id = create_resp.json()["id"]

    response = await authenticated_client.delete(f"/api/v1/iocs/{ioc_id}")
    assert response.status_code == 204

    get_resp = await authenticated_client.get(f"/api/v1/iocs/{ioc_id}")
    assert get_resp.status_code == 404


@pytest.mark.asyncio
async def test_bulk_import(authenticated_client: AsyncClient):
    response = await authenticated_client.post("/api/v1/iocs/bulk", json={
        "source": "threat_feed_test",
        "tags": ["bulk", "test"],
        "iocs": [
            {"type": "ipv4", "value": "192.0.2.1", "confidence": 70.0, "severity": "high"},
            {"type": "ipv4", "value": "192.0.2.2", "confidence": 65.0, "severity": "medium"},
            {"type": "domain", "value": "bad.example.com", "confidence": 80.0, "severity": "high"},
        ],
    })
    assert response.status_code == 201
    data = response.json()
    assert data["total"] == 3
    assert data["created"] >= 1
