import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_dashboard_overview(authenticated_client: AsyncClient):
    response = await authenticated_client.get("/api/v1/dashboard/overview")
    assert response.status_code == 200
    data = response.json()
    assert "total_iocs" in data
    assert "total_samples" in data
    assert "total_campaigns" in data
    assert "open_alerts" in data
    assert "active_feeds" in data
    assert "last_24h" in data


@pytest.mark.asyncio
async def test_ioc_timeline(authenticated_client: AsyncClient):
    response = await authenticated_client.get("/api/v1/dashboard/ioc-timeline?days=30")
    assert response.status_code == 200
    assert isinstance(response.json(), list)


@pytest.mark.asyncio
async def test_threat_landscape(authenticated_client: AsyncClient):
    response = await authenticated_client.get("/api/v1/dashboard/threat-landscape")
    assert response.status_code == 200
    data = response.json()
    assert "top_ioc_types" in data
    assert "severity_distribution" in data
    assert "recent_malicious_samples" in data
    assert "active_campaigns" in data


@pytest.mark.asyncio
async def test_health_check(client: AsyncClient):
    response = await client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"
