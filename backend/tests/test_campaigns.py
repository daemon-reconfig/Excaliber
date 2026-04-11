import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_create_campaign(authenticated_client: AsyncClient):
    response = await authenticated_client.post("/api/v1/campaigns/", json={
        "name": "Operation Shadow Strike",
        "description": "APT campaign targeting financial sector",
        "threat_actor": "APT-SHADOW",
        "motivation": "financial",
        "target_sectors": ["finance", "banking"],
        "target_countries": ["US", "UK"],
        "tags": ["apt", "financial"],
    })
    assert response.status_code == 201
    data = response.json()
    assert data["name"] == "Operation Shadow Strike"
    assert data["threat_actor"] == "APT-SHADOW"
    assert "finance" in data["target_sectors"]


@pytest.mark.asyncio
async def test_list_campaigns(authenticated_client: AsyncClient):
    await authenticated_client.post("/api/v1/campaigns/", json={
        "name": "Test Campaign 1",
        "description": "First test",
    })
    await authenticated_client.post("/api/v1/campaigns/", json={
        "name": "Test Campaign 2",
        "description": "Second test",
    })

    response = await authenticated_client.get("/api/v1/campaigns/")
    assert response.status_code == 200
    assert len(response.json()) >= 2


@pytest.mark.asyncio
async def test_get_campaign(authenticated_client: AsyncClient):
    create = await authenticated_client.post("/api/v1/campaigns/", json={
        "name": "Get Test Campaign",
    })
    cid = create.json()["id"]

    response = await authenticated_client.get(f"/api/v1/campaigns/{cid}")
    assert response.status_code == 200
    assert response.json()["name"] == "Get Test Campaign"


@pytest.mark.asyncio
async def test_update_campaign(authenticated_client: AsyncClient):
    create = await authenticated_client.post("/api/v1/campaigns/", json={
        "name": "Update Campaign Test",
    })
    cid = create.json()["id"]

    response = await authenticated_client.patch(f"/api/v1/campaigns/{cid}", json={
        "status": "inactive",
        "confidence": 85,
    })
    assert response.status_code == 200
    assert response.json()["status"] == "inactive"
    assert response.json()["confidence"] == 85


@pytest.mark.asyncio
async def test_create_threat_actor(authenticated_client: AsyncClient):
    response = await authenticated_client.post("/api/v1/campaigns/actors", json={
        "name": "DarkSerpent",
        "aliases": ["Shadow Viper", "DS Group"],
        "description": "State-sponsored threat actor",
        "motivation": "espionage",
        "sophistication": "expert",
        "resource_level": "government",
        "origin_country": "Unknown",
        "target_sectors": ["defense", "government"],
        "known_tools": ["Cobalt Strike", "Mimikatz", "Custom RAT"],
        "ttps": ["T1059.001", "T1055", "T1071.001"],
    })
    assert response.status_code == 201
    data = response.json()
    assert data["name"] == "DarkSerpent"
    assert "Shadow Viper" in data["aliases"]
    assert data["sophistication"] == "expert"


@pytest.mark.asyncio
async def test_list_threat_actors(authenticated_client: AsyncClient):
    await authenticated_client.post("/api/v1/campaigns/actors", json={
        "name": "Actor Alpha",
    })
    response = await authenticated_client.get("/api/v1/campaigns/actors")
    assert response.status_code == 200
    assert len(response.json()) >= 1
