from pydantic import BaseModel
from datetime import datetime


class CampaignCreate(BaseModel):
    name: str
    description: str | None = None
    threat_actor: str | None = None
    motivation: str | None = None
    target_sectors: list[str] = []
    target_countries: list[str] = []
    tags: list[str] = []


class CampaignUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    threat_actor: str | None = None
    status: str | None = None
    confidence: int | None = None
    tags: list[str] | None = None


class CampaignResponse(BaseModel):
    id: int
    name: str
    description: str | None
    threat_actor: str | None
    motivation: str | None
    target_sectors: list[str]
    target_countries: list[str]
    tags: list[str]
    status: str
    confidence: int
    first_seen: datetime | None
    last_seen: datetime | None
    created_at: datetime

    model_config = {"from_attributes": True}


class ThreatActorCreate(BaseModel):
    name: str
    aliases: list[str] = []
    description: str | None = None
    motivation: str | None = None
    sophistication: str | None = None
    resource_level: str | None = None
    origin_country: str | None = None
    target_sectors: list[str] = []
    known_tools: list[str] = []
    ttps: list[str] = []
    references: list[str] = []


class ThreatActorResponse(BaseModel):
    id: int
    name: str
    aliases: list[str]
    description: str | None
    motivation: str | None
    sophistication: str | None
    resource_level: str | None
    origin_country: str | None
    target_sectors: list[str]
    known_tools: list[str]
    ttps: list[str]
    references: list[str]
    created_at: datetime

    model_config = {"from_attributes": True}
