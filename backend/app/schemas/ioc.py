from pydantic import BaseModel
from datetime import datetime
from app.models.ioc import IoCType, Severity


class IoCCreate(BaseModel):
    type: IoCType
    value: str
    confidence: float = 50.0
    severity: Severity = Severity.MEDIUM
    sources: list[str] = []
    tags: list[str] = []
    description: str | None = None
    metadata_json: dict = {}


class IoCUpdate(BaseModel):
    confidence: float | None = None
    severity: Severity | None = None
    tags: list[str] | None = None
    description: str | None = None
    is_whitelisted: bool | None = None


class IoCResponse(BaseModel):
    id: int
    type: IoCType
    value: str
    confidence: float
    severity: Severity
    sources: list[str]
    tags: list[str]
    description: str | None
    is_whitelisted: bool
    first_seen: datetime
    last_seen: datetime
    created_at: datetime

    model_config = {"from_attributes": True}


class IoCSearchQuery(BaseModel):
    query: str | None = None
    type: IoCType | None = None
    severity: Severity | None = None
    min_confidence: float | None = None
    tags: list[str] | None = None
    source: str | None = None
    date_from: datetime | None = None
    date_to: datetime | None = None
    page: int = 1
    page_size: int = 50


class IoCBulkImport(BaseModel):
    iocs: list[IoCCreate]
    source: str
    tags: list[str] = []
