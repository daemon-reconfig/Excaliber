from pydantic import BaseModel
from datetime import datetime


class FeedCreate(BaseModel):
    name: str
    feed_type: str
    url: str | None = None
    api_key_ref: str | None = None
    poll_interval: int = 3600
    config: dict = {}
    description: str | None = None


class FeedUpdate(BaseModel):
    is_enabled: bool | None = None
    poll_interval: int | None = None
    config: dict | None = None


class FeedResponse(BaseModel):
    id: int
    name: str
    feed_type: str
    url: str | None
    is_enabled: bool
    poll_interval: int
    last_poll: datetime | None
    last_poll_status: str | None
    iocs_fetched_total: int
    description: str | None
    created_at: datetime

    model_config = {"from_attributes": True}
