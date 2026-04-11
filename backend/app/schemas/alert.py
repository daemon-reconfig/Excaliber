from pydantic import BaseModel
from datetime import datetime


class AlertResponse(BaseModel):
    id: int
    title: str
    description: str | None
    severity: str
    alert_type: str
    source: str | None
    status: str
    assigned_to: int | None
    related_ioc_id: int | None
    related_sample_id: int | None
    related_campaign_id: int | None
    is_notified: bool
    created_at: datetime
    acknowledged_at: datetime | None
    resolved_at: datetime | None

    model_config = {"from_attributes": True}


class AlertUpdate(BaseModel):
    status: str | None = None
    assigned_to: int | None = None


class AlertRuleCreate(BaseModel):
    name: str
    description: str | None = None
    rule_type: str
    conditions: dict
    severity: str = "medium"
    notification_channels: list[dict] = []
    cooldown_minutes: int = 60


class AlertRuleResponse(BaseModel):
    id: int
    name: str
    description: str | None
    is_enabled: bool
    rule_type: str
    conditions: dict
    severity: str
    notification_channels: list[dict]
    cooldown_minutes: int
    last_triggered: datetime | None
    created_at: datetime

    model_config = {"from_attributes": True}
