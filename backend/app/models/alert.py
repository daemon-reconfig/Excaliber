from sqlalchemy import Column, Integer, String, DateTime, Text, Boolean, ForeignKey
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.sql import func
from app.core.database import Base


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(512), nullable=False)
    description = Column(Text)
    severity = Column(String(50), nullable=False)  # critical, high, medium, low
    alert_type = Column(String(100), nullable=False)  # new_ioc, correlation_match, high_threat_sample, feed_match
    source = Column(String(255))
    status = Column(String(50), default="new")  # new, acknowledged, investigating, resolved, false_positive
    assigned_to = Column(Integer, ForeignKey("users.id"))
    related_ioc_id = Column(Integer, ForeignKey("iocs.id"))
    related_sample_id = Column(Integer, ForeignKey("samples.id"))
    related_campaign_id = Column(Integer, ForeignKey("campaigns.id"))
    metadata_json = Column(JSONB, default={})
    is_notified = Column(Boolean, default=False)

    created_at = Column(DateTime(timezone=True), server_default=func.now())
    acknowledged_at = Column(DateTime(timezone=True))
    resolved_at = Column(DateTime(timezone=True))


class AlertRule(Base):
    __tablename__ = "alert_rules"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), nullable=False)
    description = Column(Text)
    is_enabled = Column(Boolean, default=True)
    rule_type = Column(String(100), nullable=False)  # threshold, pattern, correlation
    conditions = Column(JSONB, nullable=False)  # rule logic as JSON
    severity = Column(String(50), default="medium")
    notification_channels = Column(JSONB, default=[])  # email, webhook
    cooldown_minutes = Column(Integer, default=60)
    last_triggered = Column(DateTime(timezone=True))

    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
