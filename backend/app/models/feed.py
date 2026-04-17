from sqlalchemy import Column, Integer, String, Boolean, DateTime, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.sql import func
from app.core.database import Base


class ThreatFeed(Base):
    __tablename__ = "threat_feeds"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), unique=True, nullable=False)
    feed_type = Column(String(50), nullable=False)  # otx, misp, virustotal, abuseipdb, urlhaus, custom
    url = Column(String(1024))
    api_key_ref = Column(String(100))  # reference to env var name
    is_enabled = Column(Boolean, default=True)
    poll_interval = Column(Integer, default=3600)  # seconds
    last_poll = Column(DateTime(timezone=True))
    last_poll_status = Column(String(500))
    iocs_fetched_total = Column(Integer, default=0)
    config = Column(JSONB, default={})
    description = Column(Text)

    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
