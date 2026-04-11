from sqlalchemy import Column, Integer, String, DateTime, Text
from sqlalchemy.orm import relationship
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.sql import func
from app.core.database import Base
from app.models.ioc import ioc_campaign_association


class Campaign(Base):
    __tablename__ = "campaigns"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), unique=True, nullable=False, index=True)
    description = Column(Text)
    threat_actor = Column(String(255), index=True)
    motivation = Column(String(255))  # financial, espionage, hacktivism, etc.
    target_sectors = Column(ARRAY(String), default=[])
    target_countries = Column(ARRAY(String), default=[])
    tags = Column(ARRAY(String), default=[])
    status = Column(String(50), default="active")  # active, inactive, monitoring
    confidence = Column(Integer, default=50)  # 0-100
    metadata_json = Column(JSONB, default={})

    first_seen = Column(DateTime(timezone=True))
    last_seen = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())

    # Relationships
    iocs = relationship("IoC", secondary=ioc_campaign_association, back_populates="campaigns")


class ThreatActor(Base):
    __tablename__ = "threat_actors"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), unique=True, nullable=False, index=True)
    aliases = Column(ARRAY(String), default=[])
    description = Column(Text)
    motivation = Column(String(255))
    sophistication = Column(String(50))  # novice, practitioner, expert, innovator
    resource_level = Column(String(50))  # individual, club, contest, team, organization, government
    origin_country = Column(String(100))
    target_sectors = Column(ARRAY(String), default=[])
    known_tools = Column(ARRAY(String), default=[])
    ttps = Column(ARRAY(String), default=[])  # MITRE ATT&CK IDs
    references = Column(ARRAY(String), default=[])
    metadata_json = Column(JSONB, default={})

    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
