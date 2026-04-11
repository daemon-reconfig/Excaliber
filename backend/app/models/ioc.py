from sqlalchemy import (
    Column, Integer, String, Float, DateTime, Text, Boolean,
    ForeignKey, Table, Enum as SAEnum,
)
from sqlalchemy.orm import relationship
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.sql import func
from app.core.database import Base
import enum


class IoCType(str, enum.Enum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    EMAIL = "email"
    FILENAME = "filename"
    MUTEX = "mutex"
    REGISTRY_KEY = "registry_key"
    USER_AGENT = "user_agent"
    CVE = "cve"
    YARA_RULE = "yara_rule"


class Severity(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# Many-to-many: IoCs <-> Campaigns
ioc_campaign_association = Table(
    "ioc_campaign",
    Base.metadata,
    Column("ioc_id", Integer, ForeignKey("iocs.id"), primary_key=True),
    Column("campaign_id", Integer, ForeignKey("campaigns.id"), primary_key=True),
)

# Many-to-many: IoCs <-> ATT&CK Techniques
ioc_technique_association = Table(
    "ioc_technique",
    Base.metadata,
    Column("ioc_id", Integer, ForeignKey("iocs.id"), primary_key=True),
    Column("technique_id", Integer, ForeignKey("attck_techniques.id"), primary_key=True),
)

# Many-to-many: IoCs <-> Samples
ioc_sample_association = Table(
    "ioc_sample",
    Base.metadata,
    Column("ioc_id", Integer, ForeignKey("iocs.id"), primary_key=True),
    Column("sample_id", Integer, ForeignKey("samples.id"), primary_key=True),
)


class IoC(Base):
    __tablename__ = "iocs"

    id = Column(Integer, primary_key=True, index=True)
    type = Column(SAEnum(IoCType), nullable=False, index=True)
    value = Column(String(2048), nullable=False, index=True)
    confidence = Column(Float, default=0.0)  # 0.0 - 100.0
    severity = Column(SAEnum(Severity), default=Severity.MEDIUM)
    sources = Column(ARRAY(String), default=[])
    tags = Column(ARRAY(String), default=[])
    description = Column(Text)
    metadata_json = Column(JSONB, default={})
    is_whitelisted = Column(Boolean, default=False)

    first_seen = Column(DateTime(timezone=True), server_default=func.now())
    last_seen = Column(DateTime(timezone=True), server_default=func.now())
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())

    # Relationships
    campaigns = relationship("Campaign", secondary=ioc_campaign_association, back_populates="iocs")
    techniques = relationship("ATTCKTechnique", secondary=ioc_technique_association, back_populates="iocs")
    samples = relationship("Sample", secondary=ioc_sample_association, back_populates="iocs")
    sightings = relationship("IoCsighting", back_populates="ioc", cascade="all, delete-orphan")


class IoCsighting(Base):
    __tablename__ = "ioc_sightings"

    id = Column(Integer, primary_key=True, index=True)
    ioc_id = Column(Integer, ForeignKey("iocs.id"), nullable=False)
    source = Column(String(255), nullable=False)
    context = Column(JSONB, default={})
    seen_at = Column(DateTime(timezone=True), server_default=func.now())

    ioc = relationship("IoC", back_populates="sightings")
