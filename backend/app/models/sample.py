from sqlalchemy import Column, Integer, String, Float, DateTime, Text, BigInteger, ForeignKey
from sqlalchemy.orm import relationship
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.sql import func
from app.core.database import Base
from app.models.ioc import ioc_sample_association
import enum
from sqlalchemy import Enum as SAEnum


class AnalysisStatus(str, enum.Enum):
    PENDING = "pending"
    PROCESSING = "processing"
    STATIC_COMPLETE = "static_complete"
    DYNAMIC_COMPLETE = "dynamic_complete"
    COMPLETED = "completed"
    FAILED = "failed"
    TIMEOUT = "timeout"


class Verdict(str, enum.Enum):
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    BENIGN = "benign"
    UNKNOWN = "unknown"


class Sample(Base):
    __tablename__ = "samples"

    id = Column(Integer, primary_key=True, index=True)
    sha256 = Column(String(64), unique=True, nullable=False, index=True)
    sha1 = Column(String(40), index=True)
    md5 = Column(String(32), index=True)
    ssdeep = Column(String(255))
    filename = Column(String(512))
    file_type = Column(String(255))
    file_size = Column(BigInteger)
    mime_type = Column(String(255))

    # Analysis
    analysis_status = Column(SAEnum(AnalysisStatus), default=AnalysisStatus.PENDING, index=True)
    verdict = Column(SAEnum(Verdict), default=Verdict.UNKNOWN)
    threat_score = Column(Float, default=0.0)  # 0-100
    tags = Column(ARRAY(String), default=[])

    # Static analysis results
    static_analysis = Column(JSONB, default={})
    pe_info = Column(JSONB, default={})
    strings_extracted = Column(JSONB, default={})
    yara_matches = Column(ARRAY(String), default=[])

    # Dynamic analysis results
    dynamic_analysis = Column(JSONB, default={})
    network_activity = Column(JSONB, default={})
    file_activity = Column(JSONB, default={})
    registry_activity = Column(JSONB, default={})
    process_activity = Column(JSONB, default={})

    # Storage
    storage_path = Column(String(1024))

    # Metadata
    submitted_by = Column(Integer, ForeignKey("users.id"))
    submitted_at = Column(DateTime(timezone=True), server_default=func.now())
    analysis_started_at = Column(DateTime(timezone=True))
    analysis_completed_at = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())

    # Relationships
    iocs = relationship("IoC", secondary=ioc_sample_association, back_populates="samples")
    reports = relationship("AnalysisReport", back_populates="sample", cascade="all, delete-orphan")


class AnalysisReport(Base):
    __tablename__ = "analysis_reports"

    id = Column(Integer, primary_key=True, index=True)
    sample_id = Column(Integer, ForeignKey("samples.id"), nullable=False)
    report_type = Column(String(50), nullable=False)  # static, dynamic, full
    content = Column(JSONB, default={})
    summary = Column(Text)
    generated_at = Column(DateTime(timezone=True), server_default=func.now())

    sample = relationship("Sample", back_populates="reports")
