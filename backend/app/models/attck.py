from sqlalchemy import Column, Integer, String, Text, Boolean
from sqlalchemy.orm import relationship
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from app.core.database import Base
from app.models.ioc import ioc_technique_association


class ATTCKTechnique(Base):
    __tablename__ = "attck_techniques"

    id = Column(Integer, primary_key=True, index=True)
    technique_id = Column(String(20), unique=True, nullable=False, index=True)  # T1059
    name = Column(String(255), nullable=False)
    tactic = Column(String(100), nullable=False)  # execution, persistence, etc.
    description = Column(Text)
    platforms = Column(ARRAY(String), default=[])  # windows, linux, macos
    data_sources = Column(ARRAY(String), default=[])
    detection = Column(Text)
    mitigations = Column(JSONB, default=[])
    parent_technique_id = Column(String(20))  # for sub-techniques like T1059.001
    is_subtechnique = Column(Boolean, default=False)
    url = Column(String(512))

    # Relationships
    iocs = relationship("IoC", secondary=ioc_technique_association, back_populates="techniques")
