from pydantic import BaseModel
from datetime import datetime
from app.models.sample import AnalysisStatus, Verdict


class SampleResponse(BaseModel):
    id: int
    sha256: str
    sha1: str | None
    md5: str | None
    filename: str | None
    file_type: str | None
    file_size: int | None
    analysis_status: AnalysisStatus
    verdict: Verdict
    threat_score: float
    tags: list[str]
    yara_matches: list[str]
    submitted_at: datetime
    analysis_completed_at: datetime | None

    model_config = {"from_attributes": True}


class SampleDetail(SampleResponse):
    ssdeep: str | None
    mime_type: str | None
    static_analysis: dict
    dynamic_analysis: dict
    network_activity: dict
    file_activity: dict
    registry_activity: dict
    process_activity: dict
    pe_info: dict
    strings_extracted: dict


class SampleSearchQuery(BaseModel):
    query: str | None = None
    verdict: Verdict | None = None
    status: AnalysisStatus | None = None
    min_threat_score: float | None = None
    tags: list[str] | None = None
    date_from: datetime | None = None
    date_to: datetime | None = None
    page: int = 1
    page_size: int = 50
