import hashlib
import os
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from datetime import datetime, timezone

from app.core.database import get_db
from app.core.security import get_current_user
from app.core.config import get_settings
from app.models.user import User
from app.models.sample import Sample, AnalysisStatus, Verdict
from app.schemas.sample import SampleResponse, SampleDetail, SampleSearchQuery

router = APIRouter(prefix="/samples", tags=["Malware Samples"])
settings = get_settings()


@router.post("/submit", response_model=SampleResponse, status_code=201)
async def submit_sample(
    file: UploadFile = File(...),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    content = await file.read()

    sha256 = hashlib.sha256(content).hexdigest()
    sha1 = hashlib.sha1(content).hexdigest()
    md5 = hashlib.md5(content).hexdigest()

    # Check for duplicate
    result = await db.execute(select(Sample).where(Sample.sha256 == sha256))
    existing = result.scalar_one_or_none()
    if existing:
        return existing

    # Store file
    storage_dir = os.path.join(settings.SAMPLE_STORAGE_PATH, sha256[:2], sha256[2:4])
    os.makedirs(storage_dir, exist_ok=True)
    storage_path = os.path.join(storage_dir, sha256)
    with open(storage_path, "wb") as f:
        f.write(content)

    sample = Sample(
        sha256=sha256,
        sha1=sha1,
        md5=md5,
        filename=file.filename,
        file_size=len(content),
        mime_type=file.content_type,
        storage_path=storage_path,
        submitted_by=current_user.id,
        analysis_status=AnalysisStatus.PENDING,
    )
    db.add(sample)
    await db.flush()
    await db.refresh(sample)

    # Trigger async analysis
    from app.tasks.analysis import analyze_sample
    analyze_sample.delay(sample.id)

    return sample


@router.get("/", response_model=list[SampleResponse])
async def list_samples(
    status: AnalysisStatus | None = None,
    verdict: Verdict | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = select(Sample)
    if status:
        query = query.where(Sample.analysis_status == status)
    if verdict:
        query = query.where(Sample.verdict == verdict)

    query = query.order_by(Sample.submitted_at.desc())
    query = query.offset((page - 1) * page_size).limit(page_size)
    result = await db.execute(query)
    return result.scalars().all()


@router.get("/stats/overview")
async def sample_stats(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    total = await db.execute(select(func.count(Sample.id)))
    by_verdict = await db.execute(
        select(Sample.verdict, func.count(Sample.id)).group_by(Sample.verdict)
    )
    by_status = await db.execute(
        select(Sample.analysis_status, func.count(Sample.id)).group_by(Sample.analysis_status)
    )
    return {
        "total": total.scalar(),
        "by_verdict": {row[0].value: row[1] for row in by_verdict.all()},
        "by_status": {row[0].value: row[1] for row in by_status.all()},
    }


@router.get("/{sample_id}", response_model=SampleDetail)
async def get_sample(
    sample_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(select(Sample).where(Sample.id == sample_id))
    sample = result.scalar_one_or_none()
    if not sample:
        raise HTTPException(status_code=404, detail="Sample not found")
    return sample


@router.get("/{sample_id}/report")
async def get_sample_report(
    sample_id: int,
    report_type: str = "full",
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    from app.models.sample import AnalysisReport

    result = await db.execute(select(Sample).where(Sample.id == sample_id))
    sample = result.scalar_one_or_none()
    if not sample:
        raise HTTPException(status_code=404, detail="Sample not found")

    reports = await db.execute(
        select(AnalysisReport).where(
            AnalysisReport.sample_id == sample_id,
            AnalysisReport.report_type == report_type,
        ).order_by(AnalysisReport.generated_at.desc())
    )
    report = reports.scalar_one_or_none()
    if not report:
        raise HTTPException(status_code=404, detail="Report not available yet")

    return {"sample_id": sample_id, "report_type": report_type, "content": report.content, "summary": report.summary}


@router.post("/{sample_id}/reanalyze", status_code=202)
async def reanalyze_sample(
    sample_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(select(Sample).where(Sample.id == sample_id))
    sample = result.scalar_one_or_none()
    if not sample:
        raise HTTPException(status_code=404, detail="Sample not found")

    sample.analysis_status = AnalysisStatus.PENDING
    await db.flush()

    from app.tasks.analysis import analyze_sample
    analyze_sample.delay(sample.id)

    return {"message": "Reanalysis queued", "sample_id": sample_id}
