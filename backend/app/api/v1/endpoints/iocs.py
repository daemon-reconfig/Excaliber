from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, and_
from datetime import datetime

from app.core.database import get_db
from app.core.security import get_current_user
from app.core.elasticsearch import es_client
from app.core.config import get_settings
from app.models.user import User
from app.models.ioc import IoC, IoCType, Severity, IoCsighting
from app.schemas.ioc import IoCCreate, IoCUpdate, IoCResponse, IoCSearchQuery, IoCBulkImport

router = APIRouter(prefix="/iocs", tags=["Indicators of Compromise"])
settings = get_settings()


@router.post("/", response_model=IoCResponse, status_code=201)
async def create_ioc(
    ioc_in: IoCCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    # Check if IoC already exists
    result = await db.execute(
        select(IoC).where(and_(IoC.type == ioc_in.type, IoC.value == ioc_in.value))
    )
    existing = result.scalar_one_or_none()
    if existing:
        # Update last_seen and merge sources
        existing.last_seen = func.now()
        existing.sources = list(set(existing.sources or []) | set(ioc_in.sources))
        existing.confidence = max(existing.confidence, ioc_in.confidence)
        await db.flush()
        await db.refresh(existing)
        return existing

    ioc = IoC(**ioc_in.model_dump())
    db.add(ioc)
    await db.flush()
    await db.refresh(ioc)

    # Index in Elasticsearch
    await es_client.index(
        index=settings.ES_IOC_INDEX,
        id=str(ioc.id),
        document={
            "type": ioc.type.value,
            "value": ioc.value,
            "value_text": ioc.value,
            "sources": ioc.sources,
            "tags": ioc.tags,
            "confidence": ioc.confidence,
            "severity": ioc.severity.value,
            "first_seen": ioc.first_seen.isoformat(),
            "last_seen": ioc.last_seen.isoformat(),
        },
    )
    return ioc


@router.get("/", response_model=list[IoCResponse])
async def list_iocs(
    type: IoCType | None = None,
    severity: Severity | None = None,
    min_confidence: float | None = None,
    tag: str | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = select(IoC)
    if type:
        query = query.where(IoC.type == type)
    if severity:
        query = query.where(IoC.severity == severity)
    if min_confidence:
        query = query.where(IoC.confidence >= min_confidence)
    if tag:
        query = query.where(IoC.tags.any(tag))

    query = query.order_by(IoC.last_seen.desc())
    query = query.offset((page - 1) * page_size).limit(page_size)
    result = await db.execute(query)
    return result.scalars().all()


@router.get("/search")
async def search_iocs(
    q: str,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
):
    body = {
        "query": {
            "multi_match": {
                "query": q,
                "fields": ["value^3", "value_text", "tags", "sources"],
            }
        },
        "from": (page - 1) * page_size,
        "size": page_size,
    }
    result = await es_client.search(index=settings.ES_IOC_INDEX, body=body)
    hits = result["hits"]
    return {
        "total": hits["total"]["value"],
        "results": [hit["_source"] for hit in hits["hits"]],
    }


@router.get("/{ioc_id}", response_model=IoCResponse)
async def get_ioc(
    ioc_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(select(IoC).where(IoC.id == ioc_id))
    ioc = result.scalar_one_or_none()
    if not ioc:
        raise HTTPException(status_code=404, detail="IoC not found")
    return ioc


@router.patch("/{ioc_id}", response_model=IoCResponse)
async def update_ioc(
    ioc_id: int,
    ioc_in: IoCUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(select(IoC).where(IoC.id == ioc_id))
    ioc = result.scalar_one_or_none()
    if not ioc:
        raise HTTPException(status_code=404, detail="IoC not found")

    for field, value in ioc_in.model_dump(exclude_unset=True).items():
        setattr(ioc, field, value)

    await db.flush()
    await db.refresh(ioc)
    return ioc


@router.delete("/{ioc_id}", status_code=204)
async def delete_ioc(
    ioc_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(select(IoC).where(IoC.id == ioc_id))
    ioc = result.scalar_one_or_none()
    if not ioc:
        raise HTTPException(status_code=404, detail="IoC not found")
    await db.delete(ioc)
    await es_client.delete(index=settings.ES_IOC_INDEX, id=str(ioc_id), ignore=[404])


@router.post("/bulk", status_code=201)
async def bulk_import_iocs(
    bulk_in: IoCBulkImport,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    created = 0
    updated = 0
    for ioc_data in bulk_in.iocs:
        ioc_data.sources = list(set(ioc_data.sources + [bulk_in.source]))
        ioc_data.tags = list(set(ioc_data.tags + bulk_in.tags))

        result = await db.execute(
            select(IoC).where(and_(IoC.type == ioc_data.type, IoC.value == ioc_data.value))
        )
        existing = result.scalar_one_or_none()
        if existing:
            existing.last_seen = func.now()
            existing.sources = list(set(existing.sources or []) | set(ioc_data.sources))
            existing.confidence = max(existing.confidence, ioc_data.confidence)
            updated += 1
        else:
            ioc = IoC(**ioc_data.model_dump())
            db.add(ioc)
            created += 1

    await db.flush()
    return {"created": created, "updated": updated, "total": len(bulk_in.iocs)}


@router.get("/stats/overview")
async def ioc_stats(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    total = await db.execute(select(func.count(IoC.id)))
    by_type = await db.execute(
        select(IoC.type, func.count(IoC.id)).group_by(IoC.type)
    )
    by_severity = await db.execute(
        select(IoC.severity, func.count(IoC.id)).group_by(IoC.severity)
    )
    return {
        "total": total.scalar(),
        "by_type": {row[0].value: row[1] for row in by_type.all()},
        "by_severity": {row[0].value: row[1] for row in by_severity.all()},
    }
