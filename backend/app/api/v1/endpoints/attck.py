from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from app.core.database import get_db
from app.core.security import get_current_user
from app.models.user import User
from app.models.attck import ATTCKTechnique
from app.models.ioc import IoC

router = APIRouter(prefix="/attck", tags=["MITRE ATT&CK"])


@router.get("/techniques")
async def list_techniques(
    tactic: str | None = None,
    search: str | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = select(ATTCKTechnique)
    if tactic:
        query = query.where(ATTCKTechnique.tactic == tactic)
    if search:
        query = query.where(
            ATTCKTechnique.name.ilike(f"%{search}%")
            | ATTCKTechnique.technique_id.ilike(f"%{search}%")
        )
    query = query.order_by(ATTCKTechnique.technique_id)
    query = query.offset((page - 1) * page_size).limit(page_size)
    result = await db.execute(query)
    techniques = result.scalars().all()

    return [
        {
            "id": t.id,
            "technique_id": t.technique_id,
            "name": t.name,
            "tactic": t.tactic,
            "platforms": t.platforms,
            "is_subtechnique": t.is_subtechnique,
            "url": t.url,
        }
        for t in techniques
    ]


@router.get("/techniques/{technique_id}")
async def get_technique(
    technique_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(
        select(ATTCKTechnique).where(ATTCKTechnique.technique_id == technique_id)
    )
    technique = result.scalar_one_or_none()
    if not technique:
        raise HTTPException(status_code=404, detail="Technique not found")

    return {
        "id": technique.id,
        "technique_id": technique.technique_id,
        "name": technique.name,
        "tactic": technique.tactic,
        "description": technique.description,
        "platforms": technique.platforms,
        "data_sources": technique.data_sources,
        "detection": technique.detection,
        "mitigations": technique.mitigations,
        "is_subtechnique": technique.is_subtechnique,
        "parent_technique_id": technique.parent_technique_id,
        "url": technique.url,
    }


@router.get("/techniques/{technique_id}/iocs")
async def get_technique_iocs(
    technique_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(
        select(ATTCKTechnique).where(ATTCKTechnique.technique_id == technique_id)
    )
    technique = result.scalar_one_or_none()
    if not technique:
        raise HTTPException(status_code=404, detail="Technique not found")

    # Get associated IoCs through the relationship
    from sqlalchemy.orm import selectinload
    result = await db.execute(
        select(ATTCKTechnique)
        .options(selectinload(ATTCKTechnique.iocs))
        .where(ATTCKTechnique.technique_id == technique_id)
    )
    technique = result.scalar_one()

    return [
        {"id": ioc.id, "type": ioc.type.value, "value": ioc.value, "confidence": ioc.confidence, "severity": ioc.severity.value}
        for ioc in technique.iocs
    ]


@router.get("/coverage")
async def get_attck_coverage(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Get a summary of ATT&CK technique coverage from observed IoCs."""
    from app.models.ioc import ioc_technique_association

    # Count IoCs per technique
    result = await db.execute(
        select(
            ATTCKTechnique.technique_id,
            ATTCKTechnique.name,
            ATTCKTechnique.tactic,
            func.count(ioc_technique_association.c.ioc_id).label("ioc_count"),
        )
        .join(ioc_technique_association, ioc_technique_association.c.technique_id == ATTCKTechnique.id)
        .group_by(ATTCKTechnique.id)
        .order_by(func.count(ioc_technique_association.c.ioc_id).desc())
    )
    coverage = result.all()

    # Group by tactic
    by_tactic = {}
    for tech_id, name, tactic, count in coverage:
        if tactic not in by_tactic:
            by_tactic[tactic] = []
        by_tactic[tactic].append({
            "technique_id": tech_id,
            "name": name,
            "ioc_count": count,
        })

    total_techniques = (await db.execute(select(func.count(ATTCKTechnique.id)))).scalar()
    covered_techniques = len(coverage)

    return {
        "total_techniques_in_db": total_techniques,
        "techniques_with_iocs": covered_techniques,
        "coverage_percentage": round((covered_techniques / max(total_techniques, 1)) * 100, 1),
        "by_tactic": by_tactic,
    }


@router.post("/sync", status_code=202)
async def sync_attck_data(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Trigger a sync of the ATT&CK database from MITRE's GitHub repository."""
    from app.tasks.attck_sync import sync_attck_database_task
    sync_attck_database_task.delay()
    return {"message": "ATT&CK database sync queued"}


@router.get("/navigator-layer")
async def get_navigator_layer(
    campaign_id: int | None = None,
    sample_id: int | None = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Generate an ATT&CK Navigator JSON layer for a campaign or sample."""
    from sqlalchemy.orm import selectinload

    technique_ids = []

    if sample_id:
        from app.models.sample import Sample
        result = await db.execute(select(Sample).where(Sample.id == sample_id))
        sample = result.scalar_one_or_none()
        if not sample:
            raise HTTPException(status_code=404, detail="Sample not found")

        from app.services.attck.mapper import ATTCKMapper
        # Use sync session workaround for the mapper
        # In production, refactor mapper to be async
        mapper = ATTCKMapper.__new__(ATTCKMapper)
        technique_ids = mapper.map_sample_to_techniques(sample)

    elif campaign_id:
        from app.models.campaign import Campaign
        result = await db.execute(
            select(Campaign).options(selectinload(Campaign.iocs)).where(Campaign.id == campaign_id)
        )
        campaign = result.scalar_one_or_none()
        if not campaign:
            raise HTTPException(status_code=404, detail="Campaign not found")

        for ioc in campaign.iocs:
            result2 = await db.execute(
                select(IoC).options(selectinload(IoC.techniques)).where(IoC.id == ioc.id)
            )
            ioc_full = result2.scalar_one()
            for tech in ioc_full.techniques:
                technique_ids.append(tech.technique_id)

    else:
        # All observed techniques
        from app.models.ioc import ioc_technique_association
        result = await db.execute(
            select(ATTCKTechnique.technique_id)
            .join(ioc_technique_association, ioc_technique_association.c.technique_id == ATTCKTechnique.id)
            .distinct()
        )
        technique_ids = [r[0] for r in result.all()]

    from app.services.attck.mapper import ATTCKMapper
    mapper = ATTCKMapper.__new__(ATTCKMapper)
    layer = mapper.generate_navigator_layer(list(set(technique_ids)), name="ITIMAP Coverage")

    return layer
