from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, text
from datetime import datetime, timedelta, timezone

from app.core.database import get_db
from app.core.security import get_current_user
from app.models.user import User
from app.models.ioc import IoC
from app.models.sample import Sample
from app.models.campaign import Campaign
from app.models.alert import Alert
from app.models.feed import ThreatFeed

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("/overview")
async def dashboard_overview(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    total_iocs = (await db.execute(select(func.count(IoC.id)))).scalar()
    total_samples = (await db.execute(select(func.count(Sample.id)))).scalar()
    total_campaigns = (await db.execute(select(func.count(Campaign.id)))).scalar()
    open_alerts = (await db.execute(
        select(func.count(Alert.id)).where(Alert.status.in_(["new", "acknowledged", "investigating"]))
    )).scalar()
    active_feeds = (await db.execute(
        select(func.count(ThreatFeed.id)).where(ThreatFeed.is_enabled == True)
    )).scalar()

    # Recent activity (last 24h)
    last_24h = datetime.now(timezone.utc) - timedelta(hours=24)
    new_iocs_24h = (await db.execute(
        select(func.count(IoC.id)).where(IoC.created_at >= last_24h)
    )).scalar()
    new_samples_24h = (await db.execute(
        select(func.count(Sample.id)).where(Sample.submitted_at >= last_24h)
    )).scalar()

    return {
        "total_iocs": total_iocs,
        "total_samples": total_samples,
        "total_campaigns": total_campaigns,
        "open_alerts": open_alerts,
        "active_feeds": active_feeds,
        "last_24h": {
            "new_iocs": new_iocs_24h,
            "new_samples": new_samples_24h,
        },
    }


@router.get("/ioc-timeline")
async def ioc_timeline(
    days: int = 30,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    start_date = datetime.now(timezone.utc) - timedelta(days=days)
    result = await db.execute(
        select(
            func.date_trunc("day", IoC.created_at).label("date"),
            func.count(IoC.id).label("count"),
        )
        .where(IoC.created_at >= start_date)
        .group_by(text("1"))
        .order_by(text("1"))
    )
    return [{"date": row.date.isoformat(), "count": row.count} for row in result.all()]


@router.get("/threat-landscape")
async def threat_landscape(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    # Top IoC types
    top_types = await db.execute(
        select(IoC.type, func.count(IoC.id).label("count"))
        .group_by(IoC.type)
        .order_by(text("count DESC"))
        .limit(10)
    )

    # Top severity distribution
    severity_dist = await db.execute(
        select(IoC.severity, func.count(IoC.id))
        .group_by(IoC.severity)
    )

    # Recent malicious/suspicious samples
    from app.models.sample import Verdict
    recent_malicious = await db.execute(
        select(Sample.sha256, Sample.filename, Sample.threat_score, Sample.submitted_at, Sample.verdict)
        .where(Sample.verdict.in_([Verdict.MALICIOUS, Verdict.SUSPICIOUS]))
        .order_by(Sample.threat_score.desc(), Sample.submitted_at.desc())
        .limit(10)
    )

    # Active campaigns
    active_campaigns = await db.execute(
        select(Campaign.name, Campaign.threat_actor, Campaign.confidence)
        .where(Campaign.status == "active")
        .order_by(Campaign.confidence.desc())
        .limit(10)
    )

    return {
        "top_ioc_types": [{"type": row[0].value, "count": row[1]} for row in top_types.all()],
        "severity_distribution": {row[0].value: row[1] for row in severity_dist.all()},
        "recent_malicious_samples": [
            {"sha256": row[0], "filename": row[1], "threat_score": row[2],
             "submitted_at": row[3].isoformat(), "verdict": row[4].value if row[4] else "unknown"}
            for row in recent_malicious.all()
        ],
        "active_campaigns": [
            {"name": row[0], "threat_actor": row[1], "confidence": row[2]}
            for row in active_campaigns.all()
        ],
    }
