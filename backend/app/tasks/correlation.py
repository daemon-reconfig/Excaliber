from datetime import datetime, timedelta, timezone
from collections import defaultdict
from celery import shared_task
from sqlalchemy import create_engine, select, func, and_
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.ioc import IoC, IoCType, Severity, IoCsighting
from app.models.sample import Sample
from app.models.campaign import Campaign
from app.models.alert import Alert
# Import User so SQLAlchemy can resolve the alerts.assigned_to FK
from app.models.user import User  # noqa: F401

settings = get_settings()
sync_engine = create_engine(settings.DATABASE_SYNC_URL)


@shared_task
def run_correlation_engine():
    with Session(sync_engine) as db:
        results = {
            "cross_source_correlations": correlate_cross_source(db),
            "temporal_correlations": correlate_temporal(db),
            "campaign_clustering": cluster_campaigns(db),
            "confidence_updates": update_confidence_scores(db),
            "alerts_generated": 0,
        }

        # Generate alerts for high-confidence correlations
        alerts = generate_correlation_alerts(db)
        results["alerts_generated"] = len(alerts)

        db.commit()
        return results


def correlate_cross_source(db: Session) -> dict:
    """
    Find IoCs that appear in multiple independent sources.
    IoCs corroborated by multiple feeds get a confidence boost.
    """
    multi_source_iocs = db.execute(
        select(IoC).where(
            func.array_length(IoC.sources, 1) >= 2
        )
    ).scalars().all()

    boosted = 0
    for ioc in multi_source_iocs:
        source_count = len(ioc.sources) if ioc.sources else 0
        # Confidence boost: each additional source adds up to 10 points
        new_confidence = min(ioc.confidence + (source_count - 1) * 8, 100.0)
        if new_confidence > ioc.confidence:
            ioc.confidence = new_confidence
            boosted += 1

        # If an IoC appears in both external feeds AND the sandbox, it's high value
        if ioc.sources and "sandbox" in ioc.sources and len(ioc.sources) > 1:
            ioc.severity = Severity.HIGH
            if ioc.confidence >= 80:
                ioc.severity = Severity.CRITICAL

    return {"multi_source_iocs": len(multi_source_iocs), "confidence_boosted": boosted}


def correlate_temporal(db: Session) -> dict:
    """
    Find IoCs that appeared close together in time, suggesting coordinated activity.
    Groups IoCs seen within a short window that share common attributes.
    """
    recent_window = datetime.now(timezone.utc) - timedelta(hours=6)
    recent_iocs = db.execute(
        select(IoC).where(IoC.last_seen >= recent_window).order_by(IoC.last_seen)
    ).scalars().all()

    # Group by type and time windows
    time_clusters = defaultdict(list)
    for ioc in recent_iocs:
        # 30-minute buckets
        bucket = ioc.last_seen.replace(minute=(ioc.last_seen.minute // 30) * 30, second=0, microsecond=0)
        time_clusters[bucket].append(ioc)

    correlated_groups = 0
    for bucket, iocs in time_clusters.items():
        if len(iocs) >= 3:
            # Check if they share tags or sources
            common_tags = set()
            for ioc in iocs:
                common_tags.update(ioc.tags or [])

            if common_tags:
                correlated_groups += 1
                # Tag these IoCs as temporally correlated
                for ioc in iocs:
                    if "temporal-cluster" not in (ioc.tags or []):
                        ioc.tags = list(set(ioc.tags or []) | {"temporal-cluster"})

    return {"recent_iocs": len(recent_iocs), "temporal_clusters": correlated_groups}


def cluster_campaigns(db: Session) -> dict:
    """
    Attempt to group related IoCs into campaigns based on shared infrastructure,
    common tags, or behavioral similarity.
    """
    # Find IoCs that share the same source and were seen together
    uncampaigned_iocs = db.execute(
        select(IoC).where(
            ~IoC.campaigns.any(),
            IoC.confidence >= 60,
        )
    ).scalars().all()

    # Group by shared source + tag combinations
    source_groups = defaultdict(list)
    for ioc in uncampaigned_iocs:
        if ioc.sources:
            for source in ioc.sources:
                key = source
                source_groups[key].append(ioc)

    new_campaigns = 0
    for source_key, iocs in source_groups.items():
        if len(iocs) >= 5:
            # Check if a campaign already exists for this source
            existing = db.execute(
                select(Campaign).where(Campaign.name.like(f"%{source_key}%"))
            ).scalar_one_or_none()

            if not existing:
                # Create a new campaign candidate
                campaign = Campaign(
                    name=f"Auto-Cluster: {source_key} ({datetime.now(timezone.utc).strftime('%Y%m%d')})",
                    description=f"Automatically clustered from {len(iocs)} IoCs sharing source: {source_key}",
                    status="monitoring",
                    confidence=40,
                    first_seen=min(i.first_seen for i in iocs if i.first_seen),
                    last_seen=max(i.last_seen for i in iocs if i.last_seen),
                )
                db.add(campaign)
                db.flush()

                for ioc in iocs[:100]:  # Cap at 100 IoCs per auto-campaign
                    campaign.iocs.append(ioc)

                new_campaigns += 1

    return {"uncampaigned_iocs": len(uncampaigned_iocs), "new_campaigns": new_campaigns}


def update_confidence_scores(db: Session) -> dict:
    """
    Decay confidence for old IoCs that haven't been re-observed.
    Boost confidence for IoCs with multiple sightings.
    """
    stale_threshold = datetime.now(timezone.utc) - timedelta(days=30)

    # Decay stale IoCs
    stale_iocs = db.execute(
        select(IoC).where(
            IoC.last_seen < stale_threshold,
            IoC.confidence > 10,
        )
    ).scalars().all()

    decayed = 0
    for ioc in stale_iocs:
        days_stale = (datetime.now(timezone.utc) - ioc.last_seen.replace(tzinfo=timezone.utc)).days
        decay_factor = max(0.5, 1 - (days_stale / 365))
        new_confidence = max(10.0, ioc.confidence * decay_factor)
        if new_confidence < ioc.confidence:
            ioc.confidence = round(new_confidence, 2)
            decayed += 1

    # Boost IoCs with many sightings
    sighting_counts = db.execute(
        select(IoCsighting.ioc_id, func.count(IoCsighting.id).label("count"))
        .group_by(IoCsighting.ioc_id)
        .having(func.count(IoCsighting.id) >= 3)
    ).all()

    boosted = 0
    for ioc_id, count in sighting_counts:
        ioc = db.get(IoC, ioc_id)
        if ioc:
            boost = min(count * 2, 20)
            new_confidence = min(ioc.confidence + boost, 100.0)
            if new_confidence > ioc.confidence:
                ioc.confidence = new_confidence
                boosted += 1

    return {"stale_decayed": decayed, "sighting_boosted": boosted}


def generate_correlation_alerts(db: Session) -> list[Alert]:
    """Generate alerts for significant correlation findings."""
    alerts = []
    recent = datetime.now(timezone.utc) - timedelta(hours=1)

    # Alert: High-confidence IoCs from multiple sources
    critical_iocs = db.execute(
        select(IoC).where(
            IoC.confidence >= 90,
            IoC.severity == Severity.CRITICAL,
            IoC.last_seen >= recent,
        )
    ).scalars().all()

    for ioc in critical_iocs:
        # Check if we already alerted on this
        existing_alert = db.execute(
            select(Alert).where(
                Alert.related_ioc_id == ioc.id,
                Alert.created_at >= recent,
            )
        ).scalar_one_or_none()

        if not existing_alert:
            alert = Alert(
                title=f"Critical IoC Detected: {ioc.value}",
                description=(
                    f"IoC type={ioc.type.value} with confidence={ioc.confidence}% "
                    f"corroborated by sources: {', '.join(ioc.sources or [])}"
                ),
                severity="critical",
                alert_type="correlation_match",
                source="correlation_engine",
                related_ioc_id=ioc.id,
            )
            db.add(alert)
            alerts.append(alert)

    # Alert: Sample with high threat score
    high_threat_samples = db.execute(
        select(Sample).where(
            Sample.threat_score >= 80,
            Sample.analysis_completed_at >= recent,
        )
    ).scalars().all()

    for sample in high_threat_samples:
        existing_alert = db.execute(
            select(Alert).where(
                Alert.related_sample_id == sample.id,
                Alert.alert_type == "high_threat_sample",
            )
        ).scalar_one_or_none()

        if not existing_alert:
            alert = Alert(
                title=f"High-Threat Sample: {sample.filename or sample.sha256[:16]}",
                description=(
                    f"Sample SHA256={sample.sha256} scored {sample.threat_score}/100. "
                    f"Verdict: {sample.verdict.value}"
                ),
                severity="high",
                alert_type="high_threat_sample",
                source="correlation_engine",
                related_sample_id=sample.id,
            )
            db.add(alert)
            alerts.append(alert)

    return alerts
