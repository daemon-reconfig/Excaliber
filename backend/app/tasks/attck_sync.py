import httpx
from celery import shared_task
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.attck import ATTCKTechnique

settings = get_settings()
sync_engine = create_engine(settings.DATABASE_SYNC_URL)


@shared_task
def sync_attck_database_task():
    """Fetch latest MITRE ATT&CK data and sync to database."""
    with httpx.Client(timeout=120) as client:
        response = client.get(
            "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
        )
        response.raise_for_status()
        data = response.json()

    with Session(sync_engine) as db:
        created = 0
        updated = 0

        for obj in data.get("objects", []):
            if obj.get("type") != "attack-pattern":
                continue
            if obj.get("revoked") or obj.get("x_mitre_deprecated"):
                continue

            ext_refs = obj.get("external_references", [])
            mitre_ref = next((r for r in ext_refs if r.get("source_name") == "mitre-attack"), None)
            if not mitre_ref:
                continue

            technique_id = mitre_ref["external_id"]
            name = obj.get("name", "")

            phases = obj.get("kill_chain_phases", [])
            tactic = phases[0]["phase_name"] if phases else "unknown"

            platforms = obj.get("x_mitre_platforms", [])
            data_sources = obj.get("x_mitre_data_sources", [])
            is_sub = obj.get("x_mitre_is_subtechnique", False)

            existing = db.execute(
                select(ATTCKTechnique).where(ATTCKTechnique.technique_id == technique_id)
            ).scalar_one_or_none()

            if existing:
                existing.name = name
                existing.tactic = tactic
                existing.description = obj.get("description", "")[:5000]
                existing.platforms = platforms
                existing.data_sources = data_sources
                existing.is_subtechnique = is_sub
                existing.url = mitre_ref.get("url", "")
                existing.detection = (obj.get("x_mitre_detection") or "")[:3000]
                updated += 1
            else:
                technique = ATTCKTechnique(
                    technique_id=technique_id,
                    name=name,
                    tactic=tactic,
                    description=obj.get("description", "")[:5000],
                    platforms=platforms,
                    data_sources=data_sources,
                    is_subtechnique=is_sub,
                    url=mitre_ref.get("url", ""),
                    detection=(obj.get("x_mitre_detection") or "")[:3000],
                    parent_technique_id=technique_id.split(".")[0] if is_sub else None,
                )
                db.add(technique)
                created += 1

        db.commit()
        return {"created": created, "updated": updated}
