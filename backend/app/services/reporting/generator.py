import json
from datetime import datetime, timezone
from io import BytesIO
from sqlalchemy.orm import Session
from sqlalchemy import select

from app.models.sample import Sample, AnalysisReport
from app.models.ioc import IoC
from app.models.campaign import Campaign
from app.services.attck.mapper import ATTCKMapper


class ReportGenerator:
    def __init__(self, db: Session):
        self.db = db
        self.attck_mapper = ATTCKMapper(db)

    def generate_sample_report(self, sample: Sample) -> dict:
        techniques = self.attck_mapper.map_sample_to_techniques(sample)
        navigator_layer = self.attck_mapper.generate_navigator_layer(
            techniques, name=f"Analysis: {sample.sha256[:16]}"
        )

        report = {
            "metadata": {
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "platform_version": "1.0.0",
                "report_type": "sample_analysis",
            },
            "sample_info": {
                "sha256": sample.sha256,
                "sha1": sample.sha1,
                "md5": sample.md5,
                "ssdeep": sample.ssdeep,
                "filename": sample.filename,
                "file_type": sample.file_type,
                "file_size": sample.file_size,
                "mime_type": sample.mime_type,
            },
            "verdict": {
                "result": sample.verdict.value if sample.verdict else "unknown",
                "threat_score": sample.threat_score,
                "analysis_status": sample.analysis_status.value if sample.analysis_status else "unknown",
            },
            "static_analysis": {
                "pe_info": sample.pe_info or {},
                "entropy": (sample.static_analysis or {}).get("entropy"),
                "suspicious_indicators": (sample.static_analysis or {}).get("suspicious_indicators", []),
                "strings_summary": {
                    "total": (sample.strings_extracted or {}).get("total_count", 0),
                    "urls": len((sample.strings_extracted or {}).get("urls", [])),
                    "ips": len((sample.strings_extracted or {}).get("ips", [])),
                    "emails": len((sample.strings_extracted or {}).get("emails", [])),
                },
                "yara_matches": sample.yara_matches or [],
            },
            "dynamic_analysis": {
                "network_activity": sample.network_activity or {},
                "file_activity": sample.file_activity or {},
                "registry_activity": sample.registry_activity or {},
                "process_activity": sample.process_activity or {},
            },
            "extracted_iocs": [
                {"type": ioc.type.value, "value": ioc.value, "confidence": ioc.confidence}
                for ioc in sample.iocs
            ],
            "mitre_attck": {
                "techniques": techniques,
                "navigator_layer": navigator_layer,
            },
        }
        return report

    def generate_campaign_report(self, campaign: Campaign) -> dict:
        iocs = campaign.iocs
        heatmap = self.attck_mapper.generate_campaign_heatmap(iocs)

        # Aggregate IoC types
        ioc_by_type = {}
        for ioc in iocs:
            t = ioc.type.value
            ioc_by_type[t] = ioc_by_type.get(t, 0) + 1

        report = {
            "metadata": {
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "report_type": "campaign_analysis",
            },
            "campaign_info": {
                "name": campaign.name,
                "description": campaign.description,
                "threat_actor": campaign.threat_actor,
                "motivation": campaign.motivation,
                "target_sectors": campaign.target_sectors,
                "target_countries": campaign.target_countries,
                "status": campaign.status,
                "confidence": campaign.confidence,
                "first_seen": campaign.first_seen.isoformat() if campaign.first_seen else None,
                "last_seen": campaign.last_seen.isoformat() if campaign.last_seen else None,
            },
            "indicators": {
                "total": len(iocs),
                "by_type": ioc_by_type,
                "high_confidence": [
                    {"type": i.type.value, "value": i.value, "confidence": i.confidence}
                    for i in sorted(iocs, key=lambda x: x.confidence, reverse=True)[:20]
                ],
            },
            "mitre_attck": {
                "heatmap": heatmap,
            },
        }
        return report

    def generate_executive_summary(self) -> dict:
        total_iocs = self.db.execute(
            select(IoC).count()
        )
        total_samples = self.db.execute(
            select(Sample).count()
        )

        # Top threats
        critical_iocs = self.db.execute(
            select(IoC).where(IoC.severity == "critical").order_by(IoC.confidence.desc()).limit(10)
        ).scalars().all()

        malicious_samples = self.db.execute(
            select(Sample).where(Sample.verdict == "malicious").order_by(Sample.threat_score.desc()).limit(10)
        ).scalars().all()

        active_campaigns = self.db.execute(
            select(Campaign).where(Campaign.status == "active").order_by(Campaign.confidence.desc())
        ).scalars().all()

        return {
            "metadata": {
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "report_type": "executive_summary",
            },
            "overview": {
                "total_indicators": total_iocs,
                "total_samples_analyzed": total_samples,
                "active_campaigns": len(active_campaigns),
            },
            "top_threats": {
                "critical_indicators": [
                    {"type": i.type.value, "value": i.value, "confidence": i.confidence}
                    for i in critical_iocs
                ],
                "malicious_samples": [
                    {"sha256": s.sha256, "filename": s.filename, "score": s.threat_score}
                    for s in malicious_samples
                ],
            },
            "campaigns": [
                {"name": c.name, "actor": c.threat_actor, "confidence": c.confidence}
                for c in active_campaigns
            ],
        }

    def export_stix_bundle(self, iocs: list[IoC]) -> dict:
        """Export IoCs as a STIX 2.1 bundle for sharing."""
        stix_objects = []

        for ioc in iocs:
            stix_type = STIX_TYPE_MAP.get(ioc.type)
            if not stix_type:
                continue

            indicator = {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{ioc.id:08d}-0000-0000-0000-000000000000",
                "created": ioc.created_at.isoformat() if ioc.created_at else datetime.now(timezone.utc).isoformat(),
                "modified": (ioc.updated_at or ioc.created_at or datetime.now(timezone.utc)).isoformat(),
                "name": f"{ioc.type.value}: {ioc.value}",
                "description": ioc.description or "",
                "pattern": f"[{stix_type} = '{ioc.value}']",
                "pattern_type": "stix",
                "valid_from": ioc.first_seen.isoformat() if ioc.first_seen else datetime.now(timezone.utc).isoformat(),
                "confidence": int(ioc.confidence),
                "labels": ioc.tags or [],
            }
            stix_objects.append(indicator)

        return {
            "type": "bundle",
            "id": f"bundle--itimap-export-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}",
            "objects": stix_objects,
        }


STIX_TYPE_MAP = {
    "ipv4": "ipv4-addr:value",
    "ipv6": "ipv6-addr:value",
    "domain": "domain-name:value",
    "url": "url:value",
    "md5": "file:hashes.'MD5'",
    "sha1": "file:hashes.'SHA-1'",
    "sha256": "file:hashes.'SHA-256'",
    "email": "email-addr:value",
    "mutex": "mutex:name",
}
