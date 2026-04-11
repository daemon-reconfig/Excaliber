import json
import httpx
from sqlalchemy.orm import Session
from sqlalchemy import select

from app.models.attck import ATTCKTechnique
from app.models.ioc import IoC, IoCType
from app.models.sample import Sample

# Behavioral indicators mapped to ATT&CK techniques
BEHAVIOR_TECHNIQUE_MAP = {
    # Execution
    "cmd.exe": "T1059.003",
    "powershell": "T1059.001",
    "wscript": "T1059.005",
    "cscript": "T1059.005",
    "mshta": "T1218.005",
    "rundll32": "T1218.011",
    "regsvr32": "T1218.010",

    # Persistence
    "CurrentVersion\\Run": "T1547.001",
    "Startup": "T1547.001",
    "schtasks": "T1053.005",
    "sc create": "T1543.003",
    "CreateService": "T1543.003",

    # Defense Evasion
    "VirtualAlloc": "T1055.001",
    "WriteProcessMemory": "T1055.001",
    "CreateRemoteThread": "T1055.001",
    "NtUnmapViewOfSection": "T1055.012",

    # Discovery
    "ipconfig": "T1016",
    "systeminfo": "T1082",
    "whoami": "T1033",
    "net user": "T1087.001",
    "tasklist": "T1057",
    "netstat": "T1049",

    # Collection
    "keylog": "T1056.001",
    "screenshot": "T1113",
    "clipboard": "T1115",

    # C2
    "InternetOpen": "T1071.001",
    "HttpSendRequest": "T1071.001",
    "URLDownloadToFile": "T1105",

    # Exfiltration
    "ftp": "T1048.003",
}

# ATT&CK tactic names by technique prefix patterns
TACTIC_MAP = {
    "T1595": "reconnaissance",
    "T1592": "reconnaissance",
    "T1589": "reconnaissance",
    "T1590": "reconnaissance",
    "T1591": "reconnaissance",
    "T1598": "reconnaissance",
    "T1583": "resource-development",
    "T1586": "resource-development",
    "T1566": "initial-access",
    "T1190": "initial-access",
    "T1059": "execution",
    "T1053": "execution",
    "T1547": "persistence",
    "T1543": "persistence",
    "T1055": "defense-evasion",
    "T1218": "defense-evasion",
    "T1016": "discovery",
    "T1082": "discovery",
    "T1033": "discovery",
    "T1087": "discovery",
    "T1057": "discovery",
    "T1049": "discovery",
    "T1056": "collection",
    "T1113": "collection",
    "T1115": "collection",
    "T1071": "command-and-control",
    "T1105": "command-and-control",
    "T1048": "exfiltration",
}


class ATTCKMapper:
    def __init__(self, db: Session):
        self.db = db

    def map_sample_to_techniques(self, sample: Sample) -> list[str]:
        technique_ids = set()

        # Map from static analysis
        static = sample.static_analysis or {}
        for indicator in static.get("suspicious_indicators", []):
            indicator_str = indicator.get("indicator", "") + " " + indicator.get("context", "")
            for pattern, tech_id in BEHAVIOR_TECHNIQUE_MAP.items():
                if pattern.lower() in indicator_str.lower():
                    technique_ids.add(tech_id)

        # Map from strings
        strings = sample.strings_extracted or {}
        for s_list in [strings.get("interesting", []), strings.get("registry_keys", [])]:
            for s in s_list:
                for pattern, tech_id in BEHAVIOR_TECHNIQUE_MAP.items():
                    if pattern.lower() in s.lower():
                        technique_ids.add(tech_id)

        # Map from dynamic analysis
        dynamic = sample.dynamic_analysis or {}

        # Network activity → C2
        network = dynamic.get("network", {})
        if network.get("dns_queries") or network.get("http_requests"):
            technique_ids.add("T1071.001")
        if network.get("tcp_connections"):
            technique_ids.add("T1095")

        # Process activity
        processes = dynamic.get("processes", {})
        if processes.get("injected"):
            technique_ids.add("T1055")
        if processes.get("created"):
            technique_ids.add("T1059")

        # File activity → Persistence
        files = dynamic.get("files", {})
        for f in files.get("created", []):
            if isinstance(f, str):
                if "Startup" in f:
                    technique_ids.add("T1547.001")
                if "System32" in f:
                    technique_ids.add("T1036.005")

        # Registry activity
        registry = dynamic.get("registry", {})
        for key in registry.get("created", []) + registry.get("modified", []):
            if isinstance(key, str) and "Run" in key:
                technique_ids.add("T1547.001")

        # Services
        if dynamic.get("services_created"):
            technique_ids.add("T1543.003")

        # Scheduled tasks
        if dynamic.get("scheduled_tasks"):
            technique_ids.add("T1053.005")

        # PE packed → Defense evasion
        pe_info = sample.pe_info or {}
        if pe_info.get("possibly_packed"):
            technique_ids.add("T1027.002")

        return list(technique_ids)

    def link_ioc_to_techniques(self, ioc: IoC, technique_ids: list[str]):
        for tech_id in technique_ids:
            technique = self.db.execute(
                select(ATTCKTechnique).where(ATTCKTechnique.technique_id == tech_id)
            ).scalar_one_or_none()

            if technique and technique not in ioc.techniques:
                ioc.techniques.append(technique)

    def generate_navigator_layer(self, technique_ids: list[str], name: str = "ITIMAP Analysis") -> dict:
        techniques = []
        for tech_id in technique_ids:
            base_id = tech_id.split(".")[0]
            tactic = TACTIC_MAP.get(base_id, "")
            techniques.append({
                "techniqueID": tech_id,
                "tactic": tactic,
                "color": "#ff6666",
                "comment": "Detected by ITIMAP",
                "enabled": True,
                "score": 1,
            })

        return {
            "name": name,
            "versions": {
                "attack": "14",
                "navigator": "4.9.1",
                "layer": "4.5",
            },
            "domain": "enterprise-attack",
            "description": f"ITIMAP analysis: {len(techniques)} techniques detected",
            "techniques": techniques,
            "gradient": {
                "colors": ["#ffffff", "#ff6666"],
                "minValue": 0,
                "maxValue": 1,
            },
        }

    def generate_campaign_heatmap(self, campaign_iocs: list[IoC]) -> dict:
        all_techniques = set()
        technique_counts = {}

        for ioc in campaign_iocs:
            for tech in ioc.techniques:
                all_techniques.add(tech.technique_id)
                technique_counts[tech.technique_id] = technique_counts.get(tech.technique_id, 0) + 1

        max_count = max(technique_counts.values()) if technique_counts else 1
        techniques = []
        for tech_id, count in technique_counts.items():
            base_id = tech_id.split(".")[0]
            # Color intensity based on frequency
            intensity = int(255 * (count / max_count))
            color = f"#{intensity:02x}0000"
            techniques.append({
                "techniqueID": tech_id,
                "tactic": TACTIC_MAP.get(base_id, ""),
                "color": color,
                "comment": f"Seen in {count} IoCs",
                "score": count,
            })

        return {
            "name": "Campaign Heatmap",
            "versions": {"attack": "14", "navigator": "4.9.1", "layer": "4.5"},
            "domain": "enterprise-attack",
            "techniques": techniques,
            "gradient": {
                "colors": ["#ffffff", "#ff0000"],
                "minValue": 0,
                "maxValue": max_count,
            },
        }


async def sync_attck_database(db: Session):
    """Fetch latest ATT&CK data from MITRE and sync to database."""
    async with httpx.AsyncClient(timeout=60) as client:
        response = await client.get(
            "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
        )
        response.raise_for_status()
        data = response.json()

    for obj in data.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue

        ext_refs = obj.get("external_references", [])
        mitre_ref = next((r for r in ext_refs if r.get("source_name") == "mitre-attack"), None)
        if not mitre_ref:
            continue

        technique_id = mitre_ref["external_id"]
        name = obj.get("name", "")

        # Get tactic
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
            existing.description = obj.get("description", "")
            existing.platforms = platforms
            existing.data_sources = data_sources
            existing.is_subtechnique = is_sub
            existing.url = mitre_ref.get("url", "")
        else:
            technique = ATTCKTechnique(
                technique_id=technique_id,
                name=name,
                tactic=tactic,
                description=obj.get("description", ""),
                platforms=platforms,
                data_sources=data_sources,
                is_subtechnique=is_sub,
                url=mitre_ref.get("url", ""),
                parent_technique_id=technique_id.split(".")[0] if is_sub else None,
            )
            db.add(technique)

    db.commit()
