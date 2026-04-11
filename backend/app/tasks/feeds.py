import httpx
from datetime import datetime, timezone
from celery import shared_task
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.feed import ThreatFeed
from app.models.ioc import IoC, IoCType, Severity

settings = get_settings()
sync_engine = create_engine(settings.DATABASE_SYNC_URL)


@shared_task
def poll_all_feeds():
    with Session(sync_engine) as db:
        feeds = db.execute(
            select(ThreatFeed).where(ThreatFeed.is_enabled == True)
        ).scalars().all()

        results = []
        for feed in feeds:
            try:
                result = poll_feed(feed.id)
                results.append({"feed_id": feed.id, "name": feed.name, "result": result})
            except Exception as e:
                results.append({"feed_id": feed.id, "name": feed.name, "error": str(e)})

        return results


@shared_task(bind=True, max_retries=3)
def poll_feed(self, feed_id: int):
    with Session(sync_engine) as db:
        feed = db.execute(select(ThreatFeed).where(ThreatFeed.id == feed_id)).scalar_one_or_none()
        if not feed:
            return {"error": "Feed not found"}

        try:
            handler = FEED_HANDLERS.get(feed.feed_type)
            if not handler:
                raise ValueError(f"Unknown feed type: {feed.feed_type}")

            iocs_data = handler(feed, db)

            new_count = 0
            updated_count = 0
            for ioc_data in iocs_data:
                existing = db.execute(
                    select(IoC).where(IoC.type == ioc_data["type"], IoC.value == ioc_data["value"])
                ).scalar_one_or_none()

                if existing:
                    existing.last_seen = datetime.now(timezone.utc)
                    existing.sources = list(set(existing.sources or []) | {feed.name})
                    existing.confidence = max(existing.confidence, ioc_data.get("confidence", 50.0))
                    updated_count += 1
                else:
                    ioc = IoC(
                        type=ioc_data["type"],
                        value=ioc_data["value"],
                        confidence=ioc_data.get("confidence", 50.0),
                        severity=ioc_data.get("severity", Severity.MEDIUM),
                        sources=[feed.name],
                        tags=ioc_data.get("tags", []),
                        description=ioc_data.get("description"),
                    )
                    db.add(ioc)
                    new_count += 1

            feed.last_poll = datetime.now(timezone.utc)
            feed.last_poll_status = "success"
            feed.iocs_fetched_total = (feed.iocs_fetched_total or 0) + new_count
            db.commit()

            return {"new": new_count, "updated": updated_count, "total_fetched": len(iocs_data)}

        except Exception as exc:
            feed.last_poll = datetime.now(timezone.utc)
            feed.last_poll_status = f"error: {str(exc)[:200]}"
            db.commit()
            raise self.retry(exc=exc, countdown=300)


# --- Feed Handlers ---

def poll_otx(feed: ThreatFeed, db: Session) -> list[dict]:
    api_key = settings.OTX_API_KEY
    if not api_key:
        raise ValueError("OTX_API_KEY not configured")

    iocs = []
    with httpx.Client(timeout=30) as client:
        # Get subscribed pulses
        headers = {"X-OTX-API-KEY": api_key}
        response = client.get(
            "https://otx.alienvault.com/api/v1/pulses/subscribed",
            headers=headers,
            params={"modified_since": feed.last_poll.isoformat() if feed.last_poll else ""},
        )
        response.raise_for_status()
        data = response.json()

        for pulse in data.get("results", []):
            pulse_tags = pulse.get("tags", [])
            for indicator in pulse.get("indicators", []):
                ioc_type = OTX_TYPE_MAP.get(indicator.get("type"))
                if ioc_type:
                    iocs.append({
                        "type": ioc_type,
                        "value": indicator["indicator"],
                        "confidence": 65.0,
                        "severity": Severity.MEDIUM,
                        "tags": pulse_tags,
                        "description": f"From OTX pulse: {pulse.get('name', '')}",
                    })
    return iocs


def poll_abuseipdb(feed: ThreatFeed, db: Session) -> list[dict]:
    api_key = settings.ABUSEIPDB_API_KEY
    if not api_key:
        raise ValueError("ABUSEIPDB_API_KEY not configured")

    iocs = []
    with httpx.Client(timeout=30) as client:
        response = client.get(
            "https://api.abuseipdb.com/api/v2/blacklist",
            headers={"Key": api_key, "Accept": "application/json"},
            params={"confidenceMinimum": 75, "limit": 1000},
        )
        response.raise_for_status()
        data = response.json()

        for entry in data.get("data", []):
            severity = Severity.HIGH if entry.get("abuseConfidenceScore", 0) >= 90 else Severity.MEDIUM
            iocs.append({
                "type": IoCType.IPV4,
                "value": entry["ipAddress"],
                "confidence": float(entry.get("abuseConfidenceScore", 50)),
                "severity": severity,
                "tags": ["abuseipdb", "blacklist"],
                "description": f"AbuseIPDB score: {entry.get('abuseConfidenceScore')}%",
            })
    return iocs


def poll_urlhaus(feed: ThreatFeed, db: Session) -> list[dict]:
    iocs = []
    with httpx.Client(timeout=60) as client:
        response = client.get("https://urlhaus-api.abuse.ch/v1/urls/recent/")
        response.raise_for_status()
        data = response.json()

        for entry in data.get("urls", [])[:500]:
            iocs.append({
                "type": IoCType.URL,
                "value": entry["url"],
                "confidence": 80.0,
                "severity": Severity.HIGH,
                "tags": (entry.get("tags") or []) + ["urlhaus"],
                "description": f"Threat: {entry.get('threat', 'unknown')}",
            })

            # Also extract the domain
            from urllib.parse import urlparse
            parsed = urlparse(entry["url"])
            if parsed.hostname:
                iocs.append({
                    "type": IoCType.DOMAIN,
                    "value": parsed.hostname,
                    "confidence": 70.0,
                    "severity": Severity.HIGH,
                    "tags": ["urlhaus", "malware-distribution"],
                })
    return iocs


def poll_malwarebazaar(feed: ThreatFeed, db: Session) -> list[dict]:
    iocs = []
    with httpx.Client(timeout=60) as client:
        response = client.post(
            "https://mb-api.abuse.ch/api/v1/",
            data={"query": "get_recent", "selector": "time"},
        )
        response.raise_for_status()
        data = response.json()

        for entry in data.get("data", [])[:500]:
            # SHA256 hash
            if entry.get("sha256_hash"):
                iocs.append({
                    "type": IoCType.SHA256,
                    "value": entry["sha256_hash"],
                    "confidence": 90.0,
                    "severity": Severity.CRITICAL,
                    "tags": (entry.get("tags") or []) + ["malwarebazaar"],
                    "description": f"Malware: {entry.get('signature', 'unknown')}",
                })

            # MD5
            if entry.get("md5_hash"):
                iocs.append({
                    "type": IoCType.MD5,
                    "value": entry["md5_hash"],
                    "confidence": 90.0,
                    "severity": Severity.CRITICAL,
                    "tags": (entry.get("tags") or []) + ["malwarebazaar"],
                })
    return iocs


def poll_misp(feed: ThreatFeed, db: Session) -> list[dict]:
    if not settings.MISP_URL or not settings.MISP_API_KEY:
        raise ValueError("MISP_URL and MISP_API_KEY must be configured")

    iocs = []
    with httpx.Client(timeout=60, verify=False) as client:
        headers = {
            "Authorization": settings.MISP_API_KEY,
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        body = {
            "returnFormat": "json",
            "limit": 1000,
            "published": True,
        }
        if feed.last_poll:
            body["timestamp"] = int(feed.last_poll.timestamp())

        response = client.post(f"{settings.MISP_URL}/events/restSearch", headers=headers, json=body)
        response.raise_for_status()
        data = response.json()

        for event in data.get("response", []):
            event_data = event.get("Event", {})
            event_tags = [t.get("name", "") for t in event_data.get("Tag", [])]

            for attr in event_data.get("Attribute", []):
                ioc_type = MISP_TYPE_MAP.get(attr.get("type"))
                if ioc_type:
                    iocs.append({
                        "type": ioc_type,
                        "value": attr["value"],
                        "confidence": 70.0,
                        "severity": Severity.HIGH,
                        "tags": event_tags + ["misp"],
                        "description": f"MISP Event: {event_data.get('info', '')}",
                    })
    return iocs


def poll_virustotal(feed: ThreatFeed, db: Session) -> list[dict]:
    api_key = settings.VT_API_KEY
    if not api_key:
        raise ValueError("VT_API_KEY not configured")

    iocs = []
    with httpx.Client(timeout=30) as client:
        headers = {"x-apikey": api_key}
        # Get hunting notifications (VT Intelligence)
        response = client.get(
            "https://www.virustotal.com/api/v3/intelligence/hunting_notifications",
            headers=headers,
            params={"limit": 40},
        )
        if response.status_code == 200:
            data = response.json()
            for item in data.get("data", []):
                attrs = item.get("attributes", {})
                sha256 = attrs.get("sha256")
                if sha256:
                    iocs.append({
                        "type": IoCType.SHA256,
                        "value": sha256,
                        "confidence": 85.0,
                        "severity": Severity.HIGH,
                        "tags": ["virustotal", "hunting"],
                        "description": f"VT hunting: {attrs.get('rule_name', '')}",
                    })
    return iocs


# Type mappings
OTX_TYPE_MAP = {
    "IPv4": IoCType.IPV4,
    "IPv6": IoCType.IPV6,
    "domain": IoCType.DOMAIN,
    "hostname": IoCType.DOMAIN,
    "URL": IoCType.URL,
    "FileHash-MD5": IoCType.MD5,
    "FileHash-SHA1": IoCType.SHA1,
    "FileHash-SHA256": IoCType.SHA256,
    "email": IoCType.EMAIL,
    "CVE": IoCType.CVE,
    "Mutex": IoCType.MUTEX,
}

MISP_TYPE_MAP = {
    "ip-src": IoCType.IPV4,
    "ip-dst": IoCType.IPV4,
    "domain": IoCType.DOMAIN,
    "hostname": IoCType.DOMAIN,
    "url": IoCType.URL,
    "md5": IoCType.MD5,
    "sha1": IoCType.SHA1,
    "sha256": IoCType.SHA256,
    "email-src": IoCType.EMAIL,
    "email-dst": IoCType.EMAIL,
    "mutex": IoCType.MUTEX,
    "filename": IoCType.FILENAME,
    "vulnerability": IoCType.CVE,
}

def poll_threatfox(feed: ThreatFeed, db: Session) -> list[dict]:
    """
    ThreatFox by abuse.ch — free IoC sharing platform.
    No API key required. Returns recent IoCs for various malware families.
    https://threatfox.abuse.ch
    """
    iocs = []
    with httpx.Client(timeout=60) as client:
        response = client.post(
            "https://threatfox-api.abuse.ch/api/v1/",
            json={"query": "get_iocs", "days": 1},
        )
        response.raise_for_status()
        data = response.json()

        for entry in data.get("data", [])[:1000]:
            ioc_type_raw = entry.get("ioc_type", "")
            value = entry.get("ioc", "")
            malware = entry.get("malware", "unknown")
            tags = (entry.get("tags") or []) + ["threatfox", malware.lower().replace(" ", "-")]

            ioc_type = THREATFOX_TYPE_MAP.get(ioc_type_raw)
            if not ioc_type or not value:
                continue

            # ThreatFox gives ip:port format — strip port for IP type
            if ioc_type == IoCType.IPV4 and ":" in value:
                value = value.split(":")[0]

            confidence = min(float(entry.get("confidence_level", 50)) * 10, 100.0)
            severity = Severity.CRITICAL if confidence >= 80 else Severity.HIGH

            iocs.append({
                "type": ioc_type,
                "value": value,
                "confidence": confidence,
                "severity": severity,
                "tags": tags,
                "description": f"ThreatFox: {malware} | {entry.get('threat_type', '')}",
            })
    return iocs


def poll_feodotracker(feed: ThreatFeed, db: Session) -> list[dict]:
    """
    Feodo Tracker by abuse.ch — C2 botnet IP tracker.
    No API key required. Tracks Emotet, QakBot, TrickBot, Dridex, etc.
    https://feodotracker.abuse.ch
    """
    iocs = []
    with httpx.Client(timeout=60) as client:
        response = client.get("https://feodotracker.abuse.ch/downloads/ipblocklist.json")
        response.raise_for_status()
        data = response.json()

        for entry in data.get("results", []):
            ip = entry.get("ip_address", "")
            if not ip:
                continue

            malware = entry.get("malware", "unknown")
            status = entry.get("status", "unknown")
            port = entry.get("port")

            severity = Severity.CRITICAL if status == "online" else Severity.HIGH
            confidence = 95.0 if status == "online" else 75.0

            iocs.append({
                "type": IoCType.IPV4,
                "value": ip,
                "confidence": confidence,
                "severity": severity,
                "tags": ["feodotracker", "c2", malware.lower(), status],
                "description": f"Feodo C2: {malware} | Port: {port} | Status: {status}",
            })
    return iocs


def poll_openphish(feed: ThreatFeed, db: Session) -> list[dict]:
    """
    OpenPhish — free phishing URL feed.
    No API key required.
    https://openphish.com
    """
    iocs = []
    with httpx.Client(timeout=60) as client:
        response = client.get("https://openphish.com/feed.txt")
        response.raise_for_status()

        for line in response.text.strip().splitlines():
            url = line.strip()
            if not url or not url.startswith("http"):
                continue

            from urllib.parse import urlparse
            parsed = urlparse(url)

            iocs.append({
                "type": IoCType.URL,
                "value": url,
                "confidence": 85.0,
                "severity": Severity.HIGH,
                "tags": ["openphish", "phishing"],
                "description": "OpenPhish confirmed phishing URL",
            })

            if parsed.hostname:
                iocs.append({
                    "type": IoCType.DOMAIN,
                    "value": parsed.hostname,
                    "confidence": 75.0,
                    "severity": Severity.HIGH,
                    "tags": ["openphish", "phishing"],
                })

    return iocs


def poll_pulsedive(feed: ThreatFeed, db: Session) -> list[dict]:
    """
    Pulsedive Community — free threat intelligence platform.
    Free API key at https://pulsedive.com/account
    Config: {"api_key": "your_key"}
    """
    api_key = (feed.config or {}).get("api_key", "")
    if not api_key:
        raise ValueError("Pulsedive API key not set. Add it in feed config: {\"api_key\": \"...\"}  — get one free at pulsedive.com")

    iocs = []
    with httpx.Client(timeout=60) as client:
        # Get recent threats rated as high/critical
        response = client.get(
            "https://pulsedive.com/api/explore.php",
            params={
                "q": "risk=high,critical",
                "limit": 200,
                "pretty": 1,
                "key": api_key,
            },
        )
        response.raise_for_status()
        data = response.json()

        for indicator in data.get("results", []):
            ioc_type_raw = indicator.get("type", "")
            value = indicator.get("indicator", "")
            risk = indicator.get("risk", "unknown")

            ioc_type = PULSEDIVE_TYPE_MAP.get(ioc_type_raw)
            if not ioc_type or not value:
                continue

            severity = Severity.CRITICAL if risk == "critical" else Severity.HIGH
            confidence = 85.0 if risk == "critical" else 70.0

            iocs.append({
                "type": ioc_type,
                "value": value,
                "confidence": confidence,
                "severity": severity,
                "tags": ["pulsedive", risk] + (indicator.get("attributes", {}).get("threat", []))[:5],
                "description": f"Pulsedive risk: {risk}",
            })
    return iocs


def poll_greynoise(feed: ThreatFeed, db: Session) -> list[dict]:
    """
    GreyNoise Community — identifies IPs scanning the internet.
    Free community API at https://viz.greynoise.io/account
    Config: {"api_key": "your_key"}
    """
    api_key = (feed.config or {}).get("api_key", "")
    if not api_key:
        raise ValueError("GreyNoise API key not set. Add it in feed config: {\"api_key\": \"...\"}  — free community key at viz.greynoise.io")

    iocs = []
    with httpx.Client(timeout=60) as client:
        # Get malicious IPs from GreyNoise GNQL
        response = client.get(
            "https://api.greynoise.io/v2/experimental/gnql",
            headers={"key": api_key},
            params={"query": "classification:malicious", "size": 500},
        )
        if response.status_code != 200:
            return iocs

        data = response.json()
        for entry in data.get("data", []):
            ip = entry.get("ip")
            if not ip:
                continue

            tags = ["greynoise", "malicious-scanner"]
            tags += entry.get("tags", [])[:5]

            iocs.append({
                "type": IoCType.IPV4,
                "value": ip,
                "confidence": 80.0,
                "severity": Severity.HIGH,
                "tags": tags,
                "description": (
                    f"GreyNoise malicious scanner | "
                    f"Actor: {entry.get('actor', 'unknown')} | "
                    f"Country: {entry.get('metadata', {}).get('country', 'unknown')}"
                ),
            })
    return iocs


# Type mappings
THREATFOX_TYPE_MAP = {
    "ip:port": IoCType.IPV4,
    "domain": IoCType.DOMAIN,
    "url": IoCType.URL,
    "md5_hash": IoCType.MD5,
    "sha1_hash": IoCType.SHA1,
    "sha256_hash": IoCType.SHA256,
}

PULSEDIVE_TYPE_MAP = {
    "ip": IoCType.IPV4,
    "ipv6": IoCType.IPV6,
    "domain": IoCType.DOMAIN,
    "url": IoCType.URL,
}

FEED_HANDLERS = {
    "otx": poll_otx,
    "abuseipdb": poll_abuseipdb,
    "urlhaus": poll_urlhaus,
    "malwarebazaar": poll_malwarebazaar,
    "misp": poll_misp,
    "virustotal": poll_virustotal,
    # New alternatives
    "threatfox": poll_threatfox,
    "feodotracker": poll_feodotracker,
    "openphish": poll_openphish,
    "pulsedive": poll_pulsedive,
    "greynoise": poll_greynoise,
}
