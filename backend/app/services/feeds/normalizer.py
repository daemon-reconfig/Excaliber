import re
import ipaddress
from urllib.parse import urlparse
from app.models.ioc import IoCType


class IoCNormalizer:
    """
    Normalizes and validates IoCs from different sources into a consistent format.
    Handles defanging, validation, and deduplication.
    """

    @staticmethod
    def normalize(ioc_type: IoCType, value: str) -> str | None:
        value = value.strip()

        # Refang defanged indicators
        value = IoCNormalizer.refang(value)

        validators = {
            IoCType.IPV4: IoCNormalizer.normalize_ipv4,
            IoCType.IPV6: IoCNormalizer.normalize_ipv6,
            IoCType.DOMAIN: IoCNormalizer.normalize_domain,
            IoCType.URL: IoCNormalizer.normalize_url,
            IoCType.MD5: IoCNormalizer.normalize_md5,
            IoCType.SHA1: IoCNormalizer.normalize_sha1,
            IoCType.SHA256: IoCNormalizer.normalize_sha256,
            IoCType.EMAIL: IoCNormalizer.normalize_email,
        }

        normalizer = validators.get(ioc_type)
        if normalizer:
            return normalizer(value)
        return value if value else None

    @staticmethod
    def refang(value: str) -> str:
        """Convert defanged indicators back to their original form."""
        value = value.replace("[.]", ".")
        value = value.replace("(dot)", ".")
        value = value.replace("[dot]", ".")
        value = value.replace("hxxp", "http")
        value = value.replace("hXXp", "http")
        value = value.replace("[://]", "://")
        value = value.replace("[:]", ":")
        value = value.replace("[at]", "@")
        value = value.replace("[@]", "@")
        return value

    @staticmethod
    def defang(ioc_type: IoCType, value: str) -> str:
        """Defang an indicator for safe display/sharing."""
        if ioc_type in (IoCType.IPV4, IoCType.IPV6):
            return value.replace(".", "[.]")
        elif ioc_type == IoCType.URL:
            return value.replace("http", "hxxp").replace(".", "[.]")
        elif ioc_type == IoCType.DOMAIN:
            return value.replace(".", "[.]")
        elif ioc_type == IoCType.EMAIL:
            return value.replace("@", "[@]").replace(".", "[.]")
        return value

    @staticmethod
    def normalize_ipv4(value: str) -> str | None:
        try:
            addr = ipaddress.IPv4Address(value)
            return str(addr)
        except ipaddress.AddressValueError:
            return None

    @staticmethod
    def normalize_ipv6(value: str) -> str | None:
        try:
            addr = ipaddress.IPv6Address(value)
            return str(addr)
        except ipaddress.AddressValueError:
            return None

    @staticmethod
    def normalize_domain(value: str) -> str | None:
        value = value.lower().strip(".")
        if not re.match(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.[a-z]{2,}$", value):
            return None
        return value

    @staticmethod
    def normalize_url(value: str) -> str | None:
        try:
            parsed = urlparse(value)
            if parsed.scheme not in ("http", "https", "ftp"):
                return None
            if not parsed.netloc:
                return None
            return value
        except Exception:
            return None

    @staticmethod
    def normalize_md5(value: str) -> str | None:
        value = value.lower()
        if re.match(r"^[a-f0-9]{32}$", value):
            return value
        return None

    @staticmethod
    def normalize_sha1(value: str) -> str | None:
        value = value.lower()
        if re.match(r"^[a-f0-9]{40}$", value):
            return value
        return None

    @staticmethod
    def normalize_sha256(value: str) -> str | None:
        value = value.lower()
        if re.match(r"^[a-f0-9]{64}$", value):
            return value
        return None

    @staticmethod
    def normalize_email(value: str) -> str | None:
        value = value.lower()
        if re.match(r"^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$", value):
            return value
        return None

    @staticmethod
    def detect_type(value: str) -> IoCType | None:
        """Auto-detect the type of an IoC from its value."""
        value = IoCNormalizer.refang(value.strip())

        # Hash detection
        if re.match(r"^[a-fA-F0-9]{32}$", value):
            return IoCType.MD5
        if re.match(r"^[a-fA-F0-9]{40}$", value):
            return IoCType.SHA1
        if re.match(r"^[a-fA-F0-9]{64}$", value):
            return IoCType.SHA256

        # URL
        if re.match(r"^https?://", value):
            return IoCType.URL

        # Email
        if re.match(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", value):
            return IoCType.EMAIL

        # IPv4
        try:
            ipaddress.IPv4Address(value)
            return IoCType.IPV4
        except ipaddress.AddressValueError:
            pass

        # IPv6
        try:
            ipaddress.IPv6Address(value)
            return IoCType.IPV6
        except ipaddress.AddressValueError:
            pass

        # CVE
        if re.match(r"^CVE-\d{4}-\d{4,}$", value, re.IGNORECASE):
            return IoCType.CVE

        # Domain (fallback)
        if re.match(r"^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}$", value):
            return IoCType.DOMAIN

        return None

    @staticmethod
    def is_private_ip(ip: str) -> bool:
        """Check if an IP address is private/reserved."""
        try:
            addr = ipaddress.ip_address(ip)
            return addr.is_private or addr.is_reserved or addr.is_loopback
        except ValueError:
            return False

    @staticmethod
    def extract_iocs_from_text(text: str) -> list[dict]:
        """Extract all IoCs from a block of text (e.g., threat report, email)."""
        iocs = []

        # IPv4
        for match in re.finditer(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", text):
            value = match.group()
            if IoCNormalizer.normalize_ipv4(value) and not IoCNormalizer.is_private_ip(value):
                iocs.append({"type": IoCType.IPV4, "value": value})

        # URLs
        for match in re.finditer(r"hxxps?://[^\s<>\"']+|https?://[^\s<>\"']+", text):
            value = IoCNormalizer.refang(match.group())
            if IoCNormalizer.normalize_url(value):
                iocs.append({"type": IoCType.URL, "value": value})

        # Domains (from URLs)
        for match in re.finditer(r"\b[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?\[?\.\]?[a-zA-Z]{2,}\b", text):
            value = IoCNormalizer.refang(match.group())
            if IoCNormalizer.normalize_domain(value):
                iocs.append({"type": IoCType.DOMAIN, "value": value.lower()})

        # Hashes
        for match in re.finditer(r"\b[a-fA-F0-9]{64}\b", text):
            iocs.append({"type": IoCType.SHA256, "value": match.group().lower()})
        for match in re.finditer(r"\b[a-fA-F0-9]{40}\b", text):
            iocs.append({"type": IoCType.SHA1, "value": match.group().lower()})
        for match in re.finditer(r"\b[a-fA-F0-9]{32}\b", text):
            iocs.append({"type": IoCType.MD5, "value": match.group().lower()})

        # Emails
        for match in re.finditer(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b", text):
            iocs.append({"type": IoCType.EMAIL, "value": match.group().lower()})

        # CVEs
        for match in re.finditer(r"\bCVE-\d{4}-\d{4,}\b", text, re.IGNORECASE):
            iocs.append({"type": IoCType.CVE, "value": match.group().upper()})

        # Deduplicate
        seen = set()
        unique_iocs = []
        for ioc in iocs:
            key = (ioc["type"], ioc["value"])
            if key not in seen:
                seen.add(key)
                unique_iocs.append(ioc)

        return unique_iocs
