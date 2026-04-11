import pytest
from app.services.feeds.normalizer import IoCNormalizer
from app.models.ioc import IoCType


class TestIoCNormalizer:
    def test_normalize_ipv4_valid(self):
        assert IoCNormalizer.normalize(IoCType.IPV4, "192.168.1.1") == "192.168.1.1"
        assert IoCNormalizer.normalize(IoCType.IPV4, " 10.0.0.1 ") == "10.0.0.1"

    def test_normalize_ipv4_invalid(self):
        assert IoCNormalizer.normalize(IoCType.IPV4, "999.999.999.999") is None
        assert IoCNormalizer.normalize(IoCType.IPV4, "not-an-ip") is None

    def test_normalize_domain_valid(self):
        assert IoCNormalizer.normalize(IoCType.DOMAIN, "evil.example.com") == "evil.example.com"
        assert IoCNormalizer.normalize(IoCType.DOMAIN, "EVIL.EXAMPLE.COM") == "evil.example.com"

    def test_normalize_domain_invalid(self):
        assert IoCNormalizer.normalize(IoCType.DOMAIN, "not a domain") is None
        assert IoCNormalizer.normalize(IoCType.DOMAIN, "-bad.com") is None

    def test_normalize_md5(self):
        assert IoCNormalizer.normalize(IoCType.MD5, "D41D8CD98F00B204E9800998ECF8427E") == "d41d8cd98f00b204e9800998ecf8427e"
        assert IoCNormalizer.normalize(IoCType.MD5, "not-a-hash") is None
        assert IoCNormalizer.normalize(IoCType.MD5, "abc") is None

    def test_normalize_sha256(self):
        valid_hash = "a" * 64
        assert IoCNormalizer.normalize(IoCType.SHA256, valid_hash.upper()) == valid_hash
        assert IoCNormalizer.normalize(IoCType.SHA256, "tooshort") is None

    def test_normalize_url(self):
        assert IoCNormalizer.normalize(IoCType.URL, "http://evil.com/payload") == "http://evil.com/payload"
        assert IoCNormalizer.normalize(IoCType.URL, "ftp://files.evil.com") == "ftp://files.evil.com"
        assert IoCNormalizer.normalize(IoCType.URL, "not-a-url") is None

    def test_normalize_email(self):
        assert IoCNormalizer.normalize(IoCType.EMAIL, "BAD@evil.com") == "bad@evil.com"
        assert IoCNormalizer.normalize(IoCType.EMAIL, "not-email") is None

    def test_refang(self):
        assert IoCNormalizer.refang("evil[.]com") == "evil.com"
        assert IoCNormalizer.refang("hxxps://evil[.]com") == "https://evil.com"
        assert IoCNormalizer.refang("user[@]evil[.]com") == "user@evil.com"

    def test_defang(self):
        assert "[.]" in IoCNormalizer.defang(IoCType.DOMAIN, "evil.com")
        assert "hxxp" in IoCNormalizer.defang(IoCType.URL, "http://evil.com")
        assert "[@]" in IoCNormalizer.defang(IoCType.EMAIL, "user@evil.com")

    def test_detect_type(self):
        assert IoCNormalizer.detect_type("192.168.1.1") == IoCType.IPV4
        assert IoCNormalizer.detect_type("d41d8cd98f00b204e9800998ecf8427e") == IoCType.MD5
        assert IoCNormalizer.detect_type("a" * 40) == IoCType.SHA1
        assert IoCNormalizer.detect_type("a" * 64) == IoCType.SHA256
        assert IoCNormalizer.detect_type("http://evil.com") == IoCType.URL
        assert IoCNormalizer.detect_type("bad@evil.com") == IoCType.EMAIL
        assert IoCNormalizer.detect_type("CVE-2024-1234") == IoCType.CVE
        assert IoCNormalizer.detect_type("evil.example.com") == IoCType.DOMAIN

    def test_is_private_ip(self):
        assert IoCNormalizer.is_private_ip("10.0.0.1") is True
        assert IoCNormalizer.is_private_ip("192.168.1.1") is True
        assert IoCNormalizer.is_private_ip("127.0.0.1") is True
        assert IoCNormalizer.is_private_ip("8.8.8.8") is False

    def test_extract_iocs_from_text(self):
        text = """
        The malware connects to 203.0.113.50 and downloads payload from
        hxxps://evil[.]example[.]com/stage2.exe
        Hash: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
        Contact: attacker@evil.com
        Exploits CVE-2024-12345
        """
        iocs = IoCNormalizer.extract_iocs_from_text(text)
        types_found = {ioc["type"] for ioc in iocs}
        assert IoCType.IPV4 in types_found
        assert IoCType.SHA256 in types_found
        assert IoCType.EMAIL in types_found
        assert IoCType.CVE in types_found
