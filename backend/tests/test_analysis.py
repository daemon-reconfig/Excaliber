import pytest
from app.tasks.analysis import (
    calculate_entropy,
    extract_strings,
    calculate_threat_score,
    extract_iocs_from_analysis,
    perform_static_analysis,
)


class TestStaticAnalysis:
    def test_calculate_entropy_random(self):
        import os
        random_data = os.urandom(1024)
        entropy = calculate_entropy(random_data)
        assert 7.0 < entropy <= 8.0  # Random data has high entropy

    def test_calculate_entropy_uniform(self):
        uniform_data = b"\x00" * 1024
        entropy = calculate_entropy(uniform_data)
        assert entropy == 0.0  # All same bytes = zero entropy

    def test_calculate_entropy_empty(self):
        assert calculate_entropy(b"") == 0.0

    def test_extract_strings(self):
        content = b"Hello World\x00http://evil.com/payload\x00192.168.1.1\x00" + b"\x00" * 50 + b"admin@evil.com\x00"
        result = extract_strings(content, min_length=5)
        assert result["total_count"] > 0
        assert any("evil.com" in u for u in result["urls"])
        assert any("192.168" in ip for ip in result["ips"])

    def test_pe_detection(self):
        # Minimal MZ header
        pe_content = b"MZ" + b"\x00" * 100
        result = perform_static_analysis(pe_content, "test.exe")
        assert result["file_type"] == "PE"

    def test_elf_detection(self):
        elf_content = b"\x7fELF" + b"\x00" * 100
        result = perform_static_analysis(elf_content, "test.bin")
        assert result["file_type"] == "ELF"

    def test_pdf_detection(self):
        pdf_content = b"%PDF-1.5" + b"\x00" * 100
        result = perform_static_analysis(pdf_content, "test.pdf")
        assert result["file_type"] == "PDF"

    def test_unknown_file_type(self):
        content = b"\x00\x01\x02\x03" + b"\x00" * 100
        result = perform_static_analysis(content, "test.dat")
        assert result["file_type"] == "unknown"


class TestThreatScoring:
    def test_clean_file_low_score(self):
        static = {"entropy": 4.0, "pe_info": {}, "suspicious_indicators": []}
        dynamic = {"network": {}, "files": {}, "registry": {}, "processes": {}}
        score = calculate_threat_score(static, dynamic, [])
        assert score < 20

    def test_yara_matches_increase_score(self):
        static = {"entropy": 5.0, "pe_info": {}, "suspicious_indicators": []}
        dynamic = {"network": {}, "files": {}, "registry": {}, "processes": {}}
        score = calculate_threat_score(static, dynamic, ["Ransomware_Indicators", "Process_Injection"])
        assert score >= 30

    def test_suspicious_indicators_increase_score(self):
        static = {
            "entropy": 5.0,
            "pe_info": {},
            "suspicious_indicators": [
                {"indicator": "CreateRemoteThread", "context": ""},
                {"indicator": "VirtualAlloc", "context": ""},
                {"indicator": "WriteProcessMemory", "context": ""},
            ],
        }
        dynamic = {"network": {}, "files": {}, "registry": {}, "processes": {}}
        score = calculate_threat_score(static, dynamic, [])
        assert score >= 15

    def test_network_activity_increases_score(self):
        static = {"entropy": 5.0, "pe_info": {}, "suspicious_indicators": []}
        dynamic = {
            "network": {"dns_queries": ["evil.com"], "http_requests": ["http://evil.com"], "tcp_connections": [{"ip": "1.2.3.4"}]},
            "files": {},
            "registry": {},
            "processes": {},
        }
        score = calculate_threat_score(static, dynamic, [])
        assert score >= 15

    def test_process_injection_high_score(self):
        static = {"entropy": 7.6, "pe_info": {"possibly_packed": True}, "suspicious_indicators": [
            {"indicator": "VirtualAlloc", "context": ""},
            {"indicator": "WriteProcessMemory", "context": ""},
        ]}
        dynamic = {
            "network": {"dns_queries": ["c2.evil.com"], "http_requests": [], "tcp_connections": []},
            "files": {"created": ["/tmp/payload.dll"]},
            "registry": {"created": ["HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"]},
            "processes": {"injected": ["explorer.exe"], "created": [], "terminated": []},
        }
        score = calculate_threat_score(static, dynamic, ["Process_Injection"])
        assert score >= 70


class TestIoCExtraction:
    def test_extract_ips_from_static(self):
        static = {"strings": {"ips": ["203.0.113.50", "8.8.8.8", "10.0.0.1"], "urls": [], "emails": []}}
        dynamic = {"network": {}, "mutexes": []}
        iocs = extract_iocs_from_analysis(static, dynamic)
        ip_values = [i["value"] for i in iocs if i["type"].value == "ipv4"]
        assert "203.0.113.50" in ip_values
        assert "8.8.8.8" in ip_values
        assert "10.0.0.1" not in ip_values  # Private IP filtered

    def test_extract_urls(self):
        static = {"strings": {"ips": [], "urls": ["http://evil.com/payload.exe"], "emails": []}}
        dynamic = {"network": {}, "mutexes": []}
        iocs = extract_iocs_from_analysis(static, dynamic)
        url_values = [i["value"] for i in iocs if i["type"].value == "url"]
        assert "http://evil.com/payload.exe" in url_values

    def test_extract_dns_from_dynamic(self):
        static = {"strings": {"ips": [], "urls": [], "emails": []}}
        dynamic = {"network": {"dns_queries": ["c2.evil.com", "update.evil.com"], "tcp_connections": []}, "mutexes": []}
        iocs = extract_iocs_from_analysis(static, dynamic)
        domains = [i["value"] for i in iocs if i["type"].value == "domain"]
        assert "c2.evil.com" in domains
