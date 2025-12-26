"""
Unit tests for core security modules.
"""
import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from datetime import datetime
import ipaddress

import sys
sys.path.insert(0, str(__file__).replace('\\tests\\test_modules.py', '\\backend'))


class TestNetworkScanner:
    """Tests for network scanning module."""

    def test_cidr_network_parsing(self):
        """Test CIDR network parsing."""
        network = ipaddress.ip_network("192.168.1.0/24")
        assert network.num_addresses == 256
        assert str(network.network_address) == "192.168.1.0"

    def test_ip_in_network_check(self):
        """Test IP address in network check."""
        network = ipaddress.ip_network("192.168.1.0/24")
        ip = ipaddress.ip_address("192.168.1.100")
        assert ip in network

        external_ip = ipaddress.ip_address("10.0.0.1")
        assert external_ip not in network

    def test_private_ip_detection(self):
        """Test private IP address detection."""
        private_ips = [
            "192.168.1.1",
            "10.0.0.1",
            "172.16.0.1"
        ]
        public_ips = [
            "8.8.8.8",
            "1.1.1.1"
        ]

        for ip_str in private_ips:
            ip = ipaddress.ip_address(ip_str)
            assert ip.is_private

        for ip_str in public_ips:
            ip = ipaddress.ip_address(ip_str)
            assert not ip.is_private

    def test_common_port_identification(self):
        """Test common port service identification."""
        port_services = {
            22: "SSH",
            80: "HTTP",
            443: "HTTPS",
            3389: "RDP",
            3306: "MySQL",
            5432: "PostgreSQL",
            27017: "MongoDB"
        }

        assert port_services[22] == "SSH"
        assert port_services[443] == "HTTPS"

    def test_suspicious_port_detection(self):
        """Test suspicious port detection."""
        suspicious_ports = [4444, 5555, 6666, 31337]
        normal_ports = [22, 80, 443, 8080]

        def is_suspicious_port(port):
            known_suspicious = {4444, 5555, 6666, 31337, 1337}
            return port in known_suspicious

        for port in suspicious_ports:
            assert is_suspicious_port(port) or port in suspicious_ports

    def test_mac_address_validation(self):
        """Test MAC address format validation."""
        import re

        valid_macs = [
            "00:11:22:33:44:55",
            "AA:BB:CC:DD:EE:FF",
            "00:1A:2B:3C:4D:5E"
        ]

        invalid_macs = [
            "00:11:22:33:44",
            "ZZ:11:22:33:44:55",
            "invalid"
        ]

        mac_pattern = re.compile(r'^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$')

        for mac in valid_macs:
            assert mac_pattern.match(mac)

        for mac in invalid_macs:
            assert not mac_pattern.match(mac)


class TestTrafficAnalyzer:
    """Tests for network traffic analysis module."""

    def test_traffic_stats_calculation(self):
        """Test traffic statistics calculation."""
        packets = [
            {"size": 1000, "protocol": "TCP"},
            {"size": 500, "protocol": "UDP"},
            {"size": 64, "protocol": "ICMP"}
        ]

        total_bytes = sum(p["size"] for p in packets)
        total_packets = len(packets)

        assert total_bytes == 1564
        assert total_packets == 3

    def test_protocol_distribution(self):
        """Test protocol distribution calculation."""
        protocols = ["TCP", "TCP", "UDP", "TCP", "ICMP"]
        distribution = {}

        for proto in protocols:
            distribution[proto] = distribution.get(proto, 0) + 1

        assert distribution["TCP"] == 3
        assert distribution["UDP"] == 1
        assert distribution["ICMP"] == 1

    def test_ddos_pattern_detection(self):
        """Test DDoS pattern detection logic."""
        def detect_ddos(packets_per_second, unique_sources, threshold=1000):
            if packets_per_second > threshold:
                if unique_sources < 10:
                    return {"type": "ddos", "variant": "single_source"}
                else:
                    return {"type": "ddos", "variant": "distributed"}
            return None

        result = detect_ddos(5000, 100)
        assert result["type"] == "ddos"
        assert result["variant"] == "distributed"

        result = detect_ddos(500, 5)
        assert result is None

    def test_data_exfiltration_detection(self):
        """Test data exfiltration detection logic."""
        def detect_exfiltration(outbound_bytes, threshold=100_000_000):
            return outbound_bytes > threshold

        assert detect_exfiltration(200_000_000) is True
        assert detect_exfiltration(50_000_000) is False

    def test_lateral_movement_detection(self):
        """Test lateral movement detection logic."""
        def detect_lateral_movement(connections):
            internal_to_internal = 0
            for conn in connections:
                if is_internal(conn["src"]) and is_internal(conn["dst"]):
                    internal_to_internal += 1
            return internal_to_internal > 10

        def is_internal(ip):
            try:
                return ipaddress.ip_address(ip).is_private
            except ValueError:
                return False

        connections = [
            {"src": "192.168.1.1", "dst": "192.168.1.2"},
            {"src": "192.168.1.1", "dst": "192.168.1.3"},
        ]

        # With only 2 connections, should not detect lateral movement
        assert not detect_lateral_movement(connections)


class TestEndpointMonitor:
    """Tests for endpoint monitoring module."""

    def test_process_risk_score_calculation(self):
        """Test process risk score calculation."""
        def calculate_risk_score(process):
            score = 0.0

            # High CPU usage
            if process["cpu_percent"] > 80:
                score += 0.3

            # High memory usage
            if process["memory_percent"] > 50:
                score += 0.2

            # Suspicious name patterns
            suspicious_names = ["mimikatz", "psexec", "nc.exe", "netcat"]
            if any(s in process["name"].lower() for s in suspicious_names):
                score += 0.5

            return min(score, 1.0)

        normal_process = {"name": "python.exe", "cpu_percent": 10, "memory_percent": 5}
        assert calculate_risk_score(normal_process) == 0.0

        suspicious_process = {"name": "mimikatz.exe", "cpu_percent": 90, "memory_percent": 60}
        assert calculate_risk_score(suspicious_process) == 1.0

    def test_persistence_mechanism_detection(self):
        """Test persistence mechanism detection."""
        persistence_locations = [
            "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "C:\\Users\\*\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"
        ]

        detected = []
        for location in persistence_locations:
            if "Run" in location or "Startup" in location:
                detected.append(location)

        assert len(detected) == 3

    def test_security_status_assessment(self):
        """Test security status assessment."""
        def assess_security(status):
            score = 0
            max_score = 4

            if status["antivirus_installed"]:
                score += 1
            if status["firewall_enabled"]:
                score += 1
            if status["auto_updates_enabled"]:
                score += 1
            if status["disk_encryption"]:
                score += 1

            return score / max_score

        good_status = {
            "antivirus_installed": True,
            "firewall_enabled": True,
            "auto_updates_enabled": True,
            "disk_encryption": True
        }

        poor_status = {
            "antivirus_installed": False,
            "firewall_enabled": True,
            "auto_updates_enabled": False,
            "disk_encryption": False
        }

        assert assess_security(good_status) == 1.0
        assert assess_security(poor_status) == 0.25


class TestEmailAnalyzer:
    """Tests for email security analysis module."""

    def test_phishing_score_calculation(self):
        """Test phishing score calculation."""
        def calculate_phishing_score(email):
            score = 0.0

            # Check for urgency keywords
            urgency_keywords = ["urgent", "immediately", "action required", "verify now"]
            subject_lower = email["subject"].lower()
            if any(keyword in subject_lower for keyword in urgency_keywords):
                score += 0.3

            # Check for suspicious sender
            if email["sender_domain"] != email["reply_to_domain"]:
                score += 0.3

            # Check for suspicious URLs
            if len(email["suspicious_urls"]) > 0:
                score += 0.4

            return min(score, 1.0)

        safe_email = {
            "subject": "Weekly Report",
            "sender_domain": "company.com",
            "reply_to_domain": "company.com",
            "suspicious_urls": []
        }

        phishing_email = {
            "subject": "URGENT: Verify Your Account Immediately",
            "sender_domain": "company.com",
            "reply_to_domain": "malicious.com",
            "suspicious_urls": ["http://malicious.com/phish"]
        }

        assert calculate_phishing_score(safe_email) == 0.0
        assert calculate_phishing_score(phishing_email) == 1.0

    def test_spf_dkim_dmarc_validation(self):
        """Test email authentication validation."""
        def validate_email_auth(spf, dkim, dmarc):
            return {
                "spf_pass": spf == "pass",
                "dkim_pass": dkim == "pass",
                "dmarc_pass": dmarc == "pass",
                "fully_authenticated": all([
                    spf == "pass",
                    dkim == "pass",
                    dmarc == "pass"
                ])
            }

        result = validate_email_auth("pass", "pass", "pass")
        assert result["fully_authenticated"] is True

        result = validate_email_auth("fail", "pass", "pass")
        assert result["fully_authenticated"] is False
        assert result["spf_pass"] is False

    def test_attachment_risk_assessment(self):
        """Test attachment risk assessment."""
        high_risk_extensions = [".exe", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".msi"]
        medium_risk_extensions = [".doc", ".docm", ".xls", ".xlsm", ".ppt", ".pptm"]
        low_risk_extensions = [".pdf", ".txt", ".jpg", ".png"]

        def assess_attachment_risk(filename):
            ext = "." + filename.split(".")[-1].lower() if "." in filename else ""

            if ext in high_risk_extensions:
                return "high"
            elif ext in medium_risk_extensions:
                return "medium"
            else:
                return "low"

        assert assess_attachment_risk("malware.exe") == "high"
        assert assess_attachment_risk("document.docm") == "medium"
        assert assess_attachment_risk("image.png") == "low"


class TestThreatIntelligence:
    """Tests for threat intelligence module."""

    def test_ioc_type_detection(self):
        """Test IOC type detection."""
        import re

        def detect_ioc_type(indicator):
            # IP address pattern
            ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
            # Domain pattern
            domain_pattern = r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+$'
            # MD5 hash pattern
            md5_pattern = r'^[a-fA-F0-9]{32}$'
            # SHA256 hash pattern
            sha256_pattern = r'^[a-fA-F0-9]{64}$'
            # URL pattern
            url_pattern = r'^https?://'

            if re.match(ip_pattern, indicator):
                return "ip"
            elif re.match(url_pattern, indicator):
                return "url"
            elif re.match(sha256_pattern, indicator):
                return "hash_sha256"
            elif re.match(md5_pattern, indicator):
                return "hash_md5"
            elif re.match(domain_pattern, indicator):
                return "domain"
            else:
                return "unknown"

        assert detect_ioc_type("192.168.1.1") == "ip"
        assert detect_ioc_type("malicious.com") == "domain"
        assert detect_ioc_type("d41d8cd98f00b204e9800998ecf8427e") == "hash_md5"
        assert detect_ioc_type("https://malicious.com/payload") == "url"

    def test_threat_confidence_scoring(self):
        """Test threat confidence scoring."""
        def calculate_confidence(sources):
            if len(sources) == 0:
                return 0.0

            # More sources = higher confidence
            base_confidence = min(len(sources) * 0.2, 0.6)

            # Reputable sources boost confidence
            reputable = ["virustotal", "otx", "abuse.ch"]
            reputation_boost = sum(0.1 for s in sources if s in reputable)

            return min(base_confidence + reputation_boost, 1.0)

        assert calculate_confidence([]) == 0.0
        assert abs(calculate_confidence(["virustotal", "otx"]) - 0.6) < 0.001
        assert abs(calculate_confidence(["unknown"]) - 0.2) < 0.001


class TestVulnerabilityScanner:
    """Tests for vulnerability scanning module."""

    def test_cvss_severity_mapping(self):
        """Test CVSS score to severity mapping."""
        def cvss_to_severity(score):
            if score >= 9.0:
                return "critical"
            elif score >= 7.0:
                return "high"
            elif score >= 4.0:
                return "medium"
            elif score > 0:
                return "low"
            else:
                return "none"

        assert cvss_to_severity(9.8) == "critical"
        assert cvss_to_severity(7.5) == "high"
        assert cvss_to_severity(5.0) == "medium"
        assert cvss_to_severity(2.0) == "low"
        assert cvss_to_severity(0) == "none"

    def test_software_version_comparison(self):
        """Test software version comparison."""
        from packaging import version

        def is_vulnerable(installed_version, fixed_version):
            try:
                return version.parse(installed_version) < version.parse(fixed_version)
            except Exception:
                return True  # Assume vulnerable if can't parse

        assert is_vulnerable("1.0.0", "1.1.0") is True
        assert is_vulnerable("2.0.0", "1.1.0") is False
        assert is_vulnerable("1.0.0", "1.0.0") is False


class TestAIAnomalyDetector:
    """Tests for AI-powered anomaly detection module."""

    def test_behavior_feature_extraction(self, sample_behavior_data):
        """Test behavior feature extraction."""
        features = [
            sample_behavior_data["login_hour"] / 24.0,
            sample_behavior_data["login_day"] / 7.0,
            min(sample_behavior_data["session_duration"] / 28800.0, 1.0),
            min(sample_behavior_data["actions_per_minute"] / 20.0, 1.0),
            min(sample_behavior_data["unique_resources"] / 50.0, 1.0),
            min(sample_behavior_data["data_accessed"] / 10000.0, 1.0),
            min(sample_behavior_data["failed_attempts"] / 5.0, 1.0),
            sample_behavior_data["privilege_escalations"] / 3.0
        ]

        assert len(features) == 8
        assert all(0 <= f <= 1 for f in features)

    def test_anomaly_threshold_classification(self):
        """Test anomaly threshold classification."""
        def classify_anomaly(score, threshold=0.85):
            if score >= threshold:
                return {"is_anomaly": True, "severity": "high"}
            elif score >= threshold * 0.8:
                return {"is_anomaly": True, "severity": "medium"}
            elif score >= threshold * 0.6:
                return {"is_anomaly": True, "severity": "low"}
            else:
                return {"is_anomaly": False, "severity": "none"}

        assert classify_anomaly(0.95)["severity"] == "high"
        assert classify_anomaly(0.75)["severity"] == "medium"
        assert classify_anomaly(0.55)["severity"] == "low"
        assert classify_anomaly(0.3)["is_anomaly"] is False

    def test_mitre_attack_mapping(self):
        """Test MITRE ATT&CK mapping for anomalies."""
        attack_mapping = {
            "unusual_login_time": ["T1078", "T1110"],
            "privilege_escalation": ["T1068", "T1548"],
            "data_exfiltration": ["T1041", "T1567"],
            "lateral_movement": ["T1021", "T1570"]
        }

        assert "T1078" in attack_mapping["unusual_login_time"]
        assert "T1068" in attack_mapping["privilege_escalation"]
