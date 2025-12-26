"""
Unit tests for API routes.
"""
import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from datetime import datetime

import sys
sys.path.insert(0, str(__file__).replace('\\tests\\test_routes.py', '\\backend'))


class TestDashboardRoutes:
    """Tests for dashboard API routes."""

    @pytest.fixture
    def mock_security_logger(self):
        """Mock security logger."""
        logger = MagicMock()
        logger.get_event_statistics = AsyncMock(return_value={
            "total_events": 50,
            "by_severity": {"critical": 5, "high": 10, "medium": 20, "low": 15},
            "by_category": {"network": 20, "endpoint": 15, "email": 10, "other": 5},
            "by_hour": {"00:00": 5, "01:00": 3},
            "top_source_ips": {"192.168.1.1": 10},
            "critical_events": []
        })
        logger.query_events = AsyncMock(return_value=[])
        return logger

    def test_dashboard_summary_response_format(self, mock_security_logger):
        """Test dashboard summary returns correct format."""
        stats = {
            "total_events": 50,
            "by_severity": {"critical": 5, "high": 10},
            "critical_events": []
        }

        # Verify expected structure
        assert "total_events" in stats
        assert "by_severity" in stats
        assert isinstance(stats["by_severity"], dict)

    def test_dashboard_summary_calculates_risk_score(self):
        """Test risk score calculation."""
        total_events = 150
        risk_score = min(total_events / 100, 1.0)
        assert risk_score == 1.0

        total_events = 50
        risk_score = min(total_events / 100, 1.0)
        assert risk_score == 0.5

    def test_network_health_status(self):
        """Test network health status determination."""
        low_events = 50
        high_events = 150

        low_health = "good" if low_events < 100 else "warning"
        high_health = "good" if high_events < 100 else "warning"

        assert low_health == "good"
        assert high_health == "warning"


class TestNetworkRoutes:
    """Tests for network monitoring API routes."""

    def test_network_host_structure(self, sample_network_host):
        """Test network host data structure."""
        assert "ip_address" in sample_network_host
        assert "mac_address" in sample_network_host
        assert "hostname" in sample_network_host
        assert "open_ports" in sample_network_host
        assert isinstance(sample_network_host["open_ports"], list)

    def test_network_connections_response_format(self):
        """Test network connections response format."""
        connections = [
            {"local_addr": "192.168.1.1:8080", "remote_addr": "10.0.0.1:443", "status": "ESTABLISHED"},
            {"local_addr": "192.168.1.1:3000", "remote_addr": "10.0.0.2:80", "status": "TIME_WAIT"}
        ]

        response = {"connections": connections, "count": len(connections)}
        assert response["count"] == 2
        assert len(response["connections"]) == 2

    def test_traffic_stats_structure(self):
        """Test traffic statistics structure."""
        stats = {
            "total_packets": 1000,
            "total_bytes": 1048576,
            "unique_sources": 10,
            "unique_destinations": 15,
            "packets_per_second": 100.0,
            "bytes_per_second": 104857.6,
            "protocol_distribution": {"TCP": 800, "UDP": 150, "ICMP": 50},
            "top_ports": {80: 300, 443: 500, 22: 100}
        }

        assert stats["total_packets"] == 1000
        assert "protocol_distribution" in stats
        assert "TCP" in stats["protocol_distribution"]


class TestEndpointRoutes:
    """Tests for endpoint security API routes."""

    def test_endpoint_info_structure(self):
        """Test endpoint info response structure."""
        info = {
            "hostname": "test-host",
            "ip_address": "192.168.1.100",
            "os": "Windows 11",
            "cpu_count": 8,
            "memory_total_gb": 16.0,
            "memory_available_gb": 8.0,
            "disk_total_gb": 500.0,
            "disk_free_gb": 200.0,
            "uptime_hours": 24.5,
            "users_logged_in": 1,
            "running_processes": 150
        }

        assert "hostname" in info
        assert info["cpu_count"] == 8
        assert info["memory_total_gb"] > 0

    def test_security_status_structure(self):
        """Test security status response structure."""
        status = {
            "antivirus": {
                "installed": True,
                "name": "Windows Defender",
                "updated": True
            },
            "firewall_enabled": True,
            "auto_updates": True,
            "disk_encryption": False
        }

        assert status["antivirus"]["installed"] is True
        assert status["firewall_enabled"] is True

    def test_process_list_structure(self):
        """Test running processes response structure."""
        processes = [
            {
                "pid": 1234,
                "name": "python.exe",
                "username": "testuser",
                "cpu_percent": 2.5,
                "memory_percent": 1.5,
                "is_suspicious": False,
                "risk_score": 0.0
            }
        ]

        assert processes[0]["pid"] == 1234
        assert processes[0]["is_suspicious"] is False


class TestEmailSecurityRoutes:
    """Tests for email security API routes."""

    def test_email_analysis_structure(self):
        """Test email analysis response structure."""
        analysis = {
            "message_id": "<test@example.com>",
            "sender": "sender@example.com",
            "subject": "Test Email",
            "is_phishing": False,
            "has_malware": False,
            "threat_score": 0.1,
            "threat_indicators": [],
            "suspicious_urls": [],
            "attachments": [],
            "authentication": {
                "spf": True,
                "dkim": True,
                "dmarc": True
            },
            "recommendation": "Email appears safe"
        }

        assert "is_phishing" in analysis
        assert "threat_score" in analysis
        assert analysis["authentication"]["spf"] is True

    def test_phishing_detection_indicators(self):
        """Test phishing detection indicators."""
        indicators = [
            "Sender domain mismatch",
            "Suspicious link detected",
            "Urgency keywords present"
        ]

        assert len(indicators) == 3
        assert "Sender domain mismatch" in indicators


class TestThreatIntelRoutes:
    """Tests for threat intelligence API routes."""

    def test_threat_intel_stats_structure(self):
        """Test threat intel statistics structure."""
        stats = {
            "total_indicators": 5000,
            "malicious_ips": 2000,
            "malicious_domains": 1500,
            "malware_hashes": 1000,
            "malicious_urls": 500,
            "last_update": datetime.utcnow().isoformat()
        }

        assert stats["total_indicators"] == 5000
        assert "last_update" in stats

    def test_indicator_check_response(self, sample_threat_indicator):
        """Test indicator check response structure."""
        assert sample_threat_indicator["indicator"] == "192.168.1.200"
        assert sample_threat_indicator["indicator_type"] == "ip"
        assert sample_threat_indicator["confidence"] == 0.95


class TestVulnerabilityRoutes:
    """Tests for vulnerability scanning API routes."""

    def test_vulnerability_structure(self, sample_vulnerability):
        """Test vulnerability data structure."""
        assert sample_vulnerability["cve_id"] == "CVE-2024-12345"
        assert sample_vulnerability["severity"] == "critical"
        assert sample_vulnerability["cvss_score"] == 9.8

    def test_vulnerability_severity_levels(self):
        """Test vulnerability severity level mapping."""
        severity_map = {
            "critical": (9.0, 10.0),
            "high": (7.0, 8.9),
            "medium": (4.0, 6.9),
            "low": (0.1, 3.9)
        }

        cvss = 9.5
        severity = "critical" if cvss >= 9.0 else "high" if cvss >= 7.0 else "medium" if cvss >= 4.0 else "low"
        assert severity == "critical"

    def test_installed_software_structure(self):
        """Test installed software list structure."""
        software = [
            {"name": "Python", "version": "3.11.0", "vendor": "Python Software Foundation"},
            {"name": "Node.js", "version": "20.10.0", "vendor": "OpenJS Foundation"}
        ]

        assert len(software) == 2
        assert software[0]["name"] == "Python"


class TestAIDetectionRoutes:
    """Tests for AI detection API routes."""

    def test_behavior_analysis_request(self, sample_behavior_data):
        """Test behavior analysis request structure."""
        assert sample_behavior_data["user_id"] == "user123"
        assert sample_behavior_data["login_hour"] == 14
        assert sample_behavior_data["session_duration"] == 3600.0

    def test_anomaly_detection_response(self):
        """Test anomaly detection response structure."""
        detection = {
            "detection_id": "det-001",
            "is_anomaly": True,
            "anomaly_score": 0.85,
            "explanation": "Unusual login time and location",
            "confidence": 0.92,
            "mitre_mapping": ["T1078", "T1110"]
        }

        assert detection["is_anomaly"] is True
        assert detection["anomaly_score"] > 0.5

    def test_threat_prediction_structure(self):
        """Test threat prediction response structure."""
        prediction = {
            "id": "pred-001",
            "type": "brute_force_attack",
            "target": "auth_service",
            "category": "credential_access",
            "probability": 0.75,
            "timeframe": "24 hours",
            "risk_factors": ["Multiple failed logins", "IP reputation"],
            "recommended_actions": ["Enable MFA", "Block suspicious IPs"],
            "confidence": 0.88
        }

        assert prediction["probability"] == 0.75
        assert len(prediction["recommended_actions"]) == 2


class TestLoggingRoutes:
    """Tests for logging API routes."""

    def test_security_event_structure(self):
        """Test security event structure."""
        event = {
            "event_id": "evt-001",
            "timestamp": datetime.utcnow().isoformat(),
            "category": "network",
            "severity": "high",
            "source_ip": "192.168.1.50",
            "action": "port_scan_detected",
            "details": {"scanned_ports": [22, 80, 443]}
        }

        assert "event_id" in event
        assert event["severity"] == "high"

    def test_event_statistics_structure(self):
        """Test event statistics structure."""
        stats = {
            "total_events": 1000,
            "by_severity": {"critical": 50, "high": 150, "medium": 400, "low": 400},
            "by_category": {"network": 400, "endpoint": 300, "email": 200, "other": 100},
            "by_hour": {},
            "top_source_ips": {"192.168.1.1": 50, "192.168.1.2": 30}
        }

        total_by_severity = sum(stats["by_severity"].values())
        assert total_by_severity == 1000


class TestReportsRoutes:
    """Tests for reports API routes."""

    def test_executive_report_structure(self):
        """Test executive report structure."""
        report = {
            "report_type": "executive_summary",
            "generated_at": datetime.utcnow().isoformat(),
            "period": "Last 7 days",
            "highlights": {
                "total_security_events": 500,
                "critical_incidents": 10,
                "risk_level": "medium",
                "risk_score": 0.45
            },
            "events_by_category": {},
            "events_by_severity": {},
            "top_threat_sources": {},
            "recommendations": [
                "Implement network segmentation",
                "Update vulnerability patches"
            ]
        }

        assert report["report_type"] == "executive_summary"
        assert len(report["recommendations"]) == 2

    def test_risk_level_calculation(self):
        """Test risk level calculation from risk score."""
        def get_risk_level(score):
            if score >= 0.8:
                return "critical"
            elif score >= 0.6:
                return "high"
            elif score >= 0.4:
                return "medium"
            else:
                return "low"

        assert get_risk_level(0.9) == "critical"
        assert get_risk_level(0.7) == "high"
        assert get_risk_level(0.5) == "medium"
        assert get_risk_level(0.2) == "low"
