#!/usr/bin/env python3
"""
Database population script for CyberDefender Nepal.
Populates the database with realistic cybersecurity sample data.
"""

import asyncio
import sys
import random
from pathlib import Path
from datetime import datetime, timedelta

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from sqlalchemy import select
import bcrypt
from loguru import logger

from config.settings import get_settings
from database.connection import engine, async_session_maker, init_db
from database.models import (
    User, UserRole, NetworkDevice, NetworkTraffic, Endpoint,
    MalwareDetection, EmailThreat, Vulnerability, ThreatIndicator,
    Alert, Incident, AnomalyDetection, AuditLog, SystemConfig,
    SeverityLevel, AlertStatus
)

settings = get_settings()


def hash_password(password: str) -> str:
    """Hash a password using bcrypt."""
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')


def random_date(start_days_ago: int = 30, end_days_ago: int = 0) -> datetime:
    """Generate a random datetime within a range."""
    start = datetime.utcnow() - timedelta(days=start_days_ago)
    end = datetime.utcnow() - timedelta(days=end_days_ago)
    delta = end - start
    random_seconds = random.randint(0, int(delta.total_seconds()))
    return start + timedelta(seconds=random_seconds)


# Sample data for realistic population
NEPAL_GOV_DEPARTMENTS = [
    "Ministry of Home Affairs",
    "Ministry of Finance",
    "Ministry of Defense",
    "Ministry of Foreign Affairs",
    "National Investigation Department",
    "Nepal Police Headquarters",
    "Immigration Department",
    "Revenue Department",
    "Central Bureau of Investigation",
    "National ID Management Center"
]

NEPALI_NAMES = [
    ("Ram Bahadur Thapa", "ram.thapa"),
    ("Sita Sharma", "sita.sharma"),
    ("Krishna Prasad Adhikari", "krishna.adhikari"),
    ("Gita Devi Karki", "gita.karki"),
    ("Binod Kumar Rai", "binod.rai"),
    ("Sarita Gurung", "sarita.gurung"),
    ("Prakash Shrestha", "prakash.shrestha"),
    ("Mina Tamang", "mina.tamang"),
    ("Sunil Bhandari", "sunil.bhandari"),
    ("Anita Poudel", "anita.poudel")
]

DEVICE_TYPES = ["workstation", "server", "router", "switch", "firewall", "iot", "printer"]
OS_INFO = [
    "Windows 10 Enterprise", "Windows 11 Enterprise", "Windows Server 2019",
    "Windows Server 2022", "Ubuntu 22.04 LTS", "Red Hat Enterprise 8",
    "CentOS 7", "Cisco IOS 15.1", "Juniper Junos 21.4"
]

MALWARE_NAMES = [
    ("Emotet", "trojan"), ("WannaCry", "ransomware"), ("TrickBot", "trojan"),
    ("Ryuk", "ransomware"), ("Dridex", "trojan"), ("Agent Tesla", "spyware"),
    ("FormBook", "infostealer"), ("NanoCore", "rat"), ("LokiBot", "infostealer"),
    ("Remcos", "rat"), ("AsyncRAT", "rat"), ("RedLine", "infostealer")
]

CVE_DATA = [
    ("CVE-2024-21762", "Fortinet FortiOS Out-of-Bounds Write", 9.8, "FortiOS", "7.4.2"),
    ("CVE-2024-1709", "ConnectWise ScreenConnect Authentication Bypass", 10.0, "ScreenConnect", "23.9.7"),
    ("CVE-2024-3400", "Palo Alto PAN-OS Command Injection", 10.0, "PAN-OS", "11.1.2"),
    ("CVE-2024-27198", "JetBrains TeamCity Authentication Bypass", 9.8, "TeamCity", "2023.11.4"),
    ("CVE-2023-46805", "Ivanti Connect Secure Authentication Bypass", 8.2, "Connect Secure", "22.4R2.2"),
    ("CVE-2024-0012", "Palo Alto PAN-OS Authentication Bypass", 9.8, "PAN-OS", "10.2.4"),
    ("CVE-2023-4966", "Citrix Bleed - NetScaler ADC Buffer Overflow", 9.4, "NetScaler ADC", "14.1"),
    ("CVE-2024-20353", "Cisco ASA and FTD Web Services DoS", 8.6, "Cisco ASA", "9.16.4"),
    ("CVE-2023-22515", "Atlassian Confluence Privilege Escalation", 10.0, "Confluence", "8.5.1"),
    ("CVE-2024-23897", "Jenkins Arbitrary File Read", 9.8, "Jenkins", "2.441")
]

PHISHING_SUBJECTS = [
    "Urgent: Your account has been compromised",
    "Action Required: Verify your credentials",
    "Important Security Update - Password Reset",
    "Invoice #INV-2024-8847 attached",
    "Your package delivery notification",
    "IT Department: System Maintenance Required",
    "HR Notice: Updated Employee Benefits",
    "Salary Revision - Confidential",
    "Nepal Government: Tax Refund Notification",
    "Bank of Nepal: Verify Your Account"
]

THREAT_DOMAINS = [
    "malware-download.xyz", "phishing-site.ru", "c2-server.cn",
    "data-exfil.io", "ransomware-payment.onion", "credential-harvest.tk",
    "malicious-redirect.ga", "fake-bank-nepal.com", "gov-np-fake.xyz"
]

THREAT_IPS = [
    "185.220.101.45", "91.219.236.15", "45.155.205.233",
    "193.142.146.35", "185.234.219.47", "91.92.109.87",
    "45.61.136.47", "194.26.29.113", "185.215.113.66"
]


async def create_sample_users(session):
    """Create sample analyst and viewer users."""
    logger.info("Creating sample users...")

    users = []
    for i, (full_name, username) in enumerate(NEPALI_NAMES):
        # Check if user exists
        result = await session.execute(select(User).where(User.username == username))
        if result.scalar_one_or_none():
            continue

        role = UserRole.ANALYST if i < 5 else UserRole.VIEWER
        user = User(
            username=username,
            email=f"{username}@cyberdefender.gov.np",
            hashed_password=hash_password("User@123"),
            full_name=full_name,
            role=role,
            department=random.choice(NEPAL_GOV_DEPARTMENTS),
            is_active=True,
            created_at=random_date(90, 30),
            last_login=random_date(7, 0) if random.random() > 0.3 else None
        )
        session.add(user)
        users.append(user)

    await session.commit()
    logger.info(f"Created {len(users)} sample users")
    return users


async def create_network_devices(session):
    """Create sample network devices."""
    logger.info("Creating network devices...")

    # Get all existing IPs first
    result = await session.execute(select(NetworkDevice.ip_address))
    existing_ips = {row[0] for row in result.fetchall()}

    devices = []
    used_ips = set(existing_ips)

    device_counter = 0
    attempts = 0
    while device_counter < 50 and attempts < 200:
        attempts += 1
        base_ips = ["192.168.1", "192.168.2", "10.0.1", "10.0.2", "172.16.1"]
        base = random.choice(base_ips)
        ip = f"{base}.{random.randint(1, 254)}"

        # Skip if IP already used
        if ip in used_ips:
            continue

        used_ips.add(ip)
        device_type = random.choice(DEVICE_TYPES)
        hostname_prefix = {"workstation": "WS", "server": "SRV", "router": "RTR",
                         "switch": "SW", "firewall": "FW", "iot": "IOT", "printer": "PRN"}

        device = NetworkDevice(
            ip_address=ip,
            mac_address=":".join([f"{random.randint(0, 255):02x}" for _ in range(6)]),
            hostname=f"{hostname_prefix.get(device_type, 'DEV')}-{random.randint(100, 999)}",
            device_type=device_type,
            os_info=random.choice(OS_INFO) if device_type in ["workstation", "server"] else None,
            location=random.choice(NEPAL_GOV_DEPARTMENTS),
            is_monitored=True,
            first_seen=random_date(60, 30),
            last_seen=random_date(2, 0),
            status=random.choices(["active", "inactive", "suspicious"], weights=[85, 10, 5])[0]
        )
        session.add(device)
        devices.append(device)
        device_counter += 1

    await session.commit()
    logger.info(f"Created {len(devices)} network devices")
    return devices


async def create_network_traffic(session, devices):
    """Create sample network traffic logs."""
    logger.info("Creating network traffic logs...")

    protocols = ["TCP", "UDP", "ICMP", "HTTP", "HTTPS", "DNS", "SSH", "RDP"]
    common_ports = [80, 443, 22, 3389, 53, 21, 25, 445, 139, 8080, 8443]
    suspicious_ports = [4444, 5555, 6666, 6667, 31337, 12345]

    traffic_logs = []
    for _ in range(500):
        device = random.choice(devices) if devices else None
        is_suspicious = random.random() < 0.1

        traffic = NetworkTraffic(
            device_id=device.id if device else None,
            source_ip=f"192.168.{random.randint(1, 5)}.{random.randint(1, 254)}",
            destination_ip=f"{random.randint(1, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}" if random.random() > 0.3 else f"192.168.{random.randint(1, 5)}.{random.randint(1, 254)}",
            source_port=random.randint(1024, 65535),
            destination_port=random.choice(suspicious_ports) if is_suspicious else random.choice(common_ports),
            protocol=random.choice(protocols),
            bytes_sent=random.randint(100, 1000000),
            bytes_received=random.randint(100, 1000000),
            packet_count=random.randint(1, 10000),
            timestamp=random_date(7, 0),
            is_suspicious=is_suspicious,
            threat_score=random.uniform(0.7, 1.0) if is_suspicious else random.uniform(0, 0.3)
        )
        session.add(traffic)
        traffic_logs.append(traffic)

    await session.commit()
    logger.info(f"Created {len(traffic_logs)} network traffic logs")
    return traffic_logs


async def create_endpoints(session):
    """Create sample endpoints."""
    logger.info("Creating endpoints...")

    endpoints = []
    os_configs = [
        ("Windows 10", "22H2", "active", "active"),
        ("Windows 11", "23H2", "active", "active"),
        ("Windows Server 2019", "1809", "active", "active"),
        ("Windows Server 2022", "21H2", "active", "active"),
        ("Ubuntu", "22.04 LTS", "active", "N/A"),
        ("Red Hat Enterprise Linux", "8.9", "active", "N/A"),
        ("macOS", "14.2 Sonoma", "active", "active"),
    ]

    for i in range(30):
        os_name, os_version, av_status, fw_status = random.choice(os_configs)

        endpoint = Endpoint(
            hostname=f"ENDPOINT-{random.randint(1000, 9999)}",
            ip_address=f"192.168.{random.randint(1, 5)}.{random.randint(1, 254)}",
            mac_address=":".join([f"{random.randint(0, 255):02x}" for _ in range(6)]),
            os_name=os_name,
            os_version=os_version,
            last_patch_date=random_date(30, 0),
            antivirus_status=random.choices([av_status, "outdated", "disabled"], weights=[80, 15, 5])[0],
            firewall_status=fw_status,
            disk_encryption=random.random() > 0.3,
            agent_version=f"3.{random.randint(0, 5)}.{random.randint(0, 9)}",
            last_scan=random_date(3, 0),
            risk_score=random.uniform(0, 100),
            created_at=random_date(90, 30)
        )
        session.add(endpoint)
        endpoints.append(endpoint)

    await session.commit()
    logger.info(f"Created {len(endpoints)} endpoints")
    return endpoints


async def create_malware_detections(session, endpoints):
    """Create sample malware detections."""
    logger.info("Creating malware detections...")

    detections = []
    actions = ["quarantined", "deleted", "blocked"]

    for _ in range(25):
        endpoint = random.choice(endpoints) if endpoints else None
        malware_name, malware_type = random.choice(MALWARE_NAMES)

        detection = MalwareDetection(
            endpoint_id=endpoint.id if endpoint else None,
            malware_name=malware_name,
            malware_type=malware_type,
            file_path=f"C:\\Users\\user\\Downloads\\{random.choice(['document', 'invoice', 'report', 'update'])}_{random.randint(1000, 9999)}.exe",
            file_hash="".join(random.choices("0123456789abcdef", k=64)),
            severity=random.choice(list(SeverityLevel)),
            action_taken=random.choice(actions),
            detected_at=random_date(14, 0),
            is_resolved=random.random() > 0.3
        )
        session.add(detection)
        detections.append(detection)

    await session.commit()
    logger.info(f"Created {len(detections)} malware detections")
    return detections


async def create_email_threats(session):
    """Create sample email threats."""
    logger.info("Creating email threats...")

    threats = []
    threat_types = ["phishing", "spoofing", "malware", "spam"]
    actions = ["blocked", "quarantined", "delivered_with_warning"]

    malicious_domains = ["suspicious-sender.ru", "fake-bank.cn", "urgent-action.xyz",
                        "account-verify.tk", "secure-login.ga"]

    for _ in range(40):
        threat_type = random.choice(threat_types)
        domain = random.choice(malicious_domains)

        threat = EmailThreat(
            sender_email=f"{random.choice(['admin', 'support', 'security', 'info', 'noreply'])}@{domain}",
            sender_domain=domain,
            recipient_email=f"{random.choice(NEPALI_NAMES)[1]}@cyberdefender.gov.np",
            subject=random.choice(PHISHING_SUBJECTS),
            threat_type=threat_type,
            confidence_score=random.uniform(0.7, 0.99),
            indicators=["suspicious_sender", "urgency_language", "mismatched_urls"],
            attachment_hashes=["".join(random.choices("0123456789abcdef", k=64))] if random.random() > 0.5 else None,
            urls_found=["http://malicious-site.xyz/login", "http://fake-bank.com/verify"] if random.random() > 0.5 else None,
            action_taken=random.choice(actions),
            detected_at=random_date(14, 0),
            is_false_positive=random.random() < 0.05
        )
        session.add(threat)
        threats.append(threat)

    await session.commit()
    logger.info(f"Created {len(threats)} email threats")
    return threats


async def create_vulnerabilities(session, endpoints):
    """Create sample vulnerabilities."""
    logger.info("Creating vulnerabilities...")

    vulnerabilities = []

    for endpoint in endpoints[:15]:  # Add vulnerabilities to some endpoints
        for _ in range(random.randint(1, 4)):
            cve_id, title, cvss, software, version = random.choice(CVE_DATA)

            severity = SeverityLevel.CRITICAL if cvss >= 9.0 else \
                      SeverityLevel.HIGH if cvss >= 7.0 else \
                      SeverityLevel.MEDIUM if cvss >= 4.0 else SeverityLevel.LOW

            vuln = Vulnerability(
                endpoint_id=endpoint.id,
                cve_id=cve_id,
                title=title,
                description=f"A critical vulnerability has been identified in {software} that could allow remote code execution or unauthorized access.",
                severity=severity,
                cvss_score=cvss,
                affected_software=software,
                affected_version=version,
                patch_available=random.random() > 0.2,
                patch_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                discovered_at=random_date(30, 0),
                patched_at=random_date(7, 0) if random.random() > 0.6 else None,
                is_exploited=random.random() < 0.15
            )
            session.add(vuln)
            vulnerabilities.append(vuln)

    await session.commit()
    logger.info(f"Created {len(vulnerabilities)} vulnerabilities")
    return vulnerabilities


async def create_threat_indicators(session):
    """Create sample threat indicators (IOCs)."""
    logger.info("Creating threat indicators...")

    indicators = []
    sources = ["AlienVault OTX", "Emerging Threats", "VirusTotal", "URLhaus", "Feodo Tracker", "Internal Analysis"]

    # IP indicators
    for ip in THREAT_IPS:
        indicator = ThreatIndicator(
            indicator_type="ip",
            indicator_value=ip,
            threat_type=random.choice(["c2_server", "malware_distribution", "botnet", "scanner"]),
            source=random.choice(sources),
            confidence=random.uniform(0.7, 0.99),
            first_seen=random_date(60, 30),
            last_seen=random_date(7, 0),
            is_active=True,
            tags=["apt", "financially_motivated", "nation_state"][:random.randint(1, 3)],
            created_at=random_date(30, 0)
        )
        session.add(indicator)
        indicators.append(indicator)

    # Domain indicators
    for domain in THREAT_DOMAINS:
        indicator = ThreatIndicator(
            indicator_type="domain",
            indicator_value=domain,
            threat_type=random.choice(["phishing", "malware", "c2", "credential_harvesting"]),
            source=random.choice(sources),
            confidence=random.uniform(0.75, 0.99),
            first_seen=random_date(45, 15),
            last_seen=random_date(5, 0),
            is_active=True,
            tags=["phishing", "social_engineering"][:random.randint(1, 2)],
            created_at=random_date(30, 0)
        )
        session.add(indicator)
        indicators.append(indicator)

    # Hash indicators
    for _ in range(15):
        indicator = ThreatIndicator(
            indicator_type="hash",
            indicator_value="".join(random.choices("0123456789abcdef", k=64)),
            threat_type=random.choice(MALWARE_NAMES)[1],
            source=random.choice(sources),
            confidence=random.uniform(0.9, 0.99),
            first_seen=random_date(30, 10),
            last_seen=random_date(5, 0),
            is_active=True,
            tags=["malware", random.choice(MALWARE_NAMES)[0].lower()],
            created_at=random_date(20, 0)
        )
        session.add(indicator)
        indicators.append(indicator)

    await session.commit()
    logger.info(f"Created {len(indicators)} threat indicators")
    return indicators


async def create_alerts(session):
    """Create sample security alerts."""
    logger.info("Creating alerts...")

    alert_templates = [
        ("Suspicious Network Connection Detected", "network", "Outbound connection to known C2 server detected from internal host."),
        ("Port Scan Detected", "network", "Multiple port scan attempts detected from external IP address."),
        ("Malware Detected on Endpoint", "endpoint", "Malicious executable detected and quarantined on workstation."),
        ("Phishing Email Blocked", "email", "Phishing attempt blocked targeting government email account."),
        ("Critical Vulnerability Discovered", "vulnerability", "Critical CVE with active exploitation detected on production server."),
        ("Brute Force Attack Detected", "network", "Multiple failed login attempts detected from single source IP."),
        ("Data Exfiltration Attempt", "network", "Unusual large data transfer to external IP detected."),
        ("Ransomware Activity Detected", "endpoint", "Ransomware encryption behavior detected and blocked."),
        ("Unauthorized Access Attempt", "endpoint", "Failed authentication attempt with compromised credentials."),
        ("DNS Tunneling Detected", "network", "Suspicious DNS query patterns indicating possible tunneling."),
        ("Privilege Escalation Attempt", "endpoint", "Unauthorized privilege escalation attempt detected."),
        ("Suspicious PowerShell Activity", "endpoint", "Encoded PowerShell command execution detected."),
    ]

    alerts = []
    for _ in range(60):
        title, alert_type, description = random.choice(alert_templates)
        severity = random.choice(list(SeverityLevel))
        created_at = random_date(14, 0)

        # Older alerts more likely to be resolved
        days_old = (datetime.utcnow() - created_at).days
        if days_old > 7:
            status = random.choices([AlertStatus.RESOLVED, AlertStatus.FALSE_POSITIVE, AlertStatus.INVESTIGATING],
                                   weights=[70, 10, 20])[0]
        elif days_old > 3:
            status = random.choices([AlertStatus.INVESTIGATING, AlertStatus.ACKNOWLEDGED, AlertStatus.RESOLVED],
                                   weights=[40, 30, 30])[0]
        else:
            status = random.choices([AlertStatus.NEW, AlertStatus.ACKNOWLEDGED, AlertStatus.INVESTIGATING],
                                   weights=[50, 30, 20])[0]

        alert = Alert(
            title=title,
            description=description,
            alert_type=alert_type,
            severity=severity,
            status=status,
            source_module=f"{alert_type}_monitor",
            source_ip=f"192.168.{random.randint(1, 5)}.{random.randint(1, 254)}",
            target_ip=random.choice(THREAT_IPS) if random.random() > 0.5 else None,
            related_data={"detection_method": "signature", "confidence": random.uniform(0.7, 0.99)},
            ai_analysis=f"AI Analysis: This alert indicates potential {alert_type} security incident with {severity.value} severity. Recommended immediate investigation.",
            remediation_steps=["Isolate affected system", "Collect forensic evidence", "Block malicious IP", "Update detection signatures"],
            created_at=created_at,
            resolved_at=random_date(3, 0) if status == AlertStatus.RESOLVED else None
        )
        session.add(alert)
        alerts.append(alert)

    await session.commit()
    logger.info(f"Created {len(alerts)} alerts")
    return alerts


async def create_incidents(session, alerts):
    """Create sample security incidents."""
    logger.info("Creating incidents...")

    incident_templates = [
        ("Coordinated Phishing Campaign", "Multiple phishing emails targeting finance department detected and blocked."),
        ("Ransomware Attack - Contained", "Ransomware infection detected on 3 endpoints, successfully contained and remediated."),
        ("Data Breach Investigation", "Potential data exfiltration detected, investigation ongoing."),
        ("APT Activity Detected", "Advanced persistent threat indicators found on critical servers."),
        ("Insider Threat Investigation", "Suspicious data access patterns detected from privileged user account."),
        ("DDoS Attack Mitigated", "Distributed denial of service attack on public portal successfully mitigated."),
    ]

    incidents = []
    for i, (title, description) in enumerate(incident_templates):
        related_alert = alerts[i * 5] if i * 5 < len(alerts) else None

        incident = Incident(
            title=title,
            description=description,
            severity=random.choice([SeverityLevel.HIGH, SeverityLevel.CRITICAL]),
            status=random.choice(["open", "investigating", "contained", "resolved"]),
            alert_id=related_alert.id if related_alert else None,
            affected_systems=["SRV-001", "WS-045", "FW-MAIN"][:random.randint(1, 3)],
            timeline=[
                {"time": "2024-01-15T08:30:00Z", "event": "Initial detection"},
                {"time": "2024-01-15T08:45:00Z", "event": "Alert escalated to SOC"},
                {"time": "2024-01-15T09:00:00Z", "event": "Investigation initiated"},
                {"time": "2024-01-15T10:30:00Z", "event": "Threat contained"}
            ],
            root_cause="Initial access via phishing email leading to credential compromise." if random.random() > 0.5 else None,
            remediation_actions=["Isolated affected systems", "Reset compromised credentials", "Enhanced monitoring deployed"],
            lessons_learned="Implement additional email filtering rules and conduct phishing awareness training." if random.random() > 0.5 else None,
            created_at=random_date(30, 5),
            resolved_at=random_date(5, 0) if random.random() > 0.4 else None
        )
        session.add(incident)
        incidents.append(incident)

    await session.commit()
    logger.info(f"Created {len(incidents)} incidents")
    return incidents


async def create_anomaly_detections(session):
    """Create sample AI anomaly detections."""
    logger.info("Creating anomaly detections...")

    anomalies = []
    detection_types = ["network", "behavior", "email"]
    entity_types = ["ip", "user", "endpoint"]

    for _ in range(35):
        detection_type = random.choice(detection_types)
        entity_type = random.choice(entity_types)

        anomaly = AnomalyDetection(
            detection_type=detection_type,
            entity_type=entity_type,
            entity_id=f"{entity_type.upper()}-{random.randint(1000, 9999)}",
            anomaly_score=random.uniform(0.75, 0.99),
            baseline_value=random.uniform(100, 1000),
            current_value=random.uniform(1500, 5000),
            features={"traffic_volume": random.randint(1000, 10000),
                     "connection_count": random.randint(50, 500),
                     "unique_destinations": random.randint(10, 100)},
            ai_explanation=f"Significant deviation from baseline {detection_type} behavior detected. Current activity is {random.randint(200, 500)}% above normal levels.",
            is_confirmed_threat=random.random() < 0.3,
            detected_at=random_date(7, 0)
        )
        session.add(anomaly)
        anomalies.append(anomaly)

    await session.commit()
    logger.info(f"Created {len(anomalies)} anomaly detections")
    return anomalies


async def create_audit_logs(session):
    """Create sample audit logs."""
    logger.info("Creating audit logs...")

    # Get existing users
    result = await session.execute(select(User))
    users = result.scalars().all()

    if not users:
        logger.warning("No users found, skipping audit logs")
        return []

    actions = [
        ("login", "user", "User logged in successfully"),
        ("logout", "user", "User logged out"),
        ("view_alert", "alert", "Viewed alert details"),
        ("update_alert", "alert", "Updated alert status"),
        ("run_scan", "network", "Initiated network scan"),
        ("export_report", "report", "Exported security report"),
        ("update_config", "system", "Updated system configuration"),
        ("add_indicator", "threat", "Added threat indicator"),
    ]

    audit_logs = []
    for _ in range(100):
        user = random.choice(users)
        action, resource_type, detail = random.choice(actions)

        log = AuditLog(
            user_id=user.id,
            action=action,
            resource_type=resource_type,
            resource_id=random.randint(1, 100),
            details={"description": detail, "browser": "Chrome 120", "os": "Windows 11"},
            ip_address=f"192.168.1.{random.randint(1, 254)}",
            timestamp=random_date(14, 0)
        )
        session.add(log)
        audit_logs.append(log)

    await session.commit()
    logger.info(f"Created {len(audit_logs)} audit logs")
    return audit_logs


async def create_system_config(session):
    """Create system configuration entries."""
    logger.info("Creating system configuration...")

    configs = [
        ("alert_email_enabled", True, "Enable email notifications for alerts"),
        ("alert_email_threshold", "high", "Minimum severity for email alerts"),
        ("auto_quarantine_enabled", True, "Automatically quarantine detected malware"),
        ("threat_feed_update_interval", 3600, "Threat feed update interval in seconds"),
        ("ml_anomaly_threshold", 0.85, "ML anomaly detection threshold"),
        ("session_timeout", 1800, "User session timeout in seconds"),
        ("max_login_attempts", 5, "Maximum failed login attempts before lockout"),
        ("data_retention_days", 90, "Security log retention period in days"),
    ]

    created = []
    for key, value, description in configs:
        # Check if config exists
        result = await session.execute(select(SystemConfig).where(SystemConfig.key == key))
        if result.scalar_one_or_none():
            continue

        config = SystemConfig(
            key=key,
            value=value,
            description=description
        )
        session.add(config)
        created.append(config)

    await session.commit()
    logger.info(f"Created {len(created)} system configurations")
    return created


async def main():
    """Populate the database with sample data."""
    logger.info("=" * 60)
    logger.info("CyberDefender Nepal - Database Population Script")
    logger.info("=" * 60)

    try:
        # Ensure tables exist
        await init_db()

        async with async_session_maker() as session:
            # Create all sample data
            users = await create_sample_users(session)
            devices = await create_network_devices(session)
            await create_network_traffic(session, devices)
            endpoints = await create_endpoints(session)
            await create_malware_detections(session, endpoints)
            await create_email_threats(session)
            await create_vulnerabilities(session, endpoints)
            await create_threat_indicators(session)
            alerts = await create_alerts(session)
            await create_incidents(session, alerts)
            await create_anomaly_detections(session)
            await create_audit_logs(session)
            await create_system_config(session)

        logger.info("=" * 60)
        logger.info("Database population completed successfully!")
        logger.info("=" * 60)

    except Exception as e:
        logger.error(f"Database population failed: {e}")
        raise
    finally:
        await engine.dispose()


if __name__ == "__main__":
    asyncio.run(main())
