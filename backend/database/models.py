from sqlalchemy import Column, Integer, String, DateTime, Boolean, Float, Text, ForeignKey, Enum, JSON, Index
from sqlalchemy.orm import relationship, declarative_base
from datetime import datetime, timezone
import enum


def utc_now():
    """Return current UTC time as timezone-aware datetime."""
    return datetime.now(timezone.utc)

Base = declarative_base()


class SeverityLevel(enum.Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertStatus(enum.Enum):
    NEW = "new"
    ACKNOWLEDGED = "acknowledged"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class UserRole(enum.Enum):
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"
    SUPER_ADMIN = "super_admin"


# User Management
class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(100), unique=True, index=True, nullable=False)
    email = Column(String(255), unique=True, index=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    full_name = Column(String(255))
    role = Column(Enum(UserRole), default=UserRole.VIEWER)
    department = Column(String(100))
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), default=utc_now)
    last_login = Column(DateTime(timezone=True))

    alerts_assigned = relationship("Alert", back_populates="assigned_to")
    audit_logs = relationship("AuditLog", back_populates="user")


# Network Monitoring
class NetworkDevice(Base):
    __tablename__ = "network_devices"

    id = Column(Integer, primary_key=True, index=True)
    ip_address = Column(String(45), unique=True, index=True, nullable=False)
    mac_address = Column(String(17))
    hostname = Column(String(255))
    device_type = Column(String(50))  # router, switch, workstation, server, iot
    os_info = Column(String(255))
    location = Column(String(255))
    is_monitored = Column(Boolean, default=True)
    first_seen = Column(DateTime(timezone=True), default=utc_now)
    last_seen = Column(DateTime(timezone=True), default=utc_now, index=True)
    status = Column(String(20), default="active", index=True)  # active, inactive, suspicious

    traffic_logs = relationship("NetworkTraffic", back_populates="device")

    __table_args__ = (
        Index('idx_network_device_status_last_seen', 'status', 'last_seen'),
    )


class NetworkTraffic(Base):
    __tablename__ = "network_traffic"

    id = Column(Integer, primary_key=True, index=True)
    device_id = Column(Integer, ForeignKey("network_devices.id"))
    source_ip = Column(String(45), index=True)
    destination_ip = Column(String(45), index=True)
    source_port = Column(Integer)
    destination_port = Column(Integer)
    protocol = Column(String(10))
    bytes_sent = Column(Integer)
    bytes_received = Column(Integer)
    packet_count = Column(Integer)
    timestamp = Column(DateTime(timezone=True), default=utc_now, index=True)
    is_suspicious = Column(Boolean, default=False, index=True)
    threat_score = Column(Float, default=0.0)

    device = relationship("NetworkDevice", back_populates="traffic_logs")

    __table_args__ = (
        Index('idx_traffic_suspicious_timestamp', 'is_suspicious', 'timestamp'),
        Index('idx_traffic_device_timestamp', 'device_id', 'timestamp'),
    )


# Endpoint Security
class Endpoint(Base):
    __tablename__ = "endpoints"

    id = Column(Integer, primary_key=True, index=True)
    hostname = Column(String(255), index=True)
    ip_address = Column(String(45))
    mac_address = Column(String(17))
    os_name = Column(String(100))
    os_version = Column(String(100))
    last_patch_date = Column(DateTime)
    antivirus_status = Column(String(50))
    firewall_status = Column(String(50))
    disk_encryption = Column(Boolean, default=False)
    agent_version = Column(String(50))
    last_scan = Column(DateTime(timezone=True))
    risk_score = Column(Float, default=0.0)
    created_at = Column(DateTime(timezone=True), default=utc_now)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)

    vulnerabilities = relationship("Vulnerability", back_populates="endpoint")
    malware_detections = relationship("MalwareDetection", back_populates="endpoint")


class MalwareDetection(Base):
    __tablename__ = "malware_detections"

    id = Column(Integer, primary_key=True, index=True)
    endpoint_id = Column(Integer, ForeignKey("endpoints.id"))
    malware_name = Column(String(255))
    malware_type = Column(String(50))  # virus, trojan, ransomware, spyware, etc.
    file_path = Column(Text)
    file_hash = Column(String(64))
    severity = Column(Enum(SeverityLevel), default=SeverityLevel.MEDIUM)
    action_taken = Column(String(50))  # quarantined, deleted, blocked
    detected_at = Column(DateTime(timezone=True), default=utc_now, index=True)
    is_resolved = Column(Boolean, default=False, index=True)

    endpoint = relationship("Endpoint", back_populates="malware_detections")

    __table_args__ = (
        Index('idx_malware_severity_detected', 'severity', 'detected_at'),
        Index('idx_malware_resolved_detected', 'is_resolved', 'detected_at'),
    )


# Email Security
class EmailThreat(Base):
    __tablename__ = "email_threats"

    id = Column(Integer, primary_key=True, index=True)
    sender_email = Column(String(255), index=True)
    sender_domain = Column(String(255))
    recipient_email = Column(String(255))
    subject = Column(Text)
    threat_type = Column(String(50))  # phishing, spoofing, malware, spam
    confidence_score = Column(Float)
    indicators = Column(JSON)  # list of suspicious indicators
    attachment_hashes = Column(JSON)
    urls_found = Column(JSON)
    action_taken = Column(String(50))  # blocked, quarantined, delivered_with_warning
    detected_at = Column(DateTime(timezone=True), default=utc_now, index=True)
    is_false_positive = Column(Boolean, default=False)

    __table_args__ = (
        Index('idx_email_threat_type_detected', 'threat_type', 'detected_at'),
    )


# Vulnerability Management
class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id = Column(Integer, primary_key=True, index=True)
    endpoint_id = Column(Integer, ForeignKey("endpoints.id"))
    cve_id = Column(String(20), index=True)
    title = Column(String(500))
    description = Column(Text)
    severity = Column(Enum(SeverityLevel))
    cvss_score = Column(Float)
    affected_software = Column(String(255))
    affected_version = Column(String(100))
    patch_available = Column(Boolean, default=False)
    patch_url = Column(Text)
    discovered_at = Column(DateTime(timezone=True), default=utc_now)
    patched_at = Column(DateTime(timezone=True))
    is_exploited = Column(Boolean, default=False, index=True)

    endpoint = relationship("Endpoint", back_populates="vulnerabilities")

    __table_args__ = (
        Index('idx_vuln_severity_cvss', 'severity', 'cvss_score'),
        Index('idx_vuln_patch_exploited', 'patch_available', 'is_exploited'),
    )


# Threat Intelligence
class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"

    id = Column(Integer, primary_key=True, index=True)
    indicator_type = Column(String(20), index=True)  # ip, domain, hash, url, email
    indicator_value = Column(String(500), index=True)
    threat_type = Column(String(50))
    source = Column(String(100))
    confidence = Column(Float)
    first_seen = Column(DateTime(timezone=True))
    last_seen = Column(DateTime(timezone=True), index=True)
    is_active = Column(Boolean, default=True, index=True)
    tags = Column(JSON)
    created_at = Column(DateTime(timezone=True), default=utc_now)

    __table_args__ = (
        Index('idx_threat_type_active', 'indicator_type', 'is_active'),
        Index('idx_threat_value_type', 'indicator_value', 'indicator_type'),
    )


# Alerts & Incidents
class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(500), nullable=False)
    description = Column(Text)
    alert_type = Column(String(50), index=True)  # network, endpoint, email, vulnerability
    severity = Column(Enum(SeverityLevel), index=True)
    status = Column(Enum(AlertStatus), default=AlertStatus.NEW, index=True)
    source_module = Column(String(50))
    source_ip = Column(String(45), index=True)
    target_ip = Column(String(45))
    related_data = Column(JSON)
    ai_analysis = Column(Text)
    remediation_steps = Column(JSON)
    assigned_to_id = Column(Integer, ForeignKey("users.id"), index=True)
    created_at = Column(DateTime(timezone=True), default=utc_now, index=True)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)
    resolved_at = Column(DateTime(timezone=True))

    assigned_to = relationship("User", back_populates="alerts_assigned")
    incident = relationship("Incident", back_populates="alerts")

    __table_args__ = (
        Index('idx_alert_severity_status', 'severity', 'status'),
        Index('idx_alert_status_created', 'status', 'created_at'),
        Index('idx_alert_type_severity', 'alert_type', 'severity'),
    )


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(500), nullable=False)
    description = Column(Text)
    severity = Column(Enum(SeverityLevel), index=True)
    status = Column(String(50), default="open", index=True)  # open, investigating, contained, resolved
    alert_id = Column(Integer, ForeignKey("alerts.id"))
    affected_systems = Column(JSON)
    timeline = Column(JSON)
    root_cause = Column(Text)
    remediation_actions = Column(JSON)
    lessons_learned = Column(Text)
    created_at = Column(DateTime(timezone=True), default=utc_now, index=True)
    resolved_at = Column(DateTime(timezone=True))

    alerts = relationship("Alert", back_populates="incident")

    __table_args__ = (
        Index('idx_incident_status_severity', 'status', 'severity'),
        Index('idx_incident_status_created', 'status', 'created_at'),
    )


# AI/ML Models
class AnomalyDetection(Base):
    __tablename__ = "anomaly_detections"

    id = Column(Integer, primary_key=True, index=True)
    detection_type = Column(String(50), index=True)  # network, behavior, email
    entity_type = Column(String(50))  # ip, user, endpoint
    entity_id = Column(String(255), index=True)
    anomaly_score = Column(Float)
    baseline_value = Column(Float)
    current_value = Column(Float)
    features = Column(JSON)
    ai_explanation = Column(Text)
    is_confirmed_threat = Column(Boolean, index=True)
    detected_at = Column(DateTime(timezone=True), default=utc_now, index=True)

    __table_args__ = (
        Index('idx_anomaly_type_detected', 'detection_type', 'detected_at'),
        Index('idx_anomaly_confirmed_detected', 'is_confirmed_threat', 'detected_at'),
    )


# Audit Logging
class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    action = Column(String(100))
    resource_type = Column(String(50))
    resource_id = Column(Integer)
    details = Column(JSON)
    ip_address = Column(String(45))
    timestamp = Column(DateTime(timezone=True), default=utc_now, index=True)

    user = relationship("User", back_populates="audit_logs")


# System Configuration
class SystemConfig(Base):
    __tablename__ = "system_config"

    id = Column(Integer, primary_key=True, index=True)
    key = Column(String(100), unique=True, nullable=False)
    value = Column(JSON)
    description = Column(Text)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)
    updated_by = Column(Integer, ForeignKey("users.id"))
