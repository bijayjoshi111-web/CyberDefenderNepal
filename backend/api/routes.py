from fastapi import APIRouter, Depends, HTTPException, Query, BackgroundTasks
from fastapi.responses import StreamingResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy import select, func, desc
from sqlalchemy.ext.asyncio import AsyncSession
from typing import List, Optional, Generic, TypeVar
from datetime import datetime, timedelta
from pydantic import BaseModel, Field
from pydantic.generics import GenericModel
from loguru import logger
import csv
import io
import json

from database import get_db, AlertStatus, SeverityLevel
from database.models import (
    User, NetworkDevice, NetworkTraffic, Endpoint, MalwareDetection,
    EmailThreat, Vulnerability, ThreatIndicator, Alert, Incident,
    AnomalyDetection, AuditLog
)
from database.connection import async_session_maker
from modules.network import NetworkScanner, TrafficAnalyzer
from modules.endpoint import EndpointMonitor
from modules.email import EmailSecurityAnalyzer
from modules.threat_intel import ThreatIntelligenceCollector, SecurityLogger, EventSeverity, EventCategory
from modules.vulnerability import VulnerabilityScanner
from modules.ai_detection import AIAnomalyDetector, PredictiveSecurityAnalytics
from api.auth import get_current_user
from core.notifications import notification_service
from core.websocket import ws_manager

router = APIRouter()
security = HTTPBearer()

network_scanner = NetworkScanner()
traffic_analyzer = TrafficAnalyzer()
endpoint_monitor = EndpointMonitor()
email_analyzer = EmailSecurityAnalyzer()
threat_intel = ThreatIntelligenceCollector()
security_logger = SecurityLogger()
vuln_scanner = VulnerabilityScanner()
ai_detector = AIAnomalyDetector()
predictive_analytics = PredictiveSecurityAnalytics()


# Pydantic Models
class DashboardSummary(BaseModel):
    total_alerts: int
    critical_alerts: int
    high_alerts: int
    active_threats: int
    endpoints_monitored: int
    network_health: str
    risk_score: float
    last_scan: Optional[datetime]


class AlertResponse(BaseModel):
    id: int
    title: str
    description: str
    severity: str
    status: str
    source: str
    created_at: datetime
    assigned_to: Optional[str]


class ThreatIndicatorRequest(BaseModel):
    indicator: str
    indicator_type: str = Field(..., pattern="^(ip|domain|hash|url)$")
    threat_type: str = "custom"


class EmailScanRequest(BaseModel):
    raw_email: str


class BehaviorDataRequest(BaseModel):
    user_id: str
    login_hour: Optional[int]
    login_day: Optional[int]
    session_duration: Optional[float]
    actions_per_minute: Optional[float]
    unique_resources: Optional[int]
    data_accessed: Optional[float]
    failed_attempts: Optional[int]
    location: Optional[str]
    privilege_escalations: Optional[int] = 0


# Pagination Models
T = TypeVar('T')


class PaginationMeta(BaseModel):
    page: int
    per_page: int
    total_items: int
    total_pages: int
    has_next: bool
    has_prev: bool


class PaginatedResponse(BaseModel):
    data: List[dict]
    meta: PaginationMeta


# Database Response Models
class NetworkDeviceResponse(BaseModel):
    id: int
    ip_address: str
    mac_address: Optional[str]
    hostname: Optional[str]
    device_type: Optional[str]
    os_info: Optional[str]
    location: Optional[str]
    status: str
    first_seen: datetime
    last_seen: datetime

    class Config:
        from_attributes = True


class EndpointResponse(BaseModel):
    id: int
    hostname: Optional[str]
    ip_address: Optional[str]
    os_name: Optional[str]
    os_version: Optional[str]
    antivirus_status: Optional[str]
    firewall_status: Optional[str]
    risk_score: float
    last_scan: Optional[datetime]

    class Config:
        from_attributes = True


class VulnerabilityResponse(BaseModel):
    id: int
    cve_id: Optional[str]
    title: Optional[str]
    severity: Optional[str]
    cvss_score: Optional[float]
    affected_software: Optional[str]
    patch_available: bool
    is_exploited: bool
    discovered_at: datetime

    class Config:
        from_attributes = True


class AlertDbResponse(BaseModel):
    id: int
    title: str
    description: Optional[str]
    alert_type: Optional[str]
    severity: Optional[str]
    status: Optional[str]
    source_ip: Optional[str]
    target_ip: Optional[str]
    created_at: datetime

    class Config:
        from_attributes = True


class ThreatIndicatorResponse(BaseModel):
    id: int
    indicator_type: Optional[str]
    indicator_value: Optional[str]
    threat_type: Optional[str]
    source: Optional[str]
    confidence: Optional[float]
    is_active: bool
    first_seen: Optional[datetime]
    last_seen: Optional[datetime]

    class Config:
        from_attributes = True


class EmailThreatResponse(BaseModel):
    id: int
    sender_email: Optional[str]
    sender_domain: Optional[str]
    subject: Optional[str]
    threat_type: Optional[str]
    confidence_score: Optional[float]
    action_taken: Optional[str]
    detected_at: datetime

    class Config:
        from_attributes = True


class MalwareDetectionResponse(BaseModel):
    id: int
    malware_name: Optional[str]
    malware_type: Optional[str]
    file_path: Optional[str]
    severity: Optional[str]
    action_taken: Optional[str]
    is_resolved: bool
    detected_at: datetime

    class Config:
        from_attributes = True


class IncidentResponse(BaseModel):
    id: int
    title: str
    description: Optional[str]
    severity: Optional[str]
    status: Optional[str]
    affected_systems: Optional[List[str]]
    created_at: datetime
    resolved_at: Optional[datetime]

    class Config:
        from_attributes = True


class AnomalyDetectionResponse(BaseModel):
    id: int
    detection_type: Optional[str]
    entity_type: Optional[str]
    entity_id: Optional[str]
    anomaly_score: Optional[float]
    is_confirmed_threat: Optional[bool]
    ai_explanation: Optional[str]
    detected_at: datetime

    class Config:
        from_attributes = True


# Dashboard Routes
@router.get("/dashboard/summary", response_model=DashboardSummary)
async def get_dashboard_summary(current_user: User = Depends(get_current_user)):
    """Get dashboard summary statistics."""
    try:
        stats = await security_logger.get_event_statistics(hours=24)

        return DashboardSummary(
            total_alerts=stats.get('total_events', 0),
            critical_alerts=stats.get('by_severity', {}).get('critical', 0),
            high_alerts=stats.get('by_severity', {}).get('high', 0),
            active_threats=len(stats.get('critical_events', [])),
            endpoints_monitored=10,
            network_health="good" if stats.get('total_events', 0) < 100 else "warning",
            risk_score=min(stats.get('total_events', 0) / 100, 1.0),
            last_scan=datetime.utcnow()
        )
    except Exception as e:
        logger.error(f"Error getting dashboard summary: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/dashboard/alerts")
async def get_recent_alerts(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    limit: int = Query(default=50, le=500),
    current_user: User = Depends(get_current_user)
):
    """Get recent security alerts."""
    try:
        severity_filter = EventSeverity(severity) if severity else None
        events = await security_logger.query_events(
            severity=severity_filter,
            limit=limit
        )
        return {"alerts": events, "count": len(events)}
    except Exception as e:
        logger.error(f"Error getting alerts: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/dashboard/trends")
async def get_security_trends(hours: int = Query(default=24, le=168), current_user: User = Depends(get_current_user)):
    """Get security trend data."""
    try:
        stats = await security_logger.get_event_statistics(hours=hours)
        return {
            "time_period_hours": hours,
            "events_by_hour": stats.get('by_hour', {}),
            "events_by_category": stats.get('by_category', {}),
            "events_by_severity": stats.get('by_severity', {}),
            "top_source_ips": stats.get('top_source_ips', {})
        }
    except Exception as e:
        logger.error(f"Error getting trends: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# Network Monitoring Routes
@router.get("/network/scan")
async def scan_network(current_user: User = Depends(get_current_user)):
    """Perform network scan."""
    try:
        results = await network_scanner.full_network_scan()
        return results
    except Exception as e:
        logger.error(f"Network scan error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/network/hosts")
async def get_discovered_hosts(current_user: User = Depends(get_current_user)):
    """Get list of discovered hosts."""
    hosts = [
        {
            "ip_address": host.ip_address,
            "mac_address": host.mac_address,
            "hostname": host.hostname,
            "open_ports": host.open_ports,
            "is_suspicious": host.is_suspicious,
            "last_seen": host.last_seen.isoformat()
        }
        for host in network_scanner.discovered_hosts.values()
    ]
    return {"hosts": hosts, "count": len(hosts)}


@router.get("/network/connections")
async def get_active_connections(current_user: User = Depends(get_current_user)):
    """Get active network connections."""
    connections = network_scanner.get_active_connections()
    return {"connections": connections, "count": len(connections)}


@router.get("/network/interfaces")
async def get_network_interfaces(current_user: User = Depends(get_current_user)):
    """Get network interface information."""
    interfaces = network_scanner.get_network_interfaces()
    return {"interfaces": interfaces}


@router.get("/network/traffic/stats")
async def get_traffic_stats(minutes: int = Query(default=5, le=60), current_user: User = Depends(get_current_user)):
    """Get network traffic statistics."""
    stats = traffic_analyzer.get_traffic_stats(time_window_minutes=minutes)
    return {
        "total_packets": stats.total_packets,
        "total_bytes": stats.total_bytes,
        "unique_sources": len(stats.unique_sources),
        "unique_destinations": len(stats.unique_destinations),
        "packets_per_second": stats.packets_per_second,
        "bytes_per_second": stats.bytes_per_second,
        "protocol_distribution": stats.protocol_distribution,
        "top_ports": dict(sorted(
            stats.port_distribution.items(),
            key=lambda x: x[1],
            reverse=True
        )[:10])
    }


@router.get("/network/anomalies")
async def detect_network_anomalies(current_user: User = Depends(get_current_user)):
    """Detect network traffic anomalies."""
    try:
        anomalies = await traffic_analyzer.detect_anomalies()
        ddos = await traffic_analyzer.detect_ddos_patterns()
        exfil = await traffic_analyzer.detect_data_exfiltration()
        lateral = await traffic_analyzer.detect_lateral_movement()

        return {
            "anomalies": anomalies,
            "ddos_indicators": ddos,
            "exfiltration_indicators": exfil,
            "lateral_movement": lateral
        }
    except Exception as e:
        logger.error(f"Anomaly detection error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# Endpoint Security Routes
@router.get("/endpoint/info")
async def get_endpoint_info(current_user: User = Depends(get_current_user)):
    """Get local endpoint information."""
    info = endpoint_monitor.get_system_info()
    return {
        "hostname": info.hostname,
        "ip_address": info.ip_address,
        "os": f"{info.os_name} {info.os_version}",
        "cpu_count": info.cpu_count,
        "memory_total_gb": info.memory_total / (1024**3),
        "memory_available_gb": info.memory_available / (1024**3),
        "disk_total_gb": info.disk_total / (1024**3),
        "disk_free_gb": info.disk_free / (1024**3),
        "uptime_hours": info.uptime_seconds / 3600,
        "users_logged_in": info.users_logged_in,
        "running_processes": info.running_processes
    }


@router.get("/endpoint/security")
async def get_security_status(current_user: User = Depends(get_current_user)):
    """Get endpoint security status."""
    status = endpoint_monitor.get_security_status()
    return {
        "antivirus": {
            "installed": status.antivirus_installed,
            "name": status.antivirus_name,
            "updated": status.antivirus_updated
        },
        "firewall_enabled": status.firewall_enabled,
        "auto_updates": status.auto_updates_enabled,
        "disk_encryption": status.disk_encryption
    }


@router.get("/endpoint/processes")
async def get_running_processes(current_user: User = Depends(get_current_user)):
    """Get list of running processes."""
    processes = endpoint_monitor.get_running_processes()
    return {
        "processes": [
            {
                "pid": p.pid,
                "name": p.name,
                "username": p.username,
                "cpu_percent": p.cpu_percent,
                "memory_percent": p.memory_percent,
                "is_suspicious": p.is_suspicious,
                "risk_score": p.risk_score
            }
            for p in processes[:100]
        ],
        "total": len(processes)
    }


@router.get("/endpoint/threats")
async def detect_endpoint_threats(current_user: User = Depends(get_current_user)):
    """Detect endpoint security threats."""
    try:
        suspicious = await endpoint_monitor.detect_suspicious_processes()
        persistence = await endpoint_monitor.detect_persistence_mechanisms()
        malware = await endpoint_monitor.scan_for_malware_signatures()

        return {
            "suspicious_processes": suspicious,
            "persistence_mechanisms": persistence,
            "malware_indicators": malware
        }
    except Exception as e:
        logger.error(f"Endpoint threat detection error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/endpoint/assessment")
async def get_full_assessment(current_user: User = Depends(get_current_user)):
    """Get full security assessment."""
    try:
        assessment = await endpoint_monitor.get_full_security_assessment()
        return assessment
    except Exception as e:
        logger.error(f"Assessment error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# Email Security Routes
@router.post("/email/analyze")
async def analyze_email(request: EmailScanRequest, current_user: User = Depends(get_current_user)):
    """Analyze an email for threats."""
    try:
        analysis = await email_analyzer.analyze_email(request.raw_email)
        return {
            "message_id": analysis.message_id,
            "sender": analysis.sender,
            "subject": analysis.subject,
            "is_phishing": analysis.is_phishing,
            "has_malware": analysis.has_malware,
            "threat_score": analysis.threat_score,
            "threat_indicators": analysis.threat_indicators,
            "suspicious_urls": analysis.suspicious_urls,
            "attachments": analysis.attachments,
            "authentication": {
                "spf": analysis.spf_pass,
                "dkim": analysis.dkim_pass,
                "dmarc": analysis.dmarc_pass
            },
            "recommendation": analysis.recommendation
        }
    except Exception as e:
        logger.error(f"Email analysis error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# Threat Intelligence Routes
@router.get("/threat-intel/stats")
async def get_threat_intel_stats(current_user: User = Depends(get_current_user)):
    """Get threat intelligence statistics."""
    return threat_intel.get_statistics()


@router.post("/threat-intel/update")
async def update_threat_feeds(background_tasks: BackgroundTasks, current_user: User = Depends(get_current_user)):
    """Update threat intelligence feeds."""
    background_tasks.add_task(threat_intel.update_all_feeds)
    return {"message": "Threat feed update started in background"}


@router.get("/threat-intel/check/{indicator_type}/{indicator}")
async def check_indicator(indicator_type: str, indicator: str, current_user: User = Depends(get_current_user)):
    """Check if an indicator is malicious."""
    result = threat_intel.get_threat_info(indicator, indicator_type)
    if result:
        return result
    return {
        "indicator": indicator,
        "type": indicator_type,
        "is_malicious": False,
        "message": "Not found in threat database"
    }


@router.post("/threat-intel/add")
async def add_threat_indicator(request: ThreatIndicatorRequest, current_user: User = Depends(get_current_user)):
    """Add a custom threat indicator."""
    threat_intel.add_custom_indicator(
        request.indicator,
        request.indicator_type,
        request.threat_type
    )
    return {"message": "Indicator added successfully"}


# Vulnerability Management Routes
@router.get("/vulnerability/scan")
async def run_vulnerability_scan(current_user: User = Depends(get_current_user)):
    """Run a vulnerability scan."""
    try:
        await vuln_scanner.initialize()
        results = await vuln_scanner.full_scan()
        await vuln_scanner.close()
        return results
    except Exception as e:
        logger.error(f"Vulnerability scan error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/vulnerability/software")
async def get_installed_software(current_user: User = Depends(get_current_user)):
    """Get list of installed software."""
    software = vuln_scanner.installed_software
    return {
        "software": [
            {"name": s.name, "version": s.version, "vendor": s.vendor}
            for s in software
        ],
        "count": len(software)
    }


# AI Detection Routes
@router.post("/ai/analyze/behavior")
async def analyze_user_behavior(request: BehaviorDataRequest, current_user: User = Depends(get_current_user)):
    """Analyze user behavior for anomalies."""
    try:
        behavior_data = request.dict()
        detection = await ai_detector.detect_behavior_anomaly(
            request.user_id,
            behavior_data
        )
        if detection:
            return {
                "detection_id": detection.detection_id,
                "is_anomaly": detection.is_anomaly,
                "anomaly_score": detection.anomaly_score,
                "explanation": detection.ai_explanation,
                "confidence": detection.confidence,
                "mitre_mapping": detection.mitre_mapping
            }
        return {"is_anomaly": False, "message": "No anomaly detected"}
    except Exception as e:
        logger.error(f"Behavior analysis error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/ai/threats/summary")
async def get_ai_threat_summary(hours: int = Query(default=24, le=168), current_user: User = Depends(get_current_user)):
    """Get AI-detected threat summary."""
    try:
        summary = await ai_detector.get_threat_summary(hours=hours)
        return summary
    except Exception as e:
        logger.error(f"Threat summary error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/ai/predictions")
async def get_threat_predictions(current_user: User = Depends(get_current_user)):
    """Get AI threat predictions."""
    try:
        stats = await security_logger.get_event_statistics(hours=24)

        current_state = {
            'alert_count_24h': stats.get('total_events', 0),
            'critical_alerts': stats.get('by_severity', {}).get('critical', 0),
            'high_alerts': stats.get('by_severity', {}).get('high', 0),
            'failed_logins_24h': 0,
            'suspicious_traffic_events': 0,
            'phishing_emails_blocked': 0,
            'critical_vulnerabilities': len(vuln_scanner.vulnerabilities) if hasattr(vuln_scanner, 'vulnerabilities') else 0,
            'unpatched_systems': 0
        }

        predictions = await predictive_analytics.predict_threats(current_state)

        return {
            "predictions": [
                {
                    "id": p.prediction_id,
                    "type": p.prediction_type,
                    "target": p.target_entity,
                    "category": p.threat_category,
                    "probability": p.probability,
                    "timeframe": p.predicted_timeframe,
                    "risk_factors": p.risk_factors,
                    "recommended_actions": p.recommended_actions,
                    "confidence": p.confidence
                }
                for p in predictions
            ]
        }
    except Exception as e:
        logger.error(f"Prediction error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/ai/forecast")
async def get_risk_forecast(days: int = Query(default=7, le=30), current_user: User = Depends(get_current_user)):
    """Get risk forecast."""
    try:
        forecast = await predictive_analytics.get_risk_forecast(days=days)
        return forecast
    except Exception as e:
        logger.error(f"Forecast error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# Logging Routes
@router.get("/logs/events")
async def get_security_events(
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    category: Optional[str] = None,
    severity: Optional[str] = None,
    limit: int = Query(default=100, le=1000),
    current_user: User = Depends(get_current_user)
):
    """Query security events."""
    try:
        cat_filter = EventCategory(category) if category else None
        sev_filter = EventSeverity(severity) if severity else None

        events = await security_logger.query_events(
            start_time=start_time,
            end_time=end_time,
            category=cat_filter,
            severity=sev_filter,
            limit=limit
        )
        return {"events": events, "count": len(events)}
    except Exception as e:
        logger.error(f"Event query error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/logs/statistics")
async def get_log_statistics(hours: int = Query(default=24, le=168), current_user: User = Depends(get_current_user)):
    """Get logging statistics."""
    try:
        stats = await security_logger.get_event_statistics(hours=hours)
        return stats
    except Exception as e:
        logger.error(f"Statistics error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# Reports Routes
@router.get("/reports/executive")
async def generate_executive_report(current_user: User = Depends(get_current_user)):
    """Generate executive summary report."""
    try:
        stats = await security_logger.get_event_statistics(hours=168)
        forecast = await predictive_analytics.get_risk_forecast(days=7)

        return {
            "report_type": "executive_summary",
            "generated_at": datetime.utcnow().isoformat(),
            "period": "Last 7 days",
            "highlights": {
                "total_security_events": stats.get('total_events', 0),
                "critical_incidents": stats.get('by_severity', {}).get('critical', 0),
                "risk_level": forecast.get('risk_level', 'unknown'),
                "risk_score": forecast.get('overall_risk_score', 0)
            },
            "events_by_category": stats.get('by_category', {}),
            "events_by_severity": stats.get('by_severity', {}),
            "top_threat_sources": stats.get('top_source_ips', {}),
            "recommendations": forecast.get('recommendations', [])
        }
    except Exception as e:
        logger.error(f"Report generation error: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# Database Routes with Pagination
# ============================================================================

def create_pagination_meta(page: int, per_page: int, total: int) -> PaginationMeta:
    """Create pagination metadata."""
    total_pages = (total + per_page - 1) // per_page if per_page > 0 else 0
    return PaginationMeta(
        page=page,
        per_page=per_page,
        total_items=total,
        total_pages=total_pages,
        has_next=page < total_pages,
        has_prev=page > 1
    )


# Network Devices - Database Routes
@router.get("/db/network-devices", response_model=PaginatedResponse)
async def get_network_devices_db(
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=20, ge=1, le=100),
    status: Optional[str] = None,
    device_type: Optional[str] = None,
    search: Optional[str] = None,
    current_user: User = Depends(get_current_user)
):
    """Get network devices from database with pagination."""
    async with async_session_maker() as session:
        query = select(NetworkDevice)
        count_query = select(func.count(NetworkDevice.id))

        if status:
            query = query.where(NetworkDevice.status == status)
            count_query = count_query.where(NetworkDevice.status == status)
        if device_type:
            query = query.where(NetworkDevice.device_type == device_type)
            count_query = count_query.where(NetworkDevice.device_type == device_type)
        if search:
            search_filter = f"%{search}%"
            query = query.where(
                (NetworkDevice.ip_address.ilike(search_filter)) |
                (NetworkDevice.hostname.ilike(search_filter)) |
                (NetworkDevice.location.ilike(search_filter))
            )
            count_query = count_query.where(
                (NetworkDevice.ip_address.ilike(search_filter)) |
                (NetworkDevice.hostname.ilike(search_filter)) |
                (NetworkDevice.location.ilike(search_filter))
            )

        total = (await session.execute(count_query)).scalar()
        query = query.order_by(desc(NetworkDevice.last_seen))
        query = query.offset((page - 1) * per_page).limit(per_page)

        result = await session.execute(query)
        devices = result.scalars().all()

        return PaginatedResponse(
            data=[NetworkDeviceResponse.model_validate(d).model_dump() for d in devices],
            meta=create_pagination_meta(page, per_page, total)
        )


# Endpoints - Database Routes
@router.get("/db/endpoints", response_model=PaginatedResponse)
async def get_endpoints_db(
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=20, ge=1, le=100),
    os_name: Optional[str] = None,
    search: Optional[str] = None,
    current_user: User = Depends(get_current_user)
):
    """Get endpoints from database with pagination."""
    async with async_session_maker() as session:
        query = select(Endpoint)
        count_query = select(func.count(Endpoint.id))

        if os_name:
            query = query.where(Endpoint.os_name.ilike(f"%{os_name}%"))
            count_query = count_query.where(Endpoint.os_name.ilike(f"%{os_name}%"))
        if search:
            search_filter = f"%{search}%"
            query = query.where(
                (Endpoint.hostname.ilike(search_filter)) |
                (Endpoint.ip_address.ilike(search_filter))
            )
            count_query = count_query.where(
                (Endpoint.hostname.ilike(search_filter)) |
                (Endpoint.ip_address.ilike(search_filter))
            )

        total = (await session.execute(count_query)).scalar()
        query = query.order_by(desc(Endpoint.updated_at))
        query = query.offset((page - 1) * per_page).limit(per_page)

        result = await session.execute(query)
        endpoints = result.scalars().all()

        return PaginatedResponse(
            data=[EndpointResponse.model_validate(e).model_dump() for e in endpoints],
            meta=create_pagination_meta(page, per_page, total)
        )


# Alerts - Database Routes
@router.get("/db/alerts", response_model=PaginatedResponse)
async def get_alerts_db(
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=20, ge=1, le=100),
    severity: Optional[str] = None,
    status: Optional[str] = None,
    alert_type: Optional[str] = None,
    current_user: User = Depends(get_current_user)
):
    """Get alerts from database with pagination."""
    async with async_session_maker() as session:
        query = select(Alert)
        count_query = select(func.count(Alert.id))

        if severity:
            query = query.where(Alert.severity == SeverityLevel(severity))
            count_query = count_query.where(Alert.severity == SeverityLevel(severity))
        if status:
            query = query.where(Alert.status == AlertStatus(status))
            count_query = count_query.where(Alert.status == AlertStatus(status))
        if alert_type:
            query = query.where(Alert.alert_type == alert_type)
            count_query = count_query.where(Alert.alert_type == alert_type)

        total = (await session.execute(count_query)).scalar()
        query = query.order_by(desc(Alert.created_at))
        query = query.offset((page - 1) * per_page).limit(per_page)

        result = await session.execute(query)
        alerts = result.scalars().all()

        data = []
        for a in alerts:
            data.append({
                "id": a.id,
                "title": a.title,
                "description": a.description,
                "alert_type": a.alert_type,
                "severity": a.severity.value if a.severity else None,
                "status": a.status.value if a.status else None,
                "source_ip": a.source_ip,
                "target_ip": a.target_ip,
                "created_at": a.created_at.isoformat() if a.created_at else None
            })

        return PaginatedResponse(
            data=data,
            meta=create_pagination_meta(page, per_page, total)
        )


# Vulnerabilities - Database Routes
@router.get("/db/vulnerabilities", response_model=PaginatedResponse)
async def get_vulnerabilities_db(
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=20, ge=1, le=100),
    severity: Optional[str] = None,
    patch_available: Optional[bool] = None,
    is_exploited: Optional[bool] = None,
    current_user: User = Depends(get_current_user)
):
    """Get vulnerabilities from database with pagination."""
    async with async_session_maker() as session:
        query = select(Vulnerability)
        count_query = select(func.count(Vulnerability.id))

        if severity:
            query = query.where(Vulnerability.severity == SeverityLevel(severity))
            count_query = count_query.where(Vulnerability.severity == SeverityLevel(severity))
        if patch_available is not None:
            query = query.where(Vulnerability.patch_available == patch_available)
            count_query = count_query.where(Vulnerability.patch_available == patch_available)
        if is_exploited is not None:
            query = query.where(Vulnerability.is_exploited == is_exploited)
            count_query = count_query.where(Vulnerability.is_exploited == is_exploited)

        total = (await session.execute(count_query)).scalar()
        query = query.order_by(desc(Vulnerability.cvss_score))
        query = query.offset((page - 1) * per_page).limit(per_page)

        result = await session.execute(query)
        vulns = result.scalars().all()

        data = []
        for v in vulns:
            data.append({
                "id": v.id,
                "cve_id": v.cve_id,
                "title": v.title,
                "severity": v.severity.value if v.severity else None,
                "cvss_score": v.cvss_score,
                "affected_software": v.affected_software,
                "patch_available": v.patch_available,
                "is_exploited": v.is_exploited,
                "discovered_at": v.discovered_at.isoformat() if v.discovered_at else None
            })

        return PaginatedResponse(
            data=data,
            meta=create_pagination_meta(page, per_page, total)
        )


# Threat Indicators - Database Routes
@router.get("/db/threat-indicators", response_model=PaginatedResponse)
async def get_threat_indicators_db(
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=20, ge=1, le=100),
    indicator_type: Optional[str] = None,
    is_active: Optional[bool] = None,
    search: Optional[str] = None,
    current_user: User = Depends(get_current_user)
):
    """Get threat indicators from database with pagination."""
    async with async_session_maker() as session:
        query = select(ThreatIndicator)
        count_query = select(func.count(ThreatIndicator.id))

        if indicator_type:
            query = query.where(ThreatIndicator.indicator_type == indicator_type)
            count_query = count_query.where(ThreatIndicator.indicator_type == indicator_type)
        if is_active is not None:
            query = query.where(ThreatIndicator.is_active == is_active)
            count_query = count_query.where(ThreatIndicator.is_active == is_active)
        if search:
            query = query.where(ThreatIndicator.indicator_value.ilike(f"%{search}%"))
            count_query = count_query.where(ThreatIndicator.indicator_value.ilike(f"%{search}%"))

        total = (await session.execute(count_query)).scalar()
        query = query.order_by(desc(ThreatIndicator.last_seen))
        query = query.offset((page - 1) * per_page).limit(per_page)

        result = await session.execute(query)
        indicators = result.scalars().all()

        return PaginatedResponse(
            data=[ThreatIndicatorResponse.model_validate(i).model_dump() for i in indicators],
            meta=create_pagination_meta(page, per_page, total)
        )


# Email Threats - Database Routes
@router.get("/db/email-threats", response_model=PaginatedResponse)
async def get_email_threats_db(
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=20, ge=1, le=100),
    threat_type: Optional[str] = None,
    current_user: User = Depends(get_current_user)
):
    """Get email threats from database with pagination."""
    async with async_session_maker() as session:
        query = select(EmailThreat)
        count_query = select(func.count(EmailThreat.id))

        if threat_type:
            query = query.where(EmailThreat.threat_type == threat_type)
            count_query = count_query.where(EmailThreat.threat_type == threat_type)

        total = (await session.execute(count_query)).scalar()
        query = query.order_by(desc(EmailThreat.detected_at))
        query = query.offset((page - 1) * per_page).limit(per_page)

        result = await session.execute(query)
        threats = result.scalars().all()

        return PaginatedResponse(
            data=[EmailThreatResponse.model_validate(t).model_dump() for t in threats],
            meta=create_pagination_meta(page, per_page, total)
        )


# Malware Detections - Database Routes
@router.get("/db/malware-detections", response_model=PaginatedResponse)
async def get_malware_detections_db(
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=20, ge=1, le=100),
    malware_type: Optional[str] = None,
    is_resolved: Optional[bool] = None,
    current_user: User = Depends(get_current_user)
):
    """Get malware detections from database with pagination."""
    async with async_session_maker() as session:
        query = select(MalwareDetection)
        count_query = select(func.count(MalwareDetection.id))

        if malware_type:
            query = query.where(MalwareDetection.malware_type == malware_type)
            count_query = count_query.where(MalwareDetection.malware_type == malware_type)
        if is_resolved is not None:
            query = query.where(MalwareDetection.is_resolved == is_resolved)
            count_query = count_query.where(MalwareDetection.is_resolved == is_resolved)

        total = (await session.execute(count_query)).scalar()
        query = query.order_by(desc(MalwareDetection.detected_at))
        query = query.offset((page - 1) * per_page).limit(per_page)

        result = await session.execute(query)
        detections = result.scalars().all()

        data = []
        for d in detections:
            data.append({
                "id": d.id,
                "malware_name": d.malware_name,
                "malware_type": d.malware_type,
                "file_path": d.file_path,
                "severity": d.severity.value if d.severity else None,
                "action_taken": d.action_taken,
                "is_resolved": d.is_resolved,
                "detected_at": d.detected_at.isoformat() if d.detected_at else None
            })

        return PaginatedResponse(
            data=data,
            meta=create_pagination_meta(page, per_page, total)
        )


# Incidents - Database Routes
@router.get("/db/incidents", response_model=PaginatedResponse)
async def get_incidents_db(
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=20, ge=1, le=100),
    severity: Optional[str] = None,
    status: Optional[str] = None,
    current_user: User = Depends(get_current_user)
):
    """Get incidents from database with pagination."""
    async with async_session_maker() as session:
        query = select(Incident)
        count_query = select(func.count(Incident.id))

        if severity:
            query = query.where(Incident.severity == SeverityLevel(severity))
            count_query = count_query.where(Incident.severity == SeverityLevel(severity))
        if status:
            query = query.where(Incident.status == status)
            count_query = count_query.where(Incident.status == status)

        total = (await session.execute(count_query)).scalar()
        query = query.order_by(desc(Incident.created_at))
        query = query.offset((page - 1) * per_page).limit(per_page)

        result = await session.execute(query)
        incidents = result.scalars().all()

        data = []
        for i in incidents:
            data.append({
                "id": i.id,
                "title": i.title,
                "description": i.description,
                "severity": i.severity.value if i.severity else None,
                "status": i.status,
                "affected_systems": i.affected_systems,
                "created_at": i.created_at.isoformat() if i.created_at else None,
                "resolved_at": i.resolved_at.isoformat() if i.resolved_at else None
            })

        return PaginatedResponse(
            data=data,
            meta=create_pagination_meta(page, per_page, total)
        )


# Anomaly Detections - Database Routes
@router.get("/db/anomaly-detections", response_model=PaginatedResponse)
async def get_anomaly_detections_db(
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=20, ge=1, le=100),
    detection_type: Optional[str] = None,
    is_confirmed_threat: Optional[bool] = None,
    current_user: User = Depends(get_current_user)
):
    """Get AI anomaly detections from database with pagination."""
    async with async_session_maker() as session:
        query = select(AnomalyDetection)
        count_query = select(func.count(AnomalyDetection.id))

        if detection_type:
            query = query.where(AnomalyDetection.detection_type == detection_type)
            count_query = count_query.where(AnomalyDetection.detection_type == detection_type)
        if is_confirmed_threat is not None:
            query = query.where(AnomalyDetection.is_confirmed_threat == is_confirmed_threat)
            count_query = count_query.where(AnomalyDetection.is_confirmed_threat == is_confirmed_threat)

        total = (await session.execute(count_query)).scalar()
        query = query.order_by(desc(AnomalyDetection.detected_at))
        query = query.offset((page - 1) * per_page).limit(per_page)

        result = await session.execute(query)
        detections = result.scalars().all()

        return PaginatedResponse(
            data=[AnomalyDetectionResponse.model_validate(d).model_dump() for d in detections],
            meta=create_pagination_meta(page, per_page, total)
        )


# Dashboard Summary from Database
@router.get("/db/dashboard/summary")
async def get_db_dashboard_summary(current_user: User = Depends(get_current_user)):
    """Get dashboard summary from database."""
    async with async_session_maker() as session:
        # Get counts
        total_alerts = (await session.execute(select(func.count(Alert.id)))).scalar()
        critical_alerts = (await session.execute(
            select(func.count(Alert.id)).where(Alert.severity == SeverityLevel.CRITICAL)
        )).scalar()
        high_alerts = (await session.execute(
            select(func.count(Alert.id)).where(Alert.severity == SeverityLevel.HIGH)
        )).scalar()
        new_alerts = (await session.execute(
            select(func.count(Alert.id)).where(Alert.status == AlertStatus.NEW)
        )).scalar()
        total_endpoints = (await session.execute(select(func.count(Endpoint.id)))).scalar()
        total_devices = (await session.execute(select(func.count(NetworkDevice.id)))).scalar()
        total_vulnerabilities = (await session.execute(select(func.count(Vulnerability.id)))).scalar()
        unpatched_vulns = (await session.execute(
            select(func.count(Vulnerability.id)).where(Vulnerability.patch_available == False)
        )).scalar()
        active_threats = (await session.execute(
            select(func.count(ThreatIndicator.id)).where(ThreatIndicator.is_active == True)
        )).scalar()
        open_incidents = (await session.execute(
            select(func.count(Incident.id)).where(Incident.status.in_(["open", "investigating"]))
        )).scalar()
        malware_detected = (await session.execute(select(func.count(MalwareDetection.id)))).scalar()
        email_threats_blocked = (await session.execute(select(func.count(EmailThreat.id)))).scalar()

        # Calculate risk score
        risk_score = min(100, (
            (critical_alerts * 10) +
            (high_alerts * 5) +
            (new_alerts * 2) +
            (unpatched_vulns * 3) +
            (open_incidents * 8)
        ))

        return {
            "total_alerts": total_alerts,
            "critical_alerts": critical_alerts,
            "high_alerts": high_alerts,
            "new_alerts": new_alerts,
            "total_endpoints": total_endpoints,
            "total_network_devices": total_devices,
            "total_vulnerabilities": total_vulnerabilities,
            "unpatched_vulnerabilities": unpatched_vulns,
            "active_threat_indicators": active_threats,
            "open_incidents": open_incidents,
            "malware_detected": malware_detected,
            "email_threats_blocked": email_threats_blocked,
            "risk_score": risk_score,
            "risk_level": "critical" if risk_score >= 80 else "high" if risk_score >= 60 else "medium" if risk_score >= 40 else "low"
        }


# Export Routes
@router.get("/export/alerts")
async def export_alerts_csv(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    current_user: User = Depends(get_current_user)
):
    """Export alerts to CSV."""
    async with async_session_maker() as session:
        query = select(Alert)
        if severity:
            query = query.where(Alert.severity == SeverityLevel(severity))
        if status:
            query = query.where(Alert.status == AlertStatus(status))
        query = query.order_by(desc(Alert.created_at))

        result = await session.execute(query)
        alerts = result.scalars().all()

        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["ID", "Title", "Type", "Severity", "Status", "Source IP", "Target IP", "Created At"])

        for a in alerts:
            writer.writerow([
                a.id, a.title, a.alert_type,
                a.severity.value if a.severity else "",
                a.status.value if a.status else "",
                a.source_ip, a.target_ip,
                a.created_at.isoformat() if a.created_at else ""
            ])

        output.seek(0)
        return StreamingResponse(
            iter([output.getvalue()]),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=alerts_export.csv"}
        )


@router.get("/export/vulnerabilities")
async def export_vulnerabilities_csv(
    severity: Optional[str] = None,
    current_user: User = Depends(get_current_user)
):
    """Export vulnerabilities to CSV."""
    async with async_session_maker() as session:
        query = select(Vulnerability)
        if severity:
            query = query.where(Vulnerability.severity == SeverityLevel(severity))
        query = query.order_by(desc(Vulnerability.cvss_score))

        result = await session.execute(query)
        vulns = result.scalars().all()

        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["ID", "CVE ID", "Title", "Severity", "CVSS Score", "Software", "Patch Available", "Exploited", "Discovered"])

        for v in vulns:
            writer.writerow([
                v.id, v.cve_id, v.title,
                v.severity.value if v.severity else "",
                v.cvss_score, v.affected_software,
                v.patch_available, v.is_exploited,
                v.discovered_at.isoformat() if v.discovered_at else ""
            ])

        output.seek(0)
        return StreamingResponse(
            iter([output.getvalue()]),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=vulnerabilities_export.csv"}
        )


@router.get("/export/network-devices")
async def export_network_devices_csv(current_user: User = Depends(get_current_user)):
    """Export network devices to CSV."""
    async with async_session_maker() as session:
        query = select(NetworkDevice).order_by(desc(NetworkDevice.last_seen))
        result = await session.execute(query)
        devices = result.scalars().all()

        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["ID", "IP Address", "MAC Address", "Hostname", "Type", "OS", "Location", "Status", "Last Seen"])

        for d in devices:
            writer.writerow([
                d.id, d.ip_address, d.mac_address, d.hostname,
                d.device_type, d.os_info, d.location, d.status,
                d.last_seen.isoformat() if d.last_seen else ""
            ])

        output.seek(0)
        return StreamingResponse(
            iter([output.getvalue()]),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=network_devices_export.csv"}
        )


# ============================================================================
# Settings Management Routes
# ============================================================================

class SettingsUpdate(BaseModel):
    settings: dict


@router.get("/settings")
async def get_all_settings(current_user: User = Depends(get_current_user)):
    """Get all system settings."""
    from database.models import SystemConfig
    async with async_session_maker() as session:
        result = await session.execute(select(SystemConfig))
        configs = result.scalars().all()
        return {config.key: config.value for config in configs}


@router.get("/settings/{key}")
async def get_setting(key: str, current_user: User = Depends(get_current_user)):
    """Get a specific setting by key."""
    from database.models import SystemConfig
    async with async_session_maker() as session:
        result = await session.execute(
            select(SystemConfig).where(SystemConfig.key == key)
        )
        config = result.scalar_one_or_none()
        if not config:
            raise HTTPException(status_code=404, detail="Setting not found")
        return {"key": config.key, "value": config.value, "description": config.description}


@router.put("/settings/{key}")
async def update_setting(
    key: str,
    value: dict,
    current_user: User = Depends(get_current_user)
):
    """Update a specific setting."""
    from database.models import SystemConfig
    async with async_session_maker() as session:
        result = await session.execute(
            select(SystemConfig).where(SystemConfig.key == key)
        )
        config = result.scalar_one_or_none()

        if config:
            config.value = value.get("value")
            config.updated_by = current_user.id
        else:
            config = SystemConfig(
                key=key,
                value=value.get("value"),
                description=value.get("description", ""),
                updated_by=current_user.id
            )
            session.add(config)

        await session.commit()
        return {"message": "Setting updated", "key": key}


@router.post("/settings/bulk")
async def update_settings_bulk(
    settings: SettingsUpdate,
    current_user: User = Depends(get_current_user)
):
    """Update multiple settings at once."""
    from database.models import SystemConfig
    async with async_session_maker() as session:
        for key, value in settings.settings.items():
            result = await session.execute(
                select(SystemConfig).where(SystemConfig.key == key)
            )
            config = result.scalar_one_or_none()

            if config:
                config.value = value
                config.updated_by = current_user.id
            else:
                config = SystemConfig(
                    key=key,
                    value=value,
                    updated_by=current_user.id
                )
                session.add(config)

        await session.commit()
        return {"message": "Settings updated", "count": len(settings.settings)}


# ============================================================================
# User Management Routes (Admin)
# ============================================================================

@router.get("/admin/users")
async def get_all_users(
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=20, ge=1, le=100),
    current_user: User = Depends(get_current_user)
):
    """Get all users (admin only)."""
    if current_user.role.value not in ['admin', 'super_admin']:
        raise HTTPException(status_code=403, detail="Admin access required")

    async with async_session_maker() as session:
        count_query = select(func.count(User.id))
        total = (await session.execute(count_query)).scalar()

        query = select(User).order_by(desc(User.created_at))
        query = query.offset((page - 1) * per_page).limit(per_page)

        result = await session.execute(query)
        users = result.scalars().all()

        return {
            "data": [
                {
                    "id": u.id,
                    "username": u.username,
                    "email": u.email,
                    "full_name": u.full_name,
                    "role": u.role.value,
                    "department": u.department,
                    "is_active": u.is_active,
                    "created_at": u.created_at.isoformat() if u.created_at else None,
                    "last_login": u.last_login.isoformat() if u.last_login else None
                }
                for u in users
            ],
            "meta": create_pagination_meta(page, per_page, total)
        }


@router.put("/admin/users/{user_id}/role")
async def update_user_role(
    user_id: int,
    role: str,
    current_user: User = Depends(get_current_user)
):
    """Update user role (admin only)."""
    from database.models import UserRole
    if current_user.role.value not in ['admin', 'super_admin']:
        raise HTTPException(status_code=403, detail="Admin access required")

    async with async_session_maker() as session:
        result = await session.execute(select(User).where(User.id == user_id))
        user = result.scalar_one_or_none()

        if not user:
            raise HTTPException(status_code=404, detail="User not found")

        try:
            user.role = UserRole(role)
            await session.commit()
            return {"message": "Role updated", "user_id": user_id, "new_role": role}
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid role")


@router.put("/admin/users/{user_id}/status")
async def update_user_status(
    user_id: int,
    is_active: bool,
    current_user: User = Depends(get_current_user)
):
    """Enable/disable user (admin only)."""
    if current_user.role.value not in ['admin', 'super_admin']:
        raise HTTPException(status_code=403, detail="Admin access required")

    async with async_session_maker() as session:
        result = await session.execute(select(User).where(User.id == user_id))
        user = result.scalar_one_or_none()

        if not user:
            raise HTTPException(status_code=404, detail="User not found")

        user.is_active = is_active
        await session.commit()
        return {"message": "Status updated", "user_id": user_id, "is_active": is_active}


@router.get("/export/report")
async def export_full_report_json(current_user: User = Depends(get_current_user)):
    """Export full security report as JSON."""
    async with async_session_maker() as session:
        # Get summary data
        summary = {
            "generated_at": datetime.utcnow().isoformat(),
            "total_alerts": (await session.execute(select(func.count(Alert.id)))).scalar(),
            "total_endpoints": (await session.execute(select(func.count(Endpoint.id)))).scalar(),
            "total_vulnerabilities": (await session.execute(select(func.count(Vulnerability.id)))).scalar(),
            "total_incidents": (await session.execute(select(func.count(Incident.id)))).scalar(),
        }

        # Get severity distribution
        severity_dist = {}
        for sev in SeverityLevel:
            count = (await session.execute(
                select(func.count(Alert.id)).where(Alert.severity == sev)
            )).scalar()
            severity_dist[sev.value] = count

        # Get recent critical alerts
        critical_alerts_query = select(Alert).where(
            Alert.severity == SeverityLevel.CRITICAL
        ).order_by(desc(Alert.created_at)).limit(10)
        critical_result = await session.execute(critical_alerts_query)
        critical_alerts = [
            {"id": a.id, "title": a.title, "created_at": a.created_at.isoformat()}
            for a in critical_result.scalars().all()
        ]

        report = {
            "report_type": "security_summary",
            "summary": summary,
            "severity_distribution": severity_dist,
            "recent_critical_alerts": critical_alerts
        }

        output = json.dumps(report, indent=2)
        return StreamingResponse(
            iter([output]),
            media_type="application/json",
            headers={"Content-Disposition": "attachment; filename=security_report.json"}
        )


# ============================================================================
# Notification Routes
# ============================================================================

class TestNotificationRequest(BaseModel):
    channel: str = "all"  # "all", "email", "slack"


@router.post("/notifications/test")
async def test_notifications(
    request: TestNotificationRequest,
    current_user: User = Depends(get_current_user)
):
    """Send test notifications to verify configuration."""
    if current_user.role.value not in ['admin', 'super_admin']:
        raise HTTPException(status_code=403, detail="Admin access required")

    async with async_session_maker() as session:
        results = await notification_service.send_test_notification(session, request.channel)
        return {
            "message": "Test notification sent",
            "results": results
        }


@router.post("/notifications/send-alert/{alert_id}")
async def send_alert_notification(
    alert_id: int,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user)
):
    """Manually trigger notification for a specific alert."""
    async with async_session_maker() as session:
        result = await session.execute(select(Alert).where(Alert.id == alert_id))
        alert = result.scalar_one_or_none()

        if not alert:
            raise HTTPException(status_code=404, detail="Alert not found")

        results = await notification_service.notify_alert(session, alert)
        return {
            "message": "Notification sent",
            "alert_id": alert_id,
            "results": results
        }


@router.post("/notifications/invalidate-cache")
async def invalidate_notification_cache(current_user: User = Depends(get_current_user)):
    """Invalidate the notification settings cache."""
    if current_user.role.value not in ['admin', 'super_admin']:
        raise HTTPException(status_code=403, detail="Admin access required")

    notification_service.invalidate_cache()
    return {"message": "Notification settings cache invalidated"}


# Create Alert with Notifications
class CreateAlertRequest(BaseModel):
    title: str
    description: Optional[str] = None
    alert_type: Optional[str] = None
    severity: str = "medium"
    source_ip: Optional[str] = None
    target_ip: Optional[str] = None
    send_notification: bool = True


@router.post("/alerts/create")
async def create_alert_with_notification(
    request: CreateAlertRequest,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user)
):
    """Create a new alert and optionally send notifications."""
    async with async_session_maker() as session:
        alert = Alert(
            title=request.title,
            description=request.description,
            alert_type=request.alert_type,
            severity=SeverityLevel(request.severity),
            status=AlertStatus.NEW,
            source_ip=request.source_ip,
            target_ip=request.target_ip,
            created_at=datetime.utcnow()
        )
        session.add(alert)
        await session.commit()
        await session.refresh(alert)

        notification_results = {"email": False, "slack": False, "websocket": False}

        # Broadcast via WebSocket
        try:
            await ws_manager.broadcast_alert({
                "id": alert.id,
                "title": alert.title,
                "description": alert.description,
                "severity": request.severity,
                "alert_type": request.alert_type,
                "source_ip": request.source_ip,
                "target_ip": request.target_ip,
                "status": "new",
                "created_at": alert.created_at.isoformat()
            })
            notification_results["websocket"] = True
        except Exception as e:
            logger.error(f"WebSocket broadcast error: {e}")

        # Send notifications if enabled
        if request.send_notification:
            notif_results = await notification_service.notify_alert(session, alert)
            notification_results["email"] = notif_results.get("email", False)
            notification_results["slack"] = notif_results.get("slack", False)

        return {
            "message": "Alert created",
            "alert_id": alert.id,
            "notifications_sent": notification_results
        }
