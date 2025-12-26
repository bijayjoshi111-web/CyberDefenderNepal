import json
import asyncio
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, asdict
from pathlib import Path
from enum import Enum
from loguru import logger
import aiofiles


class EventSeverity(Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EventCategory(Enum):
    NETWORK = "network"
    ENDPOINT = "endpoint"
    EMAIL = "email"
    AUTHENTICATION = "authentication"
    MALWARE = "malware"
    POLICY = "policy"
    SYSTEM = "system"
    USER_ACTIVITY = "user_activity"


@dataclass
class SecurityEvent:
    """A security event to be logged."""
    event_id: str
    timestamp: datetime
    category: EventCategory
    severity: EventSeverity
    source: str
    source_ip: Optional[str]
    destination_ip: Optional[str]
    user: Optional[str]
    action: str
    description: str
    raw_data: Optional[Dict] = None
    indicators: Optional[List[str]] = None
    mitre_tactics: Optional[List[str]] = None
    mitre_techniques: Optional[List[str]] = None

    def to_dict(self) -> Dict:
        """Convert to dictionary."""
        data = {
            "event_id": self.event_id,
            "timestamp": self.timestamp.isoformat(),
            "category": self.category.value,
            "severity": self.severity.value,
            "source": self.source,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "user": self.user,
            "action": self.action,
            "description": self.description,
            "raw_data": self.raw_data,
            "indicators": self.indicators,
            "mitre_tactics": self.mitre_tactics,
            "mitre_techniques": self.mitre_techniques
        }
        return data


class SecurityLogger:
    """Centralized security event logging system."""

    def __init__(
        self,
        log_dir: str = "data/logs",
        max_file_size_mb: int = 100,
        retention_days: int = 90
    ):
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(parents=True, exist_ok=True)

        self.max_file_size = max_file_size_mb * 1024 * 1024
        self.retention_days = retention_days

        self._event_buffer: List[SecurityEvent] = []
        self._buffer_lock = asyncio.Lock()
        self._flush_interval = 5
        self._event_counter = 0

        self._alert_callbacks: List[callable] = []

        self._current_log_file: Optional[Path] = None
        self._current_file_size = 0

    def _generate_event_id(self) -> str:
        """Generate unique event ID."""
        self._event_counter += 1
        timestamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
        return f"EVT-{timestamp}-{self._event_counter:06d}"

    def _get_log_file(self) -> Path:
        """Get current log file path, rotating if necessary."""
        date_str = datetime.utcnow().strftime("%Y-%m-%d")
        base_name = f"security_events_{date_str}"

        if self._current_log_file:
            if self._current_log_file.stem.startswith(base_name):
                if self._current_file_size < self.max_file_size:
                    return self._current_log_file

        log_files = list(self.log_dir.glob(f"{base_name}*.jsonl"))
        if log_files:
            latest = max(log_files, key=lambda p: p.stat().st_size if p.exists() else 0)
            if latest.stat().st_size < self.max_file_size:
                self._current_log_file = latest
                self._current_file_size = latest.stat().st_size
                return latest

        counter = len(log_files) + 1
        new_file = self.log_dir / f"{base_name}_{counter:03d}.jsonl"
        self._current_log_file = new_file
        self._current_file_size = 0
        return new_file

    async def log_event(
        self,
        category: EventCategory,
        severity: EventSeverity,
        source: str,
        action: str,
        description: str,
        source_ip: str = None,
        destination_ip: str = None,
        user: str = None,
        raw_data: Dict = None,
        indicators: List[str] = None,
        mitre_tactics: List[str] = None,
        mitre_techniques: List[str] = None
    ) -> str:
        """Log a security event."""
        event = SecurityEvent(
            event_id=self._generate_event_id(),
            timestamp=datetime.utcnow(),
            category=category,
            severity=severity,
            source=source,
            source_ip=source_ip,
            destination_ip=destination_ip,
            user=user,
            action=action,
            description=description,
            raw_data=raw_data,
            indicators=indicators,
            mitre_tactics=mitre_tactics,
            mitre_techniques=mitre_techniques
        )

        async with self._buffer_lock:
            self._event_buffer.append(event)

        if severity in [EventSeverity.HIGH, EventSeverity.CRITICAL]:
            await self._trigger_alerts(event)
            await self._flush_buffer()

        return event.event_id

    async def _flush_buffer(self):
        """Flush event buffer to disk."""
        async with self._buffer_lock:
            if not self._event_buffer:
                return

            events_to_write = self._event_buffer.copy()
            self._event_buffer.clear()

        log_file = self._get_log_file()

        try:
            async with aiofiles.open(log_file, 'a') as f:
                for event in events_to_write:
                    line = json.dumps(event.to_dict()) + "\n"
                    await f.write(line)
                    self._current_file_size += len(line.encode())

            logger.debug(f"Flushed {len(events_to_write)} events to {log_file}")
        except Exception as e:
            logger.error(f"Error writing events to log: {e}")
            async with self._buffer_lock:
                self._event_buffer = events_to_write + self._event_buffer

    async def _trigger_alerts(self, event: SecurityEvent):
        """Trigger alert callbacks for high severity events."""
        for callback in self._alert_callbacks:
            try:
                if asyncio.iscoroutinefunction(callback):
                    await callback(event)
                else:
                    callback(event)
            except Exception as e:
                logger.error(f"Error in alert callback: {e}")

    def register_alert_callback(self, callback: callable):
        """Register a callback for high severity events."""
        self._alert_callbacks.append(callback)

    async def start_background_flush(self):
        """Start background task to periodically flush buffer."""
        while True:
            await asyncio.sleep(self._flush_interval)
            await self._flush_buffer()

    async def query_events(
        self,
        start_time: datetime = None,
        end_time: datetime = None,
        category: EventCategory = None,
        severity: EventSeverity = None,
        source_ip: str = None,
        limit: int = 1000
    ) -> List[Dict]:
        """Query logged events with filters."""
        events = []

        if start_time is None:
            start_time = datetime.utcnow() - timedelta(days=7)
        if end_time is None:
            end_time = datetime.utcnow()

        log_files = sorted(self.log_dir.glob("security_events_*.jsonl"))

        for log_file in reversed(log_files):
            try:
                async with aiofiles.open(log_file, 'r') as f:
                    async for line in f:
                        try:
                            event = json.loads(line.strip())

                            event_time = datetime.fromisoformat(event['timestamp'])
                            if event_time < start_time or event_time > end_time:
                                continue

                            if category and event['category'] != category.value:
                                continue
                            if severity and event['severity'] != severity.value:
                                continue
                            if source_ip and event.get('source_ip') != source_ip:
                                continue

                            events.append(event)

                            if len(events) >= limit:
                                return events

                        except json.JSONDecodeError:
                            continue

            except Exception as e:
                logger.error(f"Error reading log file {log_file}: {e}")

        return events

    async def get_event_statistics(
        self,
        hours: int = 24
    ) -> Dict:
        """Get event statistics for the specified time period."""
        start_time = datetime.utcnow() - timedelta(hours=hours)
        events = await self.query_events(start_time=start_time, limit=100000)

        stats = {
            "total_events": len(events),
            "by_severity": {},
            "by_category": {},
            "by_hour": {},
            "top_source_ips": {},
            "critical_events": []
        }

        for event in events:
            severity = event['severity']
            stats["by_severity"][severity] = stats["by_severity"].get(severity, 0) + 1

            category = event['category']
            stats["by_category"][category] = stats["by_category"].get(category, 0) + 1

            hour = event['timestamp'][:13]
            stats["by_hour"][hour] = stats["by_hour"].get(hour, 0) + 1

            source_ip = event.get('source_ip')
            if source_ip:
                stats["top_source_ips"][source_ip] = stats["top_source_ips"].get(source_ip, 0) + 1

            if severity == "critical":
                stats["critical_events"].append(event)

        stats["top_source_ips"] = dict(
            sorted(stats["top_source_ips"].items(), key=lambda x: x[1], reverse=True)[:20]
        )

        return stats

    async def cleanup_old_logs(self):
        """Remove log files older than retention period."""
        cutoff = datetime.utcnow() - timedelta(days=self.retention_days)

        for log_file in self.log_dir.glob("security_events_*.jsonl"):
            try:
                date_str = log_file.stem.split('_')[2]
                file_date = datetime.strptime(date_str, "%Y-%m-%d")

                if file_date < cutoff:
                    log_file.unlink()
                    logger.info(f"Deleted old log file: {log_file}")
            except Exception as e:
                logger.error(f"Error processing log file {log_file}: {e}")

    async def export_events(
        self,
        start_time: datetime,
        end_time: datetime,
        output_file: str,
        format: str = "json"
    ) -> str:
        """Export events to a file."""
        events = await self.query_events(
            start_time=start_time,
            end_time=end_time,
            limit=1000000
        )

        output_path = Path(output_file)

        if format == "json":
            async with aiofiles.open(output_path, 'w') as f:
                await f.write(json.dumps(events, indent=2))
        elif format == "csv":
            import csv
            import io

            output = io.StringIO()
            if events:
                writer = csv.DictWriter(output, fieldnames=events[0].keys())
                writer.writeheader()
                writer.writerows(events)

            async with aiofiles.open(output_path, 'w') as f:
                await f.write(output.getvalue())

        logger.info(f"Exported {len(events)} events to {output_path}")
        return str(output_path)


class AlertManager:
    """Manage and dispatch security alerts."""

    def __init__(self, security_logger: SecurityLogger):
        self.logger = security_logger
        self.alert_rules: List[Dict] = []
        self.suppression_cache: Dict[str, datetime] = {}
        self.suppression_window = timedelta(minutes=5)

    def add_rule(
        self,
        name: str,
        condition: callable,
        severity_threshold: EventSeverity = EventSeverity.HIGH,
        categories: List[EventCategory] = None
    ):
        """Add an alerting rule."""
        self.alert_rules.append({
            "name": name,
            "condition": condition,
            "severity_threshold": severity_threshold,
            "categories": categories
        })

    def should_alert(self, event: SecurityEvent) -> bool:
        """Check if event should trigger an alert."""
        cache_key = f"{event.category.value}:{event.action}:{event.source_ip}"

        if cache_key in self.suppression_cache:
            if datetime.utcnow() - self.suppression_cache[cache_key] < self.suppression_window:
                return False

        for rule in self.alert_rules:
            if rule["categories"] and event.category not in rule["categories"]:
                continue

            severity_order = [EventSeverity.INFO, EventSeverity.LOW,
                           EventSeverity.MEDIUM, EventSeverity.HIGH, EventSeverity.CRITICAL]

            if severity_order.index(event.severity) < severity_order.index(rule["severity_threshold"]):
                continue

            if rule["condition"](event):
                self.suppression_cache[cache_key] = datetime.utcnow()
                return True

        return False
