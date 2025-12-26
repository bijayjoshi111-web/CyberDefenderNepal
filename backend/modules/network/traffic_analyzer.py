import asyncio
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple
from collections import defaultdict
from dataclasses import dataclass, field
import statistics
from loguru import logger

from .scanner import TrafficData


@dataclass
class TrafficStats:
    """Statistics for network traffic analysis."""
    total_packets: int = 0
    total_bytes: int = 0
    unique_sources: set = field(default_factory=set)
    unique_destinations: set = field(default_factory=set)
    protocol_distribution: Dict[str, int] = field(default_factory=dict)
    port_distribution: Dict[int, int] = field(default_factory=dict)
    bytes_per_second: float = 0.0
    packets_per_second: float = 0.0


@dataclass
class BaselineProfile:
    """Baseline traffic profile for anomaly detection."""
    avg_packets_per_minute: float = 0.0
    std_packets_per_minute: float = 0.0
    avg_bytes_per_minute: float = 0.0
    std_bytes_per_minute: float = 0.0
    common_ports: set = field(default_factory=set)
    common_protocols: set = field(default_factory=set)
    typical_connection_count: float = 0.0
    peak_hours: List[int] = field(default_factory=list)
    created_at: datetime = field(default_factory=datetime.utcnow)
    sample_count: int = 0


class TrafficAnalyzer:
    """Advanced network traffic analysis and pattern detection."""

    def __init__(self):
        self.traffic_history: List[TrafficData] = []
        self.baseline: Optional[BaselineProfile] = None
        self.ip_reputation: Dict[str, float] = {}  # IP -> risk score (0-1)
        self.connection_tracker: Dict[str, List[datetime]] = defaultdict(list)
        self.alert_callbacks: List[callable] = []

    def add_traffic(self, traffic: TrafficData):
        """Add traffic data for analysis."""
        self.traffic_history.append(traffic)

        if len(self.traffic_history) > 100000:
            self.traffic_history = self.traffic_history[-50000:]

        conn_key = f"{traffic.source_ip}->{traffic.destination_ip}:{traffic.destination_port}"
        self.connection_tracker[conn_key].append(traffic.timestamp)

    def get_traffic_stats(
        self,
        time_window_minutes: int = 5
    ) -> TrafficStats:
        """Calculate traffic statistics for the given time window."""
        stats = TrafficStats()
        now = datetime.utcnow()
        cutoff = now - timedelta(minutes=time_window_minutes)

        relevant_traffic = [
            t for t in self.traffic_history
            if t.timestamp >= cutoff
        ]

        if not relevant_traffic:
            return stats

        stats.total_packets = len(relevant_traffic)
        stats.total_bytes = sum(t.packet_size for t in relevant_traffic)

        for traffic in relevant_traffic:
            stats.unique_sources.add(traffic.source_ip)
            stats.unique_destinations.add(traffic.destination_ip)

            proto = traffic.protocol
            stats.protocol_distribution[proto] = stats.protocol_distribution.get(proto, 0) + 1

            if traffic.destination_port > 0:
                stats.port_distribution[traffic.destination_port] = \
                    stats.port_distribution.get(traffic.destination_port, 0) + 1

        duration_seconds = time_window_minutes * 60
        stats.bytes_per_second = stats.total_bytes / duration_seconds
        stats.packets_per_second = stats.total_packets / duration_seconds

        return stats

    async def build_baseline(self, hours: int = 24) -> BaselineProfile:
        """Build a baseline profile from historical traffic."""
        cutoff = datetime.utcnow() - timedelta(hours=hours)

        relevant_traffic = [
            t for t in self.traffic_history
            if t.timestamp >= cutoff
        ]

        if len(relevant_traffic) < 100:
            logger.warning("Insufficient traffic data for baseline (need at least 100 samples)")
            return BaselineProfile()

        packets_per_minute = []
        bytes_per_minute = []

        minute_buckets: Dict[str, List[TrafficData]] = defaultdict(list)
        for traffic in relevant_traffic:
            bucket_key = traffic.timestamp.strftime("%Y-%m-%d %H:%M")
            minute_buckets[bucket_key].append(traffic)

        for bucket_key, bucket_traffic in minute_buckets.items():
            packets_per_minute.append(len(bucket_traffic))
            bytes_per_minute.append(sum(t.packet_size for t in bucket_traffic))

        port_counts: Dict[int, int] = defaultdict(int)
        protocol_counts: Dict[str, int] = defaultdict(int)
        hour_counts: Dict[int, int] = defaultdict(int)

        for traffic in relevant_traffic:
            if traffic.destination_port > 0:
                port_counts[traffic.destination_port] += 1
            protocol_counts[traffic.protocol] += 1
            hour_counts[traffic.timestamp.hour] += 1

        common_ports = {
            port for port, count in port_counts.items()
            if count >= len(relevant_traffic) * 0.01
        }

        common_protocols = {
            proto for proto, count in protocol_counts.items()
            if count >= len(relevant_traffic) * 0.05
        }

        sorted_hours = sorted(hour_counts.items(), key=lambda x: x[1], reverse=True)
        peak_hours = [h for h, _ in sorted_hours[:6]]

        unique_connections = len(set(
            f"{t.source_ip}->{t.destination_ip}"
            for t in relevant_traffic
        ))

        self.baseline = BaselineProfile(
            avg_packets_per_minute=statistics.mean(packets_per_minute) if packets_per_minute else 0,
            std_packets_per_minute=statistics.stdev(packets_per_minute) if len(packets_per_minute) > 1 else 0,
            avg_bytes_per_minute=statistics.mean(bytes_per_minute) if bytes_per_minute else 0,
            std_bytes_per_minute=statistics.stdev(bytes_per_minute) if len(bytes_per_minute) > 1 else 0,
            common_ports=common_ports,
            common_protocols=common_protocols,
            typical_connection_count=unique_connections / max(len(minute_buckets), 1),
            peak_hours=peak_hours,
            sample_count=len(relevant_traffic)
        )

        logger.info(f"Built baseline from {len(relevant_traffic)} traffic samples")
        return self.baseline

    async def detect_anomalies(self) -> List[Dict]:
        """Detect anomalies compared to baseline."""
        anomalies = []

        if not self.baseline or self.baseline.sample_count < 100:
            return anomalies

        current_stats = self.get_traffic_stats(time_window_minutes=1)

        if self.baseline.std_packets_per_minute > 0:
            z_score_packets = abs(
                current_stats.total_packets - self.baseline.avg_packets_per_minute
            ) / self.baseline.std_packets_per_minute

            if z_score_packets > 3:
                anomalies.append({
                    "type": "traffic_volume_anomaly",
                    "metric": "packets_per_minute",
                    "current_value": current_stats.total_packets,
                    "baseline_avg": self.baseline.avg_packets_per_minute,
                    "z_score": z_score_packets,
                    "severity": "high" if z_score_packets > 5 else "medium",
                    "timestamp": datetime.utcnow().isoformat()
                })

        if self.baseline.std_bytes_per_minute > 0:
            z_score_bytes = abs(
                current_stats.total_bytes - self.baseline.avg_bytes_per_minute
            ) / self.baseline.std_bytes_per_minute

            if z_score_bytes > 3:
                anomalies.append({
                    "type": "bandwidth_anomaly",
                    "metric": "bytes_per_minute",
                    "current_value": current_stats.total_bytes,
                    "baseline_avg": self.baseline.avg_bytes_per_minute,
                    "z_score": z_score_bytes,
                    "severity": "high" if z_score_bytes > 5 else "medium",
                    "timestamp": datetime.utcnow().isoformat()
                })

        unusual_ports = set(current_stats.port_distribution.keys()) - self.baseline.common_ports
        high_volume_unusual = [
            port for port in unusual_ports
            if current_stats.port_distribution.get(port, 0) > 10
        ]

        if high_volume_unusual:
            anomalies.append({
                "type": "unusual_port_activity",
                "ports": list(high_volume_unusual),
                "severity": "medium",
                "timestamp": datetime.utcnow().isoformat()
            })

        unusual_protocols = set(current_stats.protocol_distribution.keys()) - self.baseline.common_protocols
        if unusual_protocols:
            anomalies.append({
                "type": "unusual_protocol",
                "protocols": list(unusual_protocols),
                "severity": "low",
                "timestamp": datetime.utcnow().isoformat()
            })

        return anomalies

    async def detect_ddos_patterns(
        self,
        time_window_seconds: int = 60,
        threshold_multiplier: float = 10.0
    ) -> List[Dict]:
        """Detect potential DDoS attack patterns."""
        detections = []
        now = datetime.utcnow()
        cutoff = now - timedelta(seconds=time_window_seconds)

        recent_traffic = [t for t in self.traffic_history if t.timestamp >= cutoff]

        if not recent_traffic or not self.baseline:
            return detections

        expected_packets = self.baseline.avg_packets_per_minute * (time_window_seconds / 60)
        if len(recent_traffic) > expected_packets * threshold_multiplier:
            detections.append({
                "type": "potential_ddos",
                "subtype": "volume_flood",
                "packet_count": len(recent_traffic),
                "expected_count": expected_packets,
                "multiplier": len(recent_traffic) / max(expected_packets, 1),
                "severity": "critical",
                "timestamp": now.isoformat()
            })

        dest_counts: Dict[str, int] = defaultdict(int)
        for traffic in recent_traffic:
            dest_counts[traffic.destination_ip] += 1

        for dest_ip, count in dest_counts.items():
            if count > len(recent_traffic) * 0.8:
                unique_sources = len(set(
                    t.source_ip for t in recent_traffic
                    if t.destination_ip == dest_ip
                ))
                if unique_sources > 50:
                    detections.append({
                        "type": "potential_ddos",
                        "subtype": "distributed_attack",
                        "target_ip": dest_ip,
                        "unique_sources": unique_sources,
                        "packet_count": count,
                        "severity": "critical",
                        "timestamp": now.isoformat()
                    })

        syn_packets = [
            t for t in recent_traffic
            if t.protocol == "TCP" and t.flags and "S" in t.flags.upper()
        ]
        if len(syn_packets) > expected_packets * 5:
            detections.append({
                "type": "potential_ddos",
                "subtype": "syn_flood",
                "syn_count": len(syn_packets),
                "severity": "critical",
                "timestamp": now.isoformat()
            })

        return detections

    async def detect_data_exfiltration(
        self,
        threshold_mb: float = 100.0,
        time_window_minutes: int = 10
    ) -> List[Dict]:
        """Detect potential data exfiltration attempts."""
        detections = []
        now = datetime.utcnow()
        cutoff = now - timedelta(minutes=time_window_minutes)

        recent_traffic = [t for t in self.traffic_history if t.timestamp >= cutoff]

        outbound_bytes: Dict[Tuple[str, str], int] = defaultdict(int)
        for traffic in recent_traffic:
            key = (traffic.source_ip, traffic.destination_ip)
            outbound_bytes[key] += traffic.packet_size

        threshold_bytes = threshold_mb * 1024 * 1024

        for (src, dst), total_bytes in outbound_bytes.items():
            if total_bytes > threshold_bytes:
                detections.append({
                    "type": "potential_data_exfiltration",
                    "source_ip": src,
                    "destination_ip": dst,
                    "bytes_transferred": total_bytes,
                    "megabytes": total_bytes / (1024 * 1024),
                    "time_window_minutes": time_window_minutes,
                    "severity": "high",
                    "timestamp": now.isoformat()
                })

        high_port_transfers = [
            t for t in recent_traffic
            if t.destination_port > 10000
        ]
        if high_port_transfers:
            high_port_bytes: Dict[Tuple[str, str], int] = defaultdict(int)
            for traffic in high_port_transfers:
                key = (traffic.source_ip, traffic.destination_ip)
                high_port_bytes[key] += traffic.packet_size

            for (src, dst), total_bytes in high_port_bytes.items():
                if total_bytes > threshold_bytes * 0.5:
                    detections.append({
                        "type": "suspicious_high_port_transfer",
                        "source_ip": src,
                        "destination_ip": dst,
                        "bytes_transferred": total_bytes,
                        "severity": "medium",
                        "timestamp": now.isoformat()
                    })

        return detections

    async def detect_lateral_movement(
        self,
        time_window_minutes: int = 30
    ) -> List[Dict]:
        """Detect potential lateral movement within the network."""
        detections = []
        now = datetime.utcnow()
        cutoff = now - timedelta(minutes=time_window_minutes)

        recent_traffic = [t for t in self.traffic_history if t.timestamp >= cutoff]

        source_destinations: Dict[str, set] = defaultdict(set)
        for traffic in recent_traffic:
            source_destinations[traffic.source_ip].add(traffic.destination_ip)

        for source, destinations in source_destinations.items():
            if len(destinations) > 10:
                admin_ports = {22, 23, 135, 445, 3389, 5985, 5986}
                admin_connections = [
                    t for t in recent_traffic
                    if t.source_ip == source and t.destination_port in admin_ports
                ]

                if admin_connections:
                    detections.append({
                        "type": "potential_lateral_movement",
                        "source_ip": source,
                        "target_count": len(destinations),
                        "targets": list(destinations)[:10],
                        "admin_port_connections": len(admin_connections),
                        "severity": "high",
                        "timestamp": now.isoformat()
                    })

        return detections

    def get_top_talkers(
        self,
        time_window_minutes: int = 5,
        top_n: int = 10
    ) -> Dict:
        """Get top network talkers by traffic volume."""
        cutoff = datetime.utcnow() - timedelta(minutes=time_window_minutes)
        recent_traffic = [t for t in self.traffic_history if t.timestamp >= cutoff]

        source_bytes: Dict[str, int] = defaultdict(int)
        dest_bytes: Dict[str, int] = defaultdict(int)
        connection_counts: Dict[str, int] = defaultdict(int)

        for traffic in recent_traffic:
            source_bytes[traffic.source_ip] += traffic.packet_size
            dest_bytes[traffic.destination_ip] += traffic.packet_size
            connection_counts[f"{traffic.source_ip}->{traffic.destination_ip}"] += 1

        return {
            "top_sources": sorted(
                source_bytes.items(),
                key=lambda x: x[1],
                reverse=True
            )[:top_n],
            "top_destinations": sorted(
                dest_bytes.items(),
                key=lambda x: x[1],
                reverse=True
            )[:top_n],
            "top_connections": sorted(
                connection_counts.items(),
                key=lambda x: x[1],
                reverse=True
            )[:top_n],
            "time_window_minutes": time_window_minutes
        }

    def update_ip_reputation(self, ip: str, risk_delta: float):
        """Update reputation score for an IP address."""
        current = self.ip_reputation.get(ip, 0.5)
        new_score = max(0.0, min(1.0, current + risk_delta))
        self.ip_reputation[ip] = new_score

    def get_high_risk_ips(self, threshold: float = 0.7) -> List[Tuple[str, float]]:
        """Get IPs with high risk scores."""
        return [
            (ip, score) for ip, score in self.ip_reputation.items()
            if score >= threshold
        ]
