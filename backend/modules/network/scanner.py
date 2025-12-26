import asyncio
import socket
import struct
from typing import Dict, List, Optional, Tuple
from datetime import datetime
from dataclasses import dataclass, field
from loguru import logger
import ipaddress

try:
    from scapy.all import ARP, Ether, srp, IP, TCP, UDP, ICMP, sniff, conf
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    logger.warning("Scapy not available. Some network scanning features will be limited.")

try:
    import nmap
    NMAP_AVAILABLE = True
except ImportError:
    NMAP_AVAILABLE = False
    logger.warning("Python-nmap not available. Port scanning will be limited.")

import psutil


@dataclass
class NetworkHost:
    ip_address: str
    mac_address: Optional[str] = None
    hostname: Optional[str] = None
    os_guess: Optional[str] = None
    open_ports: List[int] = field(default_factory=list)
    services: Dict[int, str] = field(default_factory=dict)
    first_seen: datetime = field(default_factory=datetime.utcnow)
    last_seen: datetime = field(default_factory=datetime.utcnow)
    is_suspicious: bool = False
    risk_score: float = 0.0


@dataclass
class TrafficData:
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    protocol: str
    packet_size: int
    timestamp: datetime
    flags: Optional[str] = None
    payload_preview: Optional[bytes] = None


class NetworkScanner:
    """Comprehensive network scanning and monitoring module."""

    SUSPICIOUS_PORTS = {
        21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995,
        1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017
    }

    KNOWN_MALICIOUS_PORTS = {
        4444,   # Metasploit default
        5555,   # Android Debug Bridge (commonly exploited)
        6666,   # Various backdoors
        6667,   # IRC (often used by botnets)
        31337,  # Elite hacker port
        12345,  # NetBus trojan
        27374,  # SubSeven trojan
    }

    def __init__(self, monitored_networks: List[str] = None):
        self.monitored_networks = monitored_networks or ["192.168.0.0/24"]
        self.discovered_hosts: Dict[str, NetworkHost] = {}
        self.traffic_buffer: List[TrafficData] = []
        self.is_monitoring = False
        self._packet_callback = None

        if SCAPY_AVAILABLE:
            conf.verb = 0  # Suppress scapy output

    async def discover_hosts_arp(self, network: str) -> List[NetworkHost]:
        """Discover hosts on the network using ARP scanning."""
        if not SCAPY_AVAILABLE:
            logger.error("Scapy not available for ARP scanning")
            return []

        hosts = []
        try:
            logger.info(f"Starting ARP scan on {network}")

            arp_request = ARP(pdst=network)
            broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
            packet = broadcast / arp_request

            result = await asyncio.to_thread(
                lambda: srp(packet, timeout=3, verbose=False)[0]
            )

            for sent, received in result:
                host = NetworkHost(
                    ip_address=received.psrc,
                    mac_address=received.hwsrc,
                    hostname=await self._resolve_hostname(received.psrc),
                    last_seen=datetime.utcnow()
                )

                if host.ip_address in self.discovered_hosts:
                    existing = self.discovered_hosts[host.ip_address]
                    host.first_seen = existing.first_seen
                    host.open_ports = existing.open_ports

                self.discovered_hosts[host.ip_address] = host
                hosts.append(host)

            logger.info(f"Discovered {len(hosts)} hosts on {network}")
            return hosts

        except Exception as e:
            logger.error(f"ARP scan failed: {e}")
            return []

    async def scan_ports(
        self,
        target: str,
        ports: List[int] = None,
        scan_type: str = "tcp_syn"
    ) -> Dict[int, str]:
        """Scan ports on a target host."""
        if ports is None:
            ports = list(self.SUSPICIOUS_PORTS)

        open_ports = {}

        if NMAP_AVAILABLE:
            try:
                nm = nmap.PortScanner()
                port_str = ",".join(map(str, ports))

                scan_args = "-sS" if scan_type == "tcp_syn" else "-sT"

                await asyncio.to_thread(
                    nm.scan,
                    hosts=target,
                    ports=port_str,
                    arguments=scan_args
                )

                if target in nm.all_hosts():
                    for proto in nm[target].all_protocols():
                        for port in nm[target][proto].keys():
                            state = nm[target][proto][port]["state"]
                            if state == "open":
                                service = nm[target][proto][port].get("name", "unknown")
                                open_ports[port] = service

            except Exception as e:
                logger.error(f"Nmap scan failed: {e}")
                open_ports = await self._basic_port_scan(target, ports)
        else:
            open_ports = await self._basic_port_scan(target, ports)

        if target in self.discovered_hosts:
            self.discovered_hosts[target].open_ports = list(open_ports.keys())
            self.discovered_hosts[target].services = open_ports

        return open_ports

    async def _basic_port_scan(
        self,
        target: str,
        ports: List[int],
        timeout: float = 1.0
    ) -> Dict[int, str]:
        """Basic TCP connect port scan."""
        open_ports = {}

        async def check_port(port: int):
            try:
                conn = asyncio.open_connection(target, port)
                reader, writer = await asyncio.wait_for(conn, timeout=timeout)
                writer.close()
                await writer.wait_closed()
                return port, self._guess_service(port)
            except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
                return None

        tasks = [check_port(port) for port in ports]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        for result in results:
            if result and not isinstance(result, Exception):
                port, service = result
                open_ports[port] = service

        return open_ports

    def _guess_service(self, port: int) -> str:
        """Guess service based on port number."""
        services = {
            21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
            53: "dns", 80: "http", 110: "pop3", 143: "imap",
            443: "https", 445: "smb", 993: "imaps", 995: "pop3s",
            1433: "mssql", 1521: "oracle", 3306: "mysql",
            3389: "rdp", 5432: "postgresql", 5900: "vnc",
            6379: "redis", 8080: "http-proxy", 27017: "mongodb"
        }
        return services.get(port, "unknown")

    async def _resolve_hostname(self, ip: str) -> Optional[str]:
        """Resolve IP to hostname."""
        try:
            result = await asyncio.to_thread(socket.gethostbyaddr, ip)
            return result[0]
        except (socket.herror, socket.gaierror):
            return None

    async def start_traffic_monitor(self, callback=None):
        """Start monitoring network traffic."""
        if not SCAPY_AVAILABLE:
            logger.error("Scapy not available for traffic monitoring")
            return

        self.is_monitoring = True
        self._packet_callback = callback

        logger.info("Starting network traffic monitoring")

        await asyncio.to_thread(self._sniff_packets)

    def _sniff_packets(self):
        """Sniff network packets (runs in thread)."""
        try:
            sniff(
                prn=self._process_packet,
                store=False,
                stop_filter=lambda x: not self.is_monitoring
            )
        except Exception as e:
            logger.error(f"Packet sniffing error: {e}")

    def _process_packet(self, packet):
        """Process captured packet."""
        try:
            if IP in packet:
                traffic = TrafficData(
                    source_ip=packet[IP].src,
                    destination_ip=packet[IP].dst,
                    source_port=0,
                    destination_port=0,
                    protocol="IP",
                    packet_size=len(packet),
                    timestamp=datetime.utcnow()
                )

                if TCP in packet:
                    traffic.protocol = "TCP"
                    traffic.source_port = packet[TCP].sport
                    traffic.destination_port = packet[TCP].dport
                    traffic.flags = str(packet[TCP].flags)
                elif UDP in packet:
                    traffic.protocol = "UDP"
                    traffic.source_port = packet[UDP].sport
                    traffic.destination_port = packet[UDP].dport
                elif ICMP in packet:
                    traffic.protocol = "ICMP"

                self.traffic_buffer.append(traffic)

                if len(self.traffic_buffer) > 10000:
                    self.traffic_buffer = self.traffic_buffer[-5000:]

                if self._packet_callback:
                    self._packet_callback(traffic)

        except Exception as e:
            logger.debug(f"Packet processing error: {e}")

    def stop_traffic_monitor(self):
        """Stop traffic monitoring."""
        self.is_monitoring = False
        logger.info("Stopped network traffic monitoring")

    async def detect_port_scan(
        self,
        threshold: int = 20,
        time_window: int = 60
    ) -> List[Dict]:
        """Detect potential port scanning activity."""
        detections = []
        now = datetime.utcnow()

        source_port_counts: Dict[str, set] = {}

        for traffic in self.traffic_buffer:
            age = (now - traffic.timestamp).total_seconds()
            if age > time_window:
                continue

            key = f"{traffic.source_ip}->{traffic.destination_ip}"
            if key not in source_port_counts:
                source_port_counts[key] = set()
            source_port_counts[key].add(traffic.destination_port)

        for key, ports in source_port_counts.items():
            if len(ports) >= threshold:
                src, dst = key.split("->")
                detections.append({
                    "type": "port_scan",
                    "source_ip": src,
                    "target_ip": dst,
                    "ports_scanned": len(ports),
                    "severity": "high" if len(ports) > 100 else "medium",
                    "timestamp": now.isoformat()
                })

        return detections

    async def detect_unusual_traffic(self) -> List[Dict]:
        """Detect unusual network traffic patterns."""
        detections = []

        for traffic in self.traffic_buffer[-1000:]:
            if traffic.destination_port in self.KNOWN_MALICIOUS_PORTS:
                detections.append({
                    "type": "suspicious_port",
                    "source_ip": traffic.source_ip,
                    "destination_ip": traffic.destination_ip,
                    "port": traffic.destination_port,
                    "severity": "high",
                    "reason": f"Connection to known malicious port {traffic.destination_port}",
                    "timestamp": traffic.timestamp.isoformat()
                })

            if traffic.protocol == "TCP" and traffic.flags:
                flags = traffic.flags.upper()
                if flags in ["FPU", "FSRPAUEC", "", "S"]:
                    detections.append({
                        "type": "suspicious_flags",
                        "source_ip": traffic.source_ip,
                        "destination_ip": traffic.destination_ip,
                        "flags": flags,
                        "severity": "medium",
                        "reason": f"Unusual TCP flags: {flags}",
                        "timestamp": traffic.timestamp.isoformat()
                    })

        return detections

    def get_network_interfaces(self) -> List[Dict]:
        """Get information about network interfaces."""
        interfaces = []

        for name, addrs in psutil.net_if_addrs().items():
            iface = {"name": name, "addresses": []}

            for addr in addrs:
                addr_info = {
                    "family": str(addr.family),
                    "address": addr.address,
                    "netmask": addr.netmask,
                    "broadcast": addr.broadcast
                }
                iface["addresses"].append(addr_info)

            stats = psutil.net_if_stats().get(name)
            if stats:
                iface["is_up"] = stats.isup
                iface["speed"] = stats.speed
                iface["mtu"] = stats.mtu

            interfaces.append(iface)

        return interfaces

    def get_active_connections(self) -> List[Dict]:
        """Get list of active network connections."""
        connections = []

        for conn in psutil.net_connections(kind='inet'):
            try:
                connection = {
                    "local_address": f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else None,
                    "remote_address": f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else None,
                    "status": conn.status,
                    "pid": conn.pid,
                    "type": "tcp" if conn.type == socket.SOCK_STREAM else "udp"
                }

                if conn.pid:
                    try:
                        proc = psutil.Process(conn.pid)
                        connection["process_name"] = proc.name()
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        connection["process_name"] = "unknown"

                connections.append(connection)
            except Exception:
                continue

        return connections

    async def full_network_scan(self) -> Dict:
        """Perform a comprehensive network scan."""
        results = {
            "timestamp": datetime.utcnow().isoformat(),
            "networks_scanned": [],
            "hosts_discovered": [],
            "suspicious_findings": [],
            "interfaces": self.get_network_interfaces(),
            "active_connections": self.get_active_connections()
        }

        for network in self.monitored_networks:
            try:
                hosts = await self.discover_hosts_arp(network)
                results["networks_scanned"].append(network)

                for host in hosts:
                    open_ports = await self.scan_ports(host.ip_address)

                    suspicious = any(
                        port in self.KNOWN_MALICIOUS_PORTS
                        for port in open_ports.keys()
                    )

                    host_data = {
                        "ip_address": host.ip_address,
                        "mac_address": host.mac_address,
                        "hostname": host.hostname,
                        "open_ports": list(open_ports.keys()),
                        "services": open_ports,
                        "is_suspicious": suspicious
                    }

                    results["hosts_discovered"].append(host_data)

                    if suspicious:
                        results["suspicious_findings"].append({
                            "host": host.ip_address,
                            "reason": "Suspicious ports open",
                            "ports": [p for p in open_ports if p in self.KNOWN_MALICIOUS_PORTS]
                        })

            except Exception as e:
                logger.error(f"Error scanning network {network}: {e}")

        return results
