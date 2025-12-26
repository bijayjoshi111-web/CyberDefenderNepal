import asyncio
import hashlib
import os
import platform
import subprocess
from datetime import datetime
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, field
from pathlib import Path
from loguru import logger
import psutil


@dataclass
class EndpointInfo:
    """Information about an endpoint system."""
    hostname: str
    ip_address: str
    mac_address: Optional[str] = None
    os_name: str = ""
    os_version: str = ""
    cpu_info: str = ""
    cpu_count: int = 0
    memory_total: int = 0
    memory_available: int = 0
    disk_total: int = 0
    disk_free: int = 0
    uptime_seconds: float = 0.0
    last_boot: Optional[datetime] = None
    users_logged_in: List[str] = field(default_factory=list)
    running_processes: int = 0


@dataclass
class ProcessInfo:
    """Information about a running process."""
    pid: int
    name: str
    username: Optional[str] = None
    cpu_percent: float = 0.0
    memory_percent: float = 0.0
    status: str = ""
    create_time: Optional[datetime] = None
    cmdline: str = ""
    connections: int = 0
    is_suspicious: bool = False
    risk_score: float = 0.0


@dataclass
class SecurityStatus:
    """Security status of an endpoint."""
    antivirus_installed: bool = False
    antivirus_name: Optional[str] = None
    antivirus_updated: bool = False
    firewall_enabled: bool = False
    auto_updates_enabled: bool = False
    disk_encryption: bool = False
    secure_boot: bool = False
    last_security_scan: Optional[datetime] = None
    pending_updates: int = 0
    vulnerabilities_found: int = 0


class EndpointMonitor:
    """Monitor endpoint security and system health."""

    SUSPICIOUS_PROCESS_NAMES = {
        "mimikatz", "pwdump", "fgdump", "gsecdump", "wce",
        "procdump", "lazagne", "meterpreter", "cobalt",
        "empire", "covenant", "rubeus", "kekeo", "bloodhound",
        "sharphound", "powercat", "netcat", "nc", "ncat",
        "socat", "chisel", "plink", "psexec", "paexec"
    }

    SUSPICIOUS_PATHS = [
        "\\temp\\", "\\tmp\\", "/tmp/", "\\appdata\\local\\temp\\",
        "\\users\\public\\", "\\programdata\\", "/dev/shm/"
    ]

    HIGH_RISK_PORTS = {4444, 5555, 6666, 1234, 31337, 8888, 9999}

    def __init__(self):
        self.monitored_processes: Dict[int, ProcessInfo] = {}
        self.baseline_processes: set = set()
        self.alert_callbacks: List[callable] = []
        self.file_hashes: Dict[str, str] = {}

    def get_system_info(self) -> EndpointInfo:
        """Get comprehensive system information."""
        try:
            boot_time = datetime.fromtimestamp(psutil.boot_time())
            memory = psutil.virtual_memory()
            disk = psutil.disk_usage("/")

            users = []
            try:
                for user in psutil.users():
                    users.append(user.name)
            except Exception:
                pass

            hostname = platform.node()
            ip_address = "127.0.0.1"
            mac_address = None

            try:
                import socket
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.connect(("8.8.8.8", 80))
                ip_address = s.getsockname()[0]
                s.close()
            except Exception:
                pass

            try:
                for name, addrs in psutil.net_if_addrs().items():
                    for addr in addrs:
                        if addr.family.name == 'AF_LINK':
                            mac_address = addr.address
                            break
                    if mac_address:
                        break
            except Exception:
                pass

            return EndpointInfo(
                hostname=hostname,
                ip_address=ip_address,
                mac_address=mac_address,
                os_name=platform.system(),
                os_version=platform.version(),
                cpu_info=platform.processor(),
                cpu_count=psutil.cpu_count(),
                memory_total=memory.total,
                memory_available=memory.available,
                disk_total=disk.total,
                disk_free=disk.free,
                uptime_seconds=(datetime.now() - boot_time).total_seconds(),
                last_boot=boot_time,
                users_logged_in=users,
                running_processes=len(psutil.pids())
            )

        except Exception as e:
            logger.error(f"Error getting system info: {e}")
            return EndpointInfo(hostname="unknown", ip_address="unknown")

    def get_running_processes(self) -> List[ProcessInfo]:
        """Get list of all running processes with details."""
        processes = []

        for proc in psutil.process_iter(['pid', 'name', 'username', 'cpu_percent',
                                          'memory_percent', 'status', 'create_time',
                                          'cmdline', 'connections']):
            try:
                pinfo = proc.info
                cmdline = " ".join(pinfo.get('cmdline', []) or [])

                create_time = None
                if pinfo.get('create_time'):
                    create_time = datetime.fromtimestamp(pinfo['create_time'])

                connections = len(pinfo.get('connections', []) or [])

                process = ProcessInfo(
                    pid=pinfo['pid'],
                    name=pinfo['name'] or "unknown",
                    username=pinfo.get('username'),
                    cpu_percent=pinfo.get('cpu_percent', 0) or 0,
                    memory_percent=pinfo.get('memory_percent', 0) or 0,
                    status=pinfo.get('status', ''),
                    create_time=create_time,
                    cmdline=cmdline,
                    connections=connections
                )

                process.is_suspicious, process.risk_score = self._check_process_suspicion(process)
                processes.append(process)

                self.monitored_processes[process.pid] = process

            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        return processes

    def _check_process_suspicion(self, process: ProcessInfo) -> Tuple[bool, float]:
        """Check if a process is suspicious."""
        risk_score = 0.0
        is_suspicious = False

        proc_name_lower = process.name.lower()
        if any(susp in proc_name_lower for susp in self.SUSPICIOUS_PROCESS_NAMES):
            risk_score += 0.8
            is_suspicious = True

        cmdline_lower = process.cmdline.lower()
        if any(path in cmdline_lower for path in self.SUSPICIOUS_PATHS):
            risk_score += 0.3

        suspicious_args = [
            "-enc", "-encodedcommand", "-nop", "-noprofile",
            "-exec bypass", "invoke-", "downloadstring",
            "-windowstyle hidden", "frombase64"
        ]
        if any(arg in cmdline_lower for arg in suspicious_args):
            risk_score += 0.5
            is_suspicious = True

        if process.name.lower() in ["powershell.exe", "cmd.exe", "bash", "sh"]:
            if process.connections > 0:
                risk_score += 0.4
                is_suspicious = True

        if process.name not in self.baseline_processes and self.baseline_processes:
            risk_score += 0.2

        return is_suspicious, min(risk_score, 1.0)

    async def detect_suspicious_processes(self) -> List[Dict]:
        """Detect potentially malicious processes."""
        detections = []
        processes = self.get_running_processes()

        for proc in processes:
            if proc.is_suspicious:
                detections.append({
                    "type": "suspicious_process",
                    "pid": proc.pid,
                    "name": proc.name,
                    "username": proc.username,
                    "cmdline": proc.cmdline[:500],
                    "risk_score": proc.risk_score,
                    "severity": "high" if proc.risk_score > 0.7 else "medium",
                    "timestamp": datetime.utcnow().isoformat()
                })

        return detections

    async def detect_persistence_mechanisms(self) -> List[Dict]:
        """Detect potential persistence mechanisms."""
        detections = []
        system = platform.system()

        if system == "Windows":
            detections.extend(await self._check_windows_persistence())
        elif system == "Linux":
            detections.extend(await self._check_linux_persistence())

        return detections

    async def _check_windows_persistence(self) -> List[Dict]:
        """Check Windows persistence locations."""
        detections = []

        startup_locations = [
            os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
            os.path.expandvars(r"%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
        ]

        for location in startup_locations:
            if os.path.exists(location):
                for item in os.listdir(location):
                    item_path = os.path.join(location, item)
                    if os.path.isfile(item_path):
                        detections.append({
                            "type": "startup_item",
                            "location": location,
                            "item": item,
                            "path": item_path,
                            "severity": "low",
                            "timestamp": datetime.utcnow().isoformat()
                        })

        try:
            import winreg
            run_keys = [
                (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
                (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
                (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
                (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            ]

            for hive, key_path in run_keys:
                try:
                    key = winreg.OpenKey(hive, key_path)
                    i = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(key, i)
                            detections.append({
                                "type": "registry_run_key",
                                "hive": "HKCU" if hive == winreg.HKEY_CURRENT_USER else "HKLM",
                                "key": key_path,
                                "name": name,
                                "value": value,
                                "severity": "medium",
                                "timestamp": datetime.utcnow().isoformat()
                            })
                            i += 1
                        except OSError:
                            break
                    winreg.CloseKey(key)
                except Exception:
                    pass
        except ImportError:
            pass

        return detections

    async def _check_linux_persistence(self) -> List[Dict]:
        """Check Linux persistence locations."""
        detections = []

        cron_locations = [
            "/etc/crontab",
            "/etc/cron.d/",
            "/var/spool/cron/",
            os.path.expanduser("~/.crontab")
        ]

        for location in cron_locations:
            if os.path.exists(location):
                if os.path.isfile(location):
                    detections.append({
                        "type": "cron_file",
                        "path": location,
                        "severity": "low",
                        "timestamp": datetime.utcnow().isoformat()
                    })
                elif os.path.isdir(location):
                    for item in os.listdir(location):
                        detections.append({
                            "type": "cron_entry",
                            "path": os.path.join(location, item),
                            "severity": "low",
                            "timestamp": datetime.utcnow().isoformat()
                        })

        systemd_locations = [
            "/etc/systemd/system/",
            os.path.expanduser("~/.config/systemd/user/")
        ]

        for location in systemd_locations:
            if os.path.exists(location):
                for item in os.listdir(location):
                    if item.endswith(".service"):
                        detections.append({
                            "type": "systemd_service",
                            "path": os.path.join(location, item),
                            "name": item,
                            "severity": "low",
                            "timestamp": datetime.utcnow().isoformat()
                        })

        return detections

    def get_security_status(self) -> SecurityStatus:
        """Get overall security status of the endpoint."""
        status = SecurityStatus()
        system = platform.system()

        if system == "Windows":
            status = self._get_windows_security_status()
        elif system == "Linux":
            status = self._get_linux_security_status()

        return status

    def _get_windows_security_status(self) -> SecurityStatus:
        """Get Windows security status."""
        status = SecurityStatus()

        try:
            result = subprocess.run(
                ["powershell", "-Command",
                 "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Select-Object displayName"],
                capture_output=True, text=True, timeout=10
            )
            if result.returncode == 0 and result.stdout.strip():
                status.antivirus_installed = True
                lines = result.stdout.strip().split('\n')
                for line in lines:
                    if line.strip() and 'displayName' not in line and '---' not in line:
                        status.antivirus_name = line.strip()
                        break
        except Exception:
            pass

        try:
            result = subprocess.run(
                ["netsh", "advfirewall", "show", "allprofiles", "state"],
                capture_output=True, text=True, timeout=10
            )
            if "ON" in result.stdout:
                status.firewall_enabled = True
        except Exception:
            pass

        try:
            import winreg
            key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update"
            )
            value, _ = winreg.QueryValueEx(key, "AUOptions")
            status.auto_updates_enabled = value in [3, 4]
            winreg.CloseKey(key)
        except Exception:
            pass

        return status

    def _get_linux_security_status(self) -> SecurityStatus:
        """Get Linux security status."""
        status = SecurityStatus()

        av_processes = ["clamd", "clamav", "sophos", "eset", "avast"]
        for proc in psutil.process_iter(['name']):
            try:
                if any(av in proc.info['name'].lower() for av in av_processes):
                    status.antivirus_installed = True
                    status.antivirus_name = proc.info['name']
                    break
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        try:
            result = subprocess.run(
                ["systemctl", "is-active", "ufw"],
                capture_output=True, text=True, timeout=5
            )
            if result.stdout.strip() == "active":
                status.firewall_enabled = True
        except Exception:
            pass

        try:
            result = subprocess.run(
                ["systemctl", "is-active", "firewalld"],
                capture_output=True, text=True, timeout=5
            )
            if result.stdout.strip() == "active":
                status.firewall_enabled = True
        except Exception:
            pass

        return status

    async def check_weak_passwords(self) -> List[Dict]:
        """Check for potential weak password configurations."""
        issues = []
        system = platform.system()

        if system == "Linux":
            shadow_file = "/etc/shadow"
            if os.path.exists(shadow_file):
                try:
                    with open(shadow_file, 'r') as f:
                        for line in f:
                            parts = line.strip().split(':')
                            if len(parts) >= 2:
                                username = parts[0]
                                password_hash = parts[1]

                                if password_hash in ["", "*", "!", "!!", "x"]:
                                    continue

                                if password_hash.startswith("$1$"):
                                    issues.append({
                                        "type": "weak_password_hash",
                                        "user": username,
                                        "algorithm": "MD5",
                                        "severity": "high",
                                        "recommendation": "Upgrade to SHA-512 ($6$)",
                                        "timestamp": datetime.utcnow().isoformat()
                                    })
                except PermissionError:
                    pass

        return issues

    async def scan_for_malware_signatures(
        self,
        directories: List[str] = None
    ) -> List[Dict]:
        """Scan directories for known malware signatures."""
        detections = []

        if directories is None:
            if platform.system() == "Windows":
                directories = [
                    os.path.expandvars(r"%TEMP%"),
                    os.path.expandvars(r"%APPDATA%"),
                    os.path.expandvars(r"%LOCALAPPDATA%\Temp"),
                ]
            else:
                directories = ["/tmp", "/var/tmp", os.path.expanduser("~")]

        suspicious_extensions = {
            ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1",
            ".vbs", ".js", ".hta", ".wsf", ".jar"
        }

        for directory in directories:
            if not os.path.exists(directory):
                continue

            try:
                for root, dirs, files in os.walk(directory):
                    dirs[:] = [d for d in dirs if not d.startswith('.')]

                    for file in files[:100]:
                        file_path = os.path.join(root, file)
                        ext = os.path.splitext(file)[1].lower()

                        if ext in suspicious_extensions:
                            try:
                                stat = os.stat(file_path)
                                created = datetime.fromtimestamp(stat.st_ctime)
                                modified = datetime.fromtimestamp(stat.st_mtime)

                                if file.startswith('.') or '\x00' in file:
                                    detections.append({
                                        "type": "suspicious_file",
                                        "path": file_path,
                                        "reason": "Hidden or obfuscated filename",
                                        "severity": "medium",
                                        "timestamp": datetime.utcnow().isoformat()
                                    })

                                age_hours = (datetime.now() - created).total_seconds() / 3600
                                if age_hours < 24 and ext in {".exe", ".dll"}:
                                    detections.append({
                                        "type": "new_executable",
                                        "path": file_path,
                                        "created": created.isoformat(),
                                        "severity": "low",
                                        "timestamp": datetime.utcnow().isoformat()
                                    })

                            except (OSError, PermissionError):
                                continue

            except PermissionError:
                continue

        return detections

    def build_process_baseline(self):
        """Build baseline of normal processes."""
        processes = self.get_running_processes()
        self.baseline_processes = {proc.name for proc in processes}
        logger.info(f"Built baseline with {len(self.baseline_processes)} processes")
        return self.baseline_processes

    async def detect_new_processes(self) -> List[ProcessInfo]:
        """Detect processes not in baseline."""
        if not self.baseline_processes:
            return []

        current_processes = self.get_running_processes()
        new_processes = [
            proc for proc in current_processes
            if proc.name not in self.baseline_processes
        ]

        return new_processes

    def calculate_file_hash(self, file_path: str) -> Optional[str]:
        """Calculate SHA256 hash of a file."""
        try:
            sha256_hash = hashlib.sha256()
            with open(file_path, "rb") as f:
                for chunk in iter(lambda: f.read(4096), b""):
                    sha256_hash.update(chunk)
            return sha256_hash.hexdigest()
        except Exception:
            return None

    async def get_full_security_assessment(self) -> Dict:
        """Get comprehensive security assessment."""
        system_info = self.get_system_info()
        security_status = self.get_security_status()
        suspicious_processes = await self.detect_suspicious_processes()
        persistence = await self.detect_persistence_mechanisms()
        malware_scan = await self.scan_for_malware_signatures()

        risk_score = 0.0

        if not security_status.antivirus_installed:
            risk_score += 0.3
        if not security_status.firewall_enabled:
            risk_score += 0.2
        if not security_status.auto_updates_enabled:
            risk_score += 0.1

        risk_score += len(suspicious_processes) * 0.1
        risk_score += len(malware_scan) * 0.05

        risk_score = min(risk_score, 1.0)

        return {
            "timestamp": datetime.utcnow().isoformat(),
            "system_info": {
                "hostname": system_info.hostname,
                "ip_address": system_info.ip_address,
                "os": f"{system_info.os_name} {system_info.os_version}",
                "uptime_hours": system_info.uptime_seconds / 3600,
                "memory_usage_percent": (1 - system_info.memory_available / system_info.memory_total) * 100 if system_info.memory_total else 0,
                "disk_usage_percent": (1 - system_info.disk_free / system_info.disk_total) * 100 if system_info.disk_total else 0,
            },
            "security_status": {
                "antivirus": {
                    "installed": security_status.antivirus_installed,
                    "name": security_status.antivirus_name,
                    "updated": security_status.antivirus_updated
                },
                "firewall_enabled": security_status.firewall_enabled,
                "auto_updates": security_status.auto_updates_enabled,
                "disk_encryption": security_status.disk_encryption
            },
            "threats_detected": {
                "suspicious_processes": suspicious_processes,
                "persistence_mechanisms": persistence,
                "malware_indicators": malware_scan
            },
            "risk_score": risk_score,
            "risk_level": "critical" if risk_score > 0.8 else "high" if risk_score > 0.6 else "medium" if risk_score > 0.3 else "low"
        }
