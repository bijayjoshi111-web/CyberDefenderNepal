import asyncio
import aiohttp
import hashlib
import json
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Set
from dataclasses import dataclass, field
from pathlib import Path
from loguru import logger
import feedparser


@dataclass
class ThreatIndicator:
    """Threat indicator from intelligence feeds."""
    indicator_type: str  # ip, domain, hash, url, email
    value: str
    threat_type: str
    source: str
    confidence: float
    first_seen: datetime
    last_seen: datetime
    tags: List[str] = field(default_factory=list)
    metadata: Dict = field(default_factory=dict)


@dataclass
class ThreatFeed:
    """Configuration for a threat intelligence feed."""
    name: str
    url: str
    feed_type: str  # ip_list, domain_list, hash_list, stix, csv
    update_interval: int = 3600  # seconds
    enabled: bool = True
    last_update: Optional[datetime] = None
    indicator_count: int = 0


class ThreatIntelligenceCollector:
    """Collect and manage threat intelligence from multiple sources."""

    DEFAULT_FEEDS = [
        ThreatFeed(
            name="Emerging Threats Compromised IPs",
            url="https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
            feed_type="ip_list"
        ),
        ThreatFeed(
            name="Feodo Tracker",
            url="https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
            feed_type="ip_list"
        ),
        ThreatFeed(
            name="URLhaus Malicious URLs",
            url="https://urlhaus.abuse.ch/downloads/text/",
            feed_type="url_list"
        ),
        ThreatFeed(
            name="MalwareBazaar Recent Hashes",
            url="https://bazaar.abuse.ch/export/txt/sha256/recent/",
            feed_type="hash_list"
        ),
        ThreatFeed(
            name="PhishTank",
            url="http://data.phishtank.com/data/online-valid.json",
            feed_type="phishtank_json"
        ),
    ]

    def __init__(self, cache_dir: str = "data/threat_feeds"):
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)

        self.feeds: List[ThreatFeed] = self.DEFAULT_FEEDS.copy()
        self.indicators: Dict[str, ThreatIndicator] = {}

        self.malicious_ips: Set[str] = set()
        self.malicious_domains: Set[str] = set()
        self.malicious_hashes: Set[str] = set()
        self.malicious_urls: Set[str] = set()

        self._session: Optional[aiohttp.ClientSession] = None

    async def initialize(self):
        """Initialize the collector and load cached data."""
        self._session = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=60)
        )
        await self._load_cache()

    async def close(self):
        """Close the collector and cleanup resources."""
        if self._session:
            await self._session.close()

    async def _load_cache(self):
        """Load cached indicators from disk."""
        cache_file = self.cache_dir / "indicators_cache.json"

        if cache_file.exists():
            try:
                with open(cache_file, 'r') as f:
                    data = json.load(f)

                self.malicious_ips = set(data.get('ips', []))
                self.malicious_domains = set(data.get('domains', []))
                self.malicious_hashes = set(data.get('hashes', []))
                self.malicious_urls = set(data.get('urls', []))

                logger.info(f"Loaded {len(self.malicious_ips)} IPs, "
                           f"{len(self.malicious_domains)} domains, "
                           f"{len(self.malicious_hashes)} hashes from cache")
            except Exception as e:
                logger.error(f"Error loading cache: {e}")

    async def _save_cache(self):
        """Save indicators to disk cache."""
        cache_file = self.cache_dir / "indicators_cache.json"

        try:
            data = {
                'ips': list(self.malicious_ips)[:100000],
                'domains': list(self.malicious_domains)[:100000],
                'hashes': list(self.malicious_hashes)[:100000],
                'urls': list(self.malicious_urls)[:50000],
                'updated': datetime.utcnow().isoformat()
            }

            with open(cache_file, 'w') as f:
                json.dump(data, f)

            logger.info("Saved threat intelligence cache")
        except Exception as e:
            logger.error(f"Error saving cache: {e}")

    async def update_all_feeds(self) -> Dict[str, int]:
        """Update all enabled threat feeds."""
        results = {}

        tasks = []
        for feed in self.feeds:
            if feed.enabled:
                tasks.append(self._update_feed(feed))

        feed_results = await asyncio.gather(*tasks, return_exceptions=True)

        for feed, result in zip([f for f in self.feeds if f.enabled], feed_results):
            if isinstance(result, Exception):
                logger.error(f"Error updating feed {feed.name}: {result}")
                results[feed.name] = -1
            else:
                results[feed.name] = result
                feed.indicator_count = result
                feed.last_update = datetime.utcnow()

        await self._save_cache()
        return results

    async def _update_feed(self, feed: ThreatFeed) -> int:
        """Update a single threat feed."""
        try:
            async with self._session.get(feed.url) as response:
                if response.status != 200:
                    logger.warning(f"Feed {feed.name} returned status {response.status}")
                    return 0

                content = await response.text()

                if feed.feed_type == "ip_list":
                    return self._parse_ip_list(content, feed.name)
                elif feed.feed_type == "domain_list":
                    return self._parse_domain_list(content, feed.name)
                elif feed.feed_type == "hash_list":
                    return self._parse_hash_list(content, feed.name)
                elif feed.feed_type == "url_list":
                    return self._parse_url_list(content, feed.name)
                elif feed.feed_type == "phishtank_json":
                    return self._parse_phishtank(content, feed.name)
                else:
                    logger.warning(f"Unknown feed type: {feed.feed_type}")
                    return 0

        except Exception as e:
            logger.error(f"Error fetching feed {feed.name}: {e}")
            raise

    def _parse_ip_list(self, content: str, source: str) -> int:
        """Parse IP address list."""
        count = 0
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith('#'):
                continue

            ip = line.split()[0] if ' ' in line else line

            if self._is_valid_ip(ip):
                self.malicious_ips.add(ip)
                count += 1

        logger.info(f"Parsed {count} IPs from {source}")
        return count

    def _parse_domain_list(self, content: str, source: str) -> int:
        """Parse domain list."""
        count = 0
        for line in content.splitlines():
            line = line.strip().lower()
            if not line or line.startswith('#'):
                continue

            domain = line.split()[0] if ' ' in line else line

            if self._is_valid_domain(domain):
                self.malicious_domains.add(domain)
                count += 1

        logger.info(f"Parsed {count} domains from {source}")
        return count

    def _parse_hash_list(self, content: str, source: str) -> int:
        """Parse hash list (SHA256)."""
        count = 0
        for line in content.splitlines():
            line = line.strip().lower()
            if not line or line.startswith('#'):
                continue

            hash_value = line.split()[0] if ' ' in line else line

            if len(hash_value) == 64 and all(c in '0123456789abcdef' for c in hash_value):
                self.malicious_hashes.add(hash_value)
                count += 1

        logger.info(f"Parsed {count} hashes from {source}")
        return count

    def _parse_url_list(self, content: str, source: str) -> int:
        """Parse URL list."""
        count = 0
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith('#'):
                continue

            if line.startswith(('http://', 'https://')):
                self.malicious_urls.add(line)
                count += 1

        logger.info(f"Parsed {count} URLs from {source}")
        return count

    def _parse_phishtank(self, content: str, source: str) -> int:
        """Parse PhishTank JSON feed."""
        try:
            data = json.loads(content)
            count = 0

            for entry in data[:10000]:
                url = entry.get('url', '')
                if url:
                    self.malicious_urls.add(url)
                    count += 1

            logger.info(f"Parsed {count} phishing URLs from {source}")
            return count
        except json.JSONDecodeError as e:
            logger.error(f"Error parsing PhishTank JSON: {e}")
            return 0

    def _is_valid_ip(self, ip: str) -> bool:
        """Validate IP address format."""
        parts = ip.split('.')
        if len(parts) != 4:
            return False
        try:
            return all(0 <= int(part) <= 255 for part in parts)
        except ValueError:
            return False

    def _is_valid_domain(self, domain: str) -> bool:
        """Validate domain format."""
        if not domain or len(domain) > 253:
            return False
        if domain.startswith('.') or domain.endswith('.'):
            return False
        return all(
            len(label) <= 63 and label
            for label in domain.split('.')
        )

    def check_ip(self, ip: str) -> bool:
        """Check if IP is in threat database."""
        return ip in self.malicious_ips

    def check_domain(self, domain: str) -> bool:
        """Check if domain is in threat database."""
        domain = domain.lower()

        if domain in self.malicious_domains:
            return True

        parts = domain.split('.')
        for i in range(len(parts)):
            parent = '.'.join(parts[i:])
            if parent in self.malicious_domains:
                return True

        return False

    def check_hash(self, hash_value: str) -> bool:
        """Check if hash is in threat database."""
        return hash_value.lower() in self.malicious_hashes

    def check_url(self, url: str) -> bool:
        """Check if URL is in threat database."""
        return url in self.malicious_urls

    def get_threat_info(self, indicator: str, indicator_type: str) -> Optional[Dict]:
        """Get detailed threat information for an indicator."""
        is_malicious = False

        if indicator_type == "ip":
            is_malicious = self.check_ip(indicator)
        elif indicator_type == "domain":
            is_malicious = self.check_domain(indicator)
        elif indicator_type == "hash":
            is_malicious = self.check_hash(indicator)
        elif indicator_type == "url":
            is_malicious = self.check_url(indicator)

        if is_malicious:
            return {
                "indicator": indicator,
                "type": indicator_type,
                "is_malicious": True,
                "confidence": 0.8,
                "sources": ["threat_feeds"],
                "timestamp": datetime.utcnow().isoformat()
            }

        return None

    def add_custom_indicator(
        self,
        indicator: str,
        indicator_type: str,
        threat_type: str = "custom"
    ):
        """Add a custom threat indicator."""
        indicator = indicator.strip().lower()

        if indicator_type == "ip":
            self.malicious_ips.add(indicator)
        elif indicator_type == "domain":
            self.malicious_domains.add(indicator)
        elif indicator_type == "hash":
            self.malicious_hashes.add(indicator)
        elif indicator_type == "url":
            self.malicious_urls.add(indicator)

        logger.info(f"Added custom indicator: {indicator_type}:{indicator}")

    def remove_indicator(self, indicator: str, indicator_type: str):
        """Remove an indicator (e.g., false positive)."""
        indicator = indicator.strip().lower()

        if indicator_type == "ip":
            self.malicious_ips.discard(indicator)
        elif indicator_type == "domain":
            self.malicious_domains.discard(indicator)
        elif indicator_type == "hash":
            self.malicious_hashes.discard(indicator)
        elif indicator_type == "url":
            self.malicious_urls.discard(indicator)

        logger.info(f"Removed indicator: {indicator_type}:{indicator}")

    def get_statistics(self) -> Dict:
        """Get statistics about threat intelligence."""
        return {
            "total_ips": len(self.malicious_ips),
            "total_domains": len(self.malicious_domains),
            "total_hashes": len(self.malicious_hashes),
            "total_urls": len(self.malicious_urls),
            "feeds": [
                {
                    "name": feed.name,
                    "enabled": feed.enabled,
                    "last_update": feed.last_update.isoformat() if feed.last_update else None,
                    "indicator_count": feed.indicator_count
                }
                for feed in self.feeds
            ]
        }
