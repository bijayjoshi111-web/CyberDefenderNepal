import re
import hashlib
import base64
from datetime import datetime
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, field
from email import message_from_string, message_from_bytes
from email.header import decode_header
from email.utils import parseaddr
import asyncio
from urllib.parse import urlparse
from loguru import logger

try:
    import dns.resolver
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False

try:
    from oletools.olevba import VBA_Parser
    from oletools import oleid
    OLETOOLS_AVAILABLE = True
except ImportError:
    OLETOOLS_AVAILABLE = False


@dataclass
class EmailAnalysis:
    """Results of email analysis."""
    message_id: str
    sender: str
    sender_domain: str
    recipients: List[str]
    subject: str
    received_date: Optional[datetime] = None
    is_phishing: bool = False
    is_spam: bool = False
    has_malware: bool = False
    threat_score: float = 0.0
    threat_indicators: List[Dict] = field(default_factory=list)
    urls_found: List[str] = field(default_factory=list)
    suspicious_urls: List[Dict] = field(default_factory=list)
    attachments: List[Dict] = field(default_factory=list)
    spf_pass: Optional[bool] = None
    dkim_pass: Optional[bool] = None
    dmarc_pass: Optional[bool] = None
    recommendation: str = ""


@dataclass
class AttachmentInfo:
    """Information about an email attachment."""
    filename: str
    content_type: str
    size: int
    hash_sha256: str
    is_suspicious: bool = False
    has_macros: bool = False
    threat_indicators: List[str] = field(default_factory=list)


class EmailSecurityAnalyzer:
    """Advanced email security analysis for phishing and malware detection."""

    SUSPICIOUS_EXTENSIONS = {
        '.exe', '.dll', '.scr', '.bat', '.cmd', '.ps1', '.vbs',
        '.js', '.jse', '.wsf', '.wsh', '.hta', '.jar', '.pif',
        '.application', '.gadget', '.msi', '.msp', '.com', '.cpl',
        '.msc', '.inf', '.reg', '.lnk', '.iso', '.img', '.vhd'
    }

    DOUBLE_EXTENSION_PATTERNS = [
        r'\.\w{2,4}\.(exe|dll|scr|bat|cmd|ps1|vbs|js)$',
        r'\.(pdf|doc|docx|xls|xlsx)\.(exe|dll|scr)$'
    ]

    PHISHING_KEYWORDS = [
        'urgent', 'immediately', 'verify your account', 'suspended',
        'confirm your identity', 'click here', 'act now', 'limited time',
        'password expired', 'security alert', 'unusual activity',
        'verify your information', 'update your payment', 'winning',
        'congratulations', 'selected', 'lottery', 'inheritance',
        'bank of', 'irs', 'tax refund', 'social security'
    ]

    SUSPICIOUS_DOMAINS = {
        'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly',
        'is.gd', 'buff.ly', 'adf.ly', 'bit.do'
    }

    LOOKALIKE_CHARS = {
        'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c',
        'х': 'x', 'у': 'y', '0': 'o', '1': 'l', '5': 's'
    }

    def __init__(self, known_malicious_hashes: set = None, trusted_domains: set = None):
        self.known_malicious_hashes = known_malicious_hashes or set()
        self.trusted_domains = trusted_domains or {
            'google.com', 'microsoft.com', 'apple.com', 'amazon.com',
            'gov.np', 'nepal.gov.np'
        }
        self.url_regex = re.compile(
            r'https?://[^\s<>"{}|\\^`\[\]]+',
            re.IGNORECASE
        )

    async def analyze_email(self, raw_email: str | bytes) -> EmailAnalysis:
        """Perform comprehensive email analysis."""
        if isinstance(raw_email, bytes):
            msg = message_from_bytes(raw_email)
        else:
            msg = message_from_string(raw_email)

        sender = self._get_sender(msg)
        sender_domain = self._extract_domain(sender)

        analysis = EmailAnalysis(
            message_id=msg.get('Message-ID', ''),
            sender=sender,
            sender_domain=sender_domain,
            recipients=self._get_recipients(msg),
            subject=self._decode_header(msg.get('Subject', '')),
            received_date=self._parse_date(msg.get('Date', ''))
        )

        body_text = self._get_body_text(msg)
        html_content = self._get_html_content(msg)

        analysis.urls_found = self._extract_urls(body_text + html_content)

        tasks = [
            self._analyze_sender(analysis),
            self._check_authentication(analysis, msg),
            self._analyze_content(analysis, body_text, html_content),
            self._analyze_urls(analysis),
            self._analyze_attachments(analysis, msg)
        ]

        await asyncio.gather(*tasks)

        self._calculate_threat_score(analysis)
        self._generate_recommendation(analysis)

        return analysis

    def _get_sender(self, msg) -> str:
        """Extract sender email address."""
        sender = msg.get('From', '')
        _, email = parseaddr(sender)
        return email.lower()

    def _get_recipients(self, msg) -> List[str]:
        """Extract recipient email addresses."""
        recipients = []
        for header in ['To', 'Cc', 'Bcc']:
            value = msg.get(header, '')
            if value:
                for addr in value.split(','):
                    _, email = parseaddr(addr.strip())
                    if email:
                        recipients.append(email.lower())
        return recipients

    def _decode_header(self, header: str) -> str:
        """Decode email header."""
        if not header:
            return ""
        decoded_parts = decode_header(header)
        result = []
        for part, encoding in decoded_parts:
            if isinstance(part, bytes):
                result.append(part.decode(encoding or 'utf-8', errors='replace'))
            else:
                result.append(part)
        return ''.join(result)

    def _extract_domain(self, email: str) -> str:
        """Extract domain from email address."""
        if '@' in email:
            return email.split('@')[1].lower()
        return ""

    def _parse_date(self, date_str: str) -> Optional[datetime]:
        """Parse email date header."""
        try:
            from email.utils import parsedate_to_datetime
            return parsedate_to_datetime(date_str)
        except Exception:
            return None

    def _get_body_text(self, msg) -> str:
        """Extract plain text body from email."""
        body = ""
        if msg.is_multipart():
            for part in msg.walk():
                if part.get_content_type() == 'text/plain':
                    payload = part.get_payload(decode=True)
                    if payload:
                        charset = part.get_content_charset() or 'utf-8'
                        body += payload.decode(charset, errors='replace')
        else:
            if msg.get_content_type() == 'text/plain':
                payload = msg.get_payload(decode=True)
                if payload:
                    charset = msg.get_content_charset() or 'utf-8'
                    body = payload.decode(charset, errors='replace')
        return body

    def _get_html_content(self, msg) -> str:
        """Extract HTML content from email."""
        html = ""
        if msg.is_multipart():
            for part in msg.walk():
                if part.get_content_type() == 'text/html':
                    payload = part.get_payload(decode=True)
                    if payload:
                        charset = part.get_content_charset() or 'utf-8'
                        html += payload.decode(charset, errors='replace')
        else:
            if msg.get_content_type() == 'text/html':
                payload = msg.get_payload(decode=True)
                if payload:
                    charset = msg.get_content_charset() or 'utf-8'
                    html = payload.decode(charset, errors='replace')
        return html

    def _extract_urls(self, text: str) -> List[str]:
        """Extract URLs from text content."""
        return list(set(self.url_regex.findall(text)))

    async def _analyze_sender(self, analysis: EmailAnalysis):
        """Analyze sender for suspicious patterns."""
        sender = analysis.sender
        domain = analysis.sender_domain

        for trusted in self.trusted_domains:
            if self._is_lookalike_domain(domain, trusted):
                analysis.threat_indicators.append({
                    "type": "lookalike_domain",
                    "description": f"Domain '{domain}' looks similar to trusted domain '{trusted}'",
                    "severity": "high"
                })

        free_email_providers = {'gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com'}
        if domain in free_email_providers:
            analysis.threat_indicators.append({
                "type": "free_email_provider",
                "description": "Email sent from free email provider",
                "severity": "low"
            })

        if DNS_AVAILABLE:
            try:
                dns.resolver.resolve(domain, 'MX')
            except Exception:
                analysis.threat_indicators.append({
                    "type": "invalid_mx",
                    "description": f"Domain '{domain}' has no valid MX records",
                    "severity": "high"
                })

    def _is_lookalike_domain(self, domain: str, trusted: str) -> bool:
        """Check if domain is a lookalike of trusted domain."""
        if domain == trusted:
            return False

        normalized = domain
        for cyrillic, latin in self.LOOKALIKE_CHARS.items():
            normalized = normalized.replace(cyrillic, latin)

        if normalized == trusted:
            return True

        if len(domain) == len(trusted):
            diff_count = sum(1 for a, b in zip(domain, trusted) if a != b)
            if diff_count == 1:
                return True

        typo_patterns = [
            (f"{trusted[0]}{trusted[0]}{trusted[1:]}", trusted),
            (f"{trusted[:-1]}", trusted),
            (trusted.replace('.', '-'), trusted)
        ]

        for typo, original in typo_patterns:
            if domain == typo:
                return True

        return False

    async def _check_authentication(self, analysis: EmailAnalysis, msg):
        """Check email authentication (SPF, DKIM, DMARC)."""
        auth_results = msg.get('Authentication-Results', '')

        if 'spf=pass' in auth_results.lower():
            analysis.spf_pass = True
        elif 'spf=fail' in auth_results.lower() or 'spf=softfail' in auth_results.lower():
            analysis.spf_pass = False
            analysis.threat_indicators.append({
                "type": "spf_fail",
                "description": "SPF authentication failed",
                "severity": "medium"
            })

        if 'dkim=pass' in auth_results.lower():
            analysis.dkim_pass = True
        elif 'dkim=fail' in auth_results.lower():
            analysis.dkim_pass = False
            analysis.threat_indicators.append({
                "type": "dkim_fail",
                "description": "DKIM authentication failed",
                "severity": "medium"
            })

        if 'dmarc=pass' in auth_results.lower():
            analysis.dmarc_pass = True
        elif 'dmarc=fail' in auth_results.lower():
            analysis.dmarc_pass = False
            analysis.threat_indicators.append({
                "type": "dmarc_fail",
                "description": "DMARC authentication failed",
                "severity": "high"
            })

    async def _analyze_content(self, analysis: EmailAnalysis, body: str, html: str):
        """Analyze email content for phishing indicators."""
        content = f"{analysis.subject} {body}".lower()

        found_keywords = [
            kw for kw in self.PHISHING_KEYWORDS
            if kw in content
        ]

        if len(found_keywords) >= 3:
            analysis.threat_indicators.append({
                "type": "phishing_keywords",
                "description": f"Multiple phishing keywords detected: {', '.join(found_keywords[:5])}",
                "severity": "medium"
            })

        urgency_patterns = [
            r'within \d+ hours?',
            r'expires? (today|tomorrow|in \d+)',
            r'immediate(ly)? action',
            r'account.{0,20}(suspend|terminat|clos)',
        ]

        for pattern in urgency_patterns:
            if re.search(pattern, content, re.IGNORECASE):
                analysis.threat_indicators.append({
                    "type": "urgency_tactic",
                    "description": "Email uses urgency tactics common in phishing",
                    "severity": "medium"
                })
                break

        if html:
            hidden_links = re.findall(
                r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>([^<]+)</a>',
                html, re.IGNORECASE
            )
            for href, text in hidden_links:
                if 'http' in text.lower():
                    if href.lower().replace('http://', '').replace('https://', '') != \
                       text.lower().replace('http://', '').replace('https://', ''):
                        analysis.threat_indicators.append({
                            "type": "hidden_url",
                            "description": f"Link text '{text[:50]}' differs from actual URL",
                            "severity": "high"
                        })

    async def _analyze_urls(self, analysis: EmailAnalysis):
        """Analyze URLs found in email."""
        for url in analysis.urls_found:
            suspicious_reasons = []

            try:
                parsed = urlparse(url)
                domain = parsed.netloc.lower()

                if domain in self.SUSPICIOUS_DOMAINS:
                    suspicious_reasons.append("URL shortener detected")

                for trusted in self.trusted_domains:
                    if self._is_lookalike_domain(domain, trusted):
                        suspicious_reasons.append(f"Lookalike of '{trusted}'")

                if parsed.port and parsed.port not in [80, 443]:
                    suspicious_reasons.append(f"Non-standard port: {parsed.port}")

                if '@' in url:
                    suspicious_reasons.append("URL contains @ symbol (potential redirect)")

                ip_pattern = r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'
                if re.search(ip_pattern, domain):
                    suspicious_reasons.append("URL uses IP address instead of domain")

                if len(parsed.path) > 100:
                    suspicious_reasons.append("Unusually long URL path")

                if suspicious_reasons:
                    analysis.suspicious_urls.append({
                        "url": url[:200],
                        "reasons": suspicious_reasons,
                        "domain": domain
                    })

            except Exception:
                continue

        if len(analysis.suspicious_urls) > 0:
            severity = "high" if len(analysis.suspicious_urls) >= 3 else "medium"
            analysis.threat_indicators.append({
                "type": "suspicious_urls",
                "description": f"Found {len(analysis.suspicious_urls)} suspicious URLs",
                "severity": severity
            })

    async def _analyze_attachments(self, analysis: EmailAnalysis, msg):
        """Analyze email attachments for threats."""
        if not msg.is_multipart():
            return

        for part in msg.walk():
            if part.get_content_maintype() == 'multipart':
                continue

            filename = part.get_filename()
            if not filename:
                continue

            filename = self._decode_header(filename)
            content = part.get_payload(decode=True)

            if not content:
                continue

            attachment = AttachmentInfo(
                filename=filename,
                content_type=part.get_content_type(),
                size=len(content),
                hash_sha256=hashlib.sha256(content).hexdigest()
            )

            ext = '.' + filename.split('.')[-1].lower() if '.' in filename else ''
            if ext in self.SUSPICIOUS_EXTENSIONS:
                attachment.is_suspicious = True
                attachment.threat_indicators.append(f"Dangerous file extension: {ext}")

            for pattern in self.DOUBLE_EXTENSION_PATTERNS:
                if re.search(pattern, filename, re.IGNORECASE):
                    attachment.is_suspicious = True
                    attachment.threat_indicators.append("Double extension detected")
                    break

            if attachment.hash_sha256 in self.known_malicious_hashes:
                attachment.is_suspicious = True
                attachment.threat_indicators.append("Known malicious file hash")
                analysis.has_malware = True

            if OLETOOLS_AVAILABLE and ext in ['.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx']:
                try:
                    vba = VBA_Parser(filename, data=content)
                    if vba.detect_vba_macros():
                        attachment.has_macros = True
                        attachment.threat_indicators.append("Contains VBA macros")

                        results = vba.analyze_macros()
                        for _, _, _, description in results:
                            if 'AutoExec' in description or 'Suspicious' in description:
                                attachment.is_suspicious = True
                                attachment.threat_indicators.append(f"Suspicious macro: {description[:100]}")
                    vba.close()
                except Exception as e:
                    logger.debug(f"Error analyzing macros: {e}")

            analysis.attachments.append({
                "filename": attachment.filename,
                "content_type": attachment.content_type,
                "size": attachment.size,
                "hash": attachment.hash_sha256,
                "is_suspicious": attachment.is_suspicious,
                "has_macros": attachment.has_macros,
                "threat_indicators": attachment.threat_indicators
            })

            if attachment.is_suspicious:
                analysis.threat_indicators.append({
                    "type": "suspicious_attachment",
                    "description": f"Suspicious attachment: {filename}",
                    "severity": "high"
                })

    def _calculate_threat_score(self, analysis: EmailAnalysis):
        """Calculate overall threat score."""
        score = 0.0

        severity_weights = {
            "critical": 0.4,
            "high": 0.25,
            "medium": 0.15,
            "low": 0.05
        }

        for indicator in analysis.threat_indicators:
            severity = indicator.get("severity", "medium")
            score += severity_weights.get(severity, 0.1)

        if analysis.spf_pass is False:
            score += 0.1
        if analysis.dkim_pass is False:
            score += 0.1
        if analysis.dmarc_pass is False:
            score += 0.15

        score += len(analysis.suspicious_urls) * 0.1

        for attachment in analysis.attachments:
            if attachment.get("is_suspicious"):
                score += 0.2
            if attachment.get("has_macros"):
                score += 0.15

        analysis.threat_score = min(score, 1.0)

        if analysis.threat_score >= 0.7:
            analysis.is_phishing = True
        if analysis.has_malware or any(
            a.get("is_suspicious") and "malicious" in str(a.get("threat_indicators", [])).lower()
            for a in analysis.attachments
        ):
            analysis.has_malware = True

    def _generate_recommendation(self, analysis: EmailAnalysis):
        """Generate action recommendation."""
        if analysis.threat_score >= 0.8 or analysis.has_malware:
            analysis.recommendation = "BLOCK: High-risk email. Do not open attachments or click links. Quarantine immediately."
        elif analysis.threat_score >= 0.5:
            analysis.recommendation = "QUARANTINE: Suspicious email. Manual review recommended before delivery."
        elif analysis.threat_score >= 0.3:
            analysis.recommendation = "WARN: Some suspicious indicators detected. Deliver with warning banner."
        else:
            analysis.recommendation = "ALLOW: Email appears safe. Standard delivery."

    async def batch_analyze(self, emails: List[str | bytes]) -> List[EmailAnalysis]:
        """Analyze multiple emails in parallel."""
        tasks = [self.analyze_email(email) for email in emails]
        return await asyncio.gather(*tasks)
