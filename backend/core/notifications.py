"""
Notification Service for CyberDefender Nepal
Handles email notifications (SMTP) and Slack webhook integrations
"""

import asyncio
import smtplib
import ssl
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import Dict, List, Optional, Any
from datetime import datetime
from loguru import logger
import aiohttp
import json

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from database.models import SystemConfig, Alert, SeverityLevel


class NotificationService:
    """Service for sending notifications via email and Slack."""

    def __init__(self):
        self._settings_cache: Dict[str, Any] = {}
        self._cache_timestamp: Optional[datetime] = None
        self._cache_ttl_seconds = 300  # 5 minutes cache

    async def _get_settings(self, db: AsyncSession) -> Dict[str, Any]:
        """Get notification settings from database with caching."""
        now = datetime.utcnow()

        # Return cached settings if still valid
        if (self._cache_timestamp and
            (now - self._cache_timestamp).total_seconds() < self._cache_ttl_seconds):
            return self._settings_cache

        # Fetch settings from database
        result = await db.execute(select(SystemConfig))
        configs = result.scalars().all()

        settings = {}
        for config in configs:
            settings[config.key] = config.value

        self._settings_cache = settings
        self._cache_timestamp = now

        return settings

    def invalidate_cache(self):
        """Invalidate the settings cache."""
        self._cache_timestamp = None
        self._settings_cache = {}

    async def send_email(
        self,
        db: AsyncSession,
        subject: str,
        body: str,
        recipients: Optional[List[str]] = None,
        html_body: Optional[str] = None
    ) -> bool:
        """Send email notification via SMTP."""
        try:
            settings = await self._get_settings(db)

            # Check if email notifications are enabled
            if not settings.get("email_notifications_enabled", False):
                logger.debug("Email notifications are disabled")
                return False

            # Get SMTP configuration
            smtp_server = settings.get("smtp_server", "")
            smtp_port = settings.get("smtp_port", 587)
            smtp_username = settings.get("smtp_username", "")
            smtp_password = settings.get("smtp_password", "")
            smtp_from_email = settings.get("smtp_from_email", smtp_username)
            smtp_use_tls = settings.get("smtp_use_tls", True)

            if not smtp_server or not smtp_username:
                logger.warning("SMTP not configured properly")
                return False

            # Use provided recipients or default from settings
            if not recipients:
                recipients_str = settings.get("alert_recipients", "")
                if not recipients_str:
                    logger.warning("No alert recipients configured")
                    return False
                recipients = [r.strip() for r in recipients_str.split(",") if r.strip()]

            # Create message
            msg = MIMEMultipart("alternative")
            msg["Subject"] = f"[CyberDefender Nepal] {subject}"
            msg["From"] = smtp_from_email
            msg["To"] = ", ".join(recipients)

            # Add plain text body
            part1 = MIMEText(body, "plain")
            msg.attach(part1)

            # Add HTML body if provided
            if html_body:
                part2 = MIMEText(html_body, "html")
                msg.attach(part2)

            # Send email
            context = ssl.create_default_context()

            if smtp_use_tls:
                with smtplib.SMTP(smtp_server, smtp_port) as server:
                    server.ehlo()
                    server.starttls(context=context)
                    server.ehlo()
                    server.login(smtp_username, smtp_password)
                    server.sendmail(smtp_from_email, recipients, msg.as_string())
            else:
                with smtplib.SMTP_SSL(smtp_server, smtp_port, context=context) as server:
                    server.login(smtp_username, smtp_password)
                    server.sendmail(smtp_from_email, recipients, msg.as_string())

            logger.info(f"Email sent successfully to {len(recipients)} recipients")
            return True

        except smtplib.SMTPAuthenticationError:
            logger.error("SMTP authentication failed - check credentials")
            return False
        except smtplib.SMTPConnectError:
            logger.error("Failed to connect to SMTP server")
            return False
        except Exception as e:
            logger.error(f"Failed to send email: {e}")
            return False

    async def send_slack_notification(
        self,
        db: AsyncSession,
        message: str,
        severity: str = "info",
        fields: Optional[List[Dict[str, str]]] = None
    ) -> bool:
        """Send notification to Slack via webhook."""
        try:
            settings = await self._get_settings(db)

            # Check if Slack notifications are enabled
            if not settings.get("slack_notifications_enabled", False):
                logger.debug("Slack notifications are disabled")
                return False

            webhook_url = settings.get("slack_webhook_url", "")
            if not webhook_url:
                logger.warning("Slack webhook URL not configured")
                return False

            # Determine color based on severity
            color_map = {
                "critical": "#dc3545",  # Red
                "high": "#fd7e14",       # Orange
                "medium": "#ffc107",     # Yellow
                "low": "#28a745",        # Green
                "info": "#17a2b8"        # Blue
            }
            color = color_map.get(severity.lower(), "#6c757d")

            # Build Slack message payload
            slack_message = {
                "attachments": [
                    {
                        "color": color,
                        "title": "CyberDefender Nepal Alert",
                        "text": message,
                        "footer": "CyberDefender Nepal SOC",
                        "ts": int(datetime.utcnow().timestamp())
                    }
                ]
            }

            # Add fields if provided
            if fields:
                slack_message["attachments"][0]["fields"] = [
                    {
                        "title": f.get("title", ""),
                        "value": f.get("value", ""),
                        "short": f.get("short", True)
                    }
                    for f in fields
                ]

            # Send webhook request
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    webhook_url,
                    json=slack_message,
                    headers={"Content-Type": "application/json"}
                ) as response:
                    if response.status == 200:
                        logger.info("Slack notification sent successfully")
                        return True
                    else:
                        text = await response.text()
                        logger.error(f"Slack webhook failed: {response.status} - {text}")
                        return False

        except aiohttp.ClientError as e:
            logger.error(f"Failed to connect to Slack: {e}")
            return False
        except Exception as e:
            logger.error(f"Failed to send Slack notification: {e}")
            return False

    async def notify_alert(
        self,
        db: AsyncSession,
        alert: Alert,
        send_email: bool = True,
        send_slack: bool = True
    ) -> Dict[str, bool]:
        """Send notifications for a security alert."""
        results = {"email": False, "slack": False}

        settings = await self._get_settings(db)

        # Check minimum severity for notifications
        min_severity = settings.get("min_notification_severity", "high")
        severity_order = ["low", "medium", "high", "critical"]
        alert_severity = alert.severity.value if isinstance(alert.severity, SeverityLevel) else alert.severity

        if severity_order.index(alert_severity) < severity_order.index(min_severity):
            logger.debug(f"Alert severity {alert_severity} below threshold {min_severity}")
            return results

        # Prepare notification content
        subject = f"[{alert_severity.upper()}] {alert.title}"

        body = f"""
Security Alert - CyberDefender Nepal

Title: {alert.title}
Severity: {alert_severity.upper()}
Type: {alert.alert_type or 'Unknown'}
Source IP: {alert.source_ip or 'N/A'}
Target IP: {alert.target_ip or 'N/A'}
Status: {alert.status.value if hasattr(alert.status, 'value') else alert.status}
Time: {alert.created_at.strftime('%Y-%m-%d %H:%M:%S UTC')}

Description:
{alert.description or 'No description provided'}

{f'AI Analysis:{chr(10)}{alert.ai_analysis}' if alert.ai_analysis else ''}

---
This is an automated alert from CyberDefender Nepal SOC.
Please investigate immediately if this is a critical alert.
        """.strip()

        html_body = f"""
<!DOCTYPE html>
<html>
<head>
    <style>
        body {{ font-family: Arial, sans-serif; color: #333; }}
        .alert-box {{ border-left: 4px solid {'#dc3545' if alert_severity == 'critical' else '#fd7e14' if alert_severity == 'high' else '#ffc107' if alert_severity == 'medium' else '#28a745'}; padding: 15px; margin: 10px 0; background: #f8f9fa; }}
        .severity {{ display: inline-block; padding: 4px 12px; border-radius: 4px; color: white; font-weight: bold; }}
        .critical {{ background: #dc3545; }}
        .high {{ background: #fd7e14; }}
        .medium {{ background: #ffc107; color: #333; }}
        .low {{ background: #28a745; }}
        table {{ border-collapse: collapse; width: 100%; margin: 15px 0; }}
        td {{ padding: 8px 12px; border-bottom: 1px solid #ddd; }}
        td:first-child {{ font-weight: bold; width: 120px; }}
    </style>
</head>
<body>
    <h2>Security Alert - CyberDefender Nepal</h2>
    <div class="alert-box">
        <h3>{alert.title}</h3>
        <span class="severity {alert_severity}">{alert_severity.upper()}</span>
    </div>
    <table>
        <tr><td>Type</td><td>{alert.alert_type or 'Unknown'}</td></tr>
        <tr><td>Source IP</td><td>{alert.source_ip or 'N/A'}</td></tr>
        <tr><td>Target IP</td><td>{alert.target_ip or 'N/A'}</td></tr>
        <tr><td>Status</td><td>{alert.status.value if hasattr(alert.status, 'value') else alert.status}</td></tr>
        <tr><td>Time</td><td>{alert.created_at.strftime('%Y-%m-%d %H:%M:%S UTC')}</td></tr>
    </table>
    <h4>Description</h4>
    <p>{alert.description or 'No description provided'}</p>
    {f'<h4>AI Analysis</h4><p>{alert.ai_analysis}</p>' if alert.ai_analysis else ''}
    <hr>
    <p style="color: #666; font-size: 12px;">This is an automated alert from CyberDefender Nepal SOC.</p>
</body>
</html>
        """

        # Send email notification
        if send_email:
            results["email"] = await self.send_email(db, subject, body, html_body=html_body)

        # Send Slack notification
        if send_slack:
            slack_fields = [
                {"title": "Severity", "value": alert_severity.upper(), "short": True},
                {"title": "Type", "value": alert.alert_type or "Unknown", "short": True},
                {"title": "Source IP", "value": alert.source_ip or "N/A", "short": True},
                {"title": "Target IP", "value": alert.target_ip or "N/A", "short": True},
            ]
            results["slack"] = await self.send_slack_notification(
                db,
                f"*{alert.title}*\n{alert.description or 'No description'}",
                severity=alert_severity,
                fields=slack_fields
            )

        return results

    async def send_test_notification(
        self,
        db: AsyncSession,
        channel: str = "all"
    ) -> Dict[str, Any]:
        """Send test notifications to verify configuration."""
        results = {
            "email": {"sent": False, "error": None},
            "slack": {"sent": False, "error": None}
        }

        test_subject = "Test Notification"
        test_body = f"""
This is a test notification from CyberDefender Nepal SOC.

If you received this message, your notification settings are configured correctly.

Timestamp: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}
        """.strip()

        if channel in ["all", "email"]:
            try:
                results["email"]["sent"] = await self.send_email(db, test_subject, test_body)
            except Exception as e:
                results["email"]["error"] = str(e)

        if channel in ["all", "slack"]:
            try:
                results["slack"]["sent"] = await self.send_slack_notification(
                    db,
                    "Test notification from CyberDefender Nepal SOC",
                    severity="info",
                    fields=[{"title": "Status", "value": "Test", "short": True}]
                )
            except Exception as e:
                results["slack"]["error"] = str(e)

        return results


# Global notification service instance
notification_service = NotificationService()
