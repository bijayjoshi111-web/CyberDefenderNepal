"""
Test configuration and fixtures for CyberDefender Nepal.
"""
import asyncio
import pytest
from typing import AsyncGenerator, Generator
from unittest.mock import AsyncMock, MagicMock, patch
from datetime import datetime

from fastapi.testclient import TestClient
from httpx import AsyncClient, ASGITransport

# Mock settings before importing app
import sys
sys.path.insert(0, str(__file__).replace('\\tests\\conftest.py', '\\backend'))

from config.settings import Settings


@pytest.fixture(scope="session")
def event_loop() -> Generator:
    """Create event loop for async tests."""
    loop = asyncio.get_event_loop_policy().new_event_loop()
    yield loop
    loop.close()


@pytest.fixture
def mock_settings() -> Settings:
    """Create mock settings for testing."""
    return Settings(
        APP_NAME="CyberDefender Nepal Test",
        APP_VERSION="1.0.0-test",
        DEBUG=True,
        SECRET_KEY="test-secret-key",
        JWT_SECRET_KEY="test-jwt-secret",
        JWT_ALGORITHM="HS256",
        ACCESS_TOKEN_EXPIRE_MINUTES=30,
        DATABASE_URL="sqlite+aiosqlite:///./test.db",
        REDIS_URL="redis://localhost:6379/0",
        LOG_LEVEL="DEBUG",
        LOG_FILE="./test_logs/app.log",
        ALLOWED_HOSTS=["*"],
        API_V1_PREFIX="/api/v1"
    )


@pytest.fixture
def mock_db_session():
    """Create mock database session."""
    session = AsyncMock()
    session.execute = AsyncMock()
    session.commit = AsyncMock()
    session.refresh = AsyncMock()
    session.add = MagicMock()
    session.scalar_one_or_none = AsyncMock(return_value=None)
    return session


@pytest.fixture
def mock_user():
    """Create mock user for testing."""
    from database.models import User, UserRole

    user = MagicMock(spec=User)
    user.id = 1
    user.username = "testuser"
    user.email = "test@example.com"
    user.full_name = "Test User"
    user.role = UserRole.ANALYST
    user.department = "Security"
    user.is_active = True
    user.created_at = datetime.utcnow()
    user.last_login = datetime.utcnow()
    user.hashed_password = "$2b$12$LQv3c1yqBwMNdmXS8f.Mxu5Y0qsHpPZj0DF2yvwxQr8bVYq6FZcFy"  # "password123"
    return user


@pytest.fixture
def mock_admin_user(mock_user):
    """Create mock admin user."""
    from database.models import UserRole

    mock_user.role = UserRole.ADMIN
    return mock_user


@pytest.fixture
def sample_network_host():
    """Sample network host data."""
    return {
        "ip_address": "192.168.1.100",
        "mac_address": "00:11:22:33:44:55",
        "hostname": "test-host",
        "open_ports": [22, 80, 443],
        "is_suspicious": False,
        "last_seen": datetime.utcnow().isoformat()
    }


@pytest.fixture
def sample_alert():
    """Sample security alert data."""
    return {
        "id": 1,
        "title": "Suspicious Activity Detected",
        "description": "Multiple failed login attempts",
        "severity": "high",
        "status": "open",
        "source": "192.168.1.50",
        "created_at": datetime.utcnow().isoformat(),
        "assigned_to": None
    }


@pytest.fixture
def sample_threat_indicator():
    """Sample threat indicator data."""
    return {
        "indicator": "192.168.1.200",
        "indicator_type": "ip",
        "threat_type": "malicious",
        "first_seen": datetime.utcnow().isoformat(),
        "last_seen": datetime.utcnow().isoformat(),
        "confidence": 0.95
    }


@pytest.fixture
def sample_vulnerability():
    """Sample vulnerability data."""
    return {
        "cve_id": "CVE-2024-12345",
        "severity": "critical",
        "cvss_score": 9.8,
        "description": "Remote code execution vulnerability",
        "affected_software": "TestApp 1.0",
        "recommendation": "Update to version 1.1"
    }


@pytest.fixture
def sample_email():
    """Sample email for testing."""
    return """From: attacker@malicious.com
To: victim@company.com
Subject: Urgent: Your account has been compromised
Date: Mon, 15 Dec 2024 10:00:00 +0000
Content-Type: text/plain

Click here to verify your account: http://malicious-link.com/phish
"""


@pytest.fixture
def sample_behavior_data():
    """Sample user behavior data for AI analysis."""
    return {
        "user_id": "user123",
        "login_hour": 14,
        "login_day": 1,
        "session_duration": 3600.0,
        "actions_per_minute": 5.0,
        "unique_resources": 10,
        "data_accessed": 1024.0,
        "failed_attempts": 0,
        "location": "Nepal",
        "privilege_escalations": 0
    }


@pytest.fixture
def auth_headers():
    """Generate valid auth headers for testing."""
    from api.auth import create_access_token

    token = create_access_token({"sub": "1", "username": "testuser", "role": "analyst"})
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def invalid_auth_headers():
    """Invalid auth headers for testing."""
    return {"Authorization": "Bearer invalid-token"}


# Test utilities
class MockSecurityLogger:
    """Mock security logger for testing."""

    async def log_event(self, *args, **kwargs):
        pass

    async def get_event_statistics(self, hours=24):
        return {
            "total_events": 100,
            "by_severity": {"critical": 5, "high": 15, "medium": 30, "low": 50},
            "by_category": {"network": 40, "endpoint": 30, "email": 20, "other": 10},
            "by_hour": {},
            "top_source_ips": {"192.168.1.1": 10, "192.168.1.2": 8},
            "critical_events": []
        }

    async def query_events(self, **kwargs):
        return []

    async def start_background_flush(self):
        pass


class MockThreatIntel:
    """Mock threat intelligence collector for testing."""

    async def initialize(self):
        pass

    async def close(self):
        pass

    def get_statistics(self):
        return {"total_indicators": 1000, "malicious_ips": 500}

    def get_threat_info(self, indicator, indicator_type):
        return None

    def add_custom_indicator(self, indicator, indicator_type, threat_type):
        pass

    async def update_all_feeds(self):
        pass


class MockAIDetector:
    """Mock AI detector for testing."""

    async def initialize(self):
        pass

    async def save_models(self):
        pass

    async def detect_behavior_anomaly(self, user_id, behavior_data):
        return None

    async def get_threat_summary(self, hours=24):
        return {"total_detections": 0, "anomalies": []}
