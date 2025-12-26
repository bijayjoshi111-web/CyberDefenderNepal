"""
Unit tests for authentication module.
"""
import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from datetime import datetime, timedelta
from jose import jwt

import sys
sys.path.insert(0, str(__file__).replace('\\tests\\test_auth.py', '\\backend'))

from api.auth import (
    verify_password,
    get_password_hash,
    create_access_token,
    create_refresh_token,
    decode_token,
    user_to_response,
    validate_password_strength,
)
from database.models import User, UserRole


class TestPasswordHashing:
    """Tests for password hashing functions."""

    def test_password_hash_creates_valid_hash(self):
        """Test that password hashing creates a valid bcrypt hash."""
        password = "testpassword123"
        hashed = get_password_hash(password)

        assert hashed != password
        assert hashed.startswith("$2b$")
        assert len(hashed) == 60

    def test_password_verification_succeeds_with_correct_password(self):
        """Test password verification with correct password."""
        password = "testpassword123"
        hashed = get_password_hash(password)

        assert verify_password(password, hashed) is True

    def test_password_verification_fails_with_wrong_password(self):
        """Test password verification with wrong password."""
        password = "testpassword123"
        wrong_password = "wrongpassword"
        hashed = get_password_hash(password)

        assert verify_password(wrong_password, hashed) is False

    def test_different_passwords_produce_different_hashes(self):
        """Test that different passwords produce different hashes."""
        password1 = "password1"
        password2 = "password2"

        hash1 = get_password_hash(password1)
        hash2 = get_password_hash(password2)

        assert hash1 != hash2

    def test_same_password_produces_different_hashes(self):
        """Test that same password produces different hashes due to salt."""
        password = "samepassword"

        hash1 = get_password_hash(password)
        hash2 = get_password_hash(password)

        assert hash1 != hash2
        assert verify_password(password, hash1) is True
        assert verify_password(password, hash2) is True


class TestTokenCreation:
    """Tests for JWT token creation."""

    @patch('api.auth.settings')
    def test_create_access_token_with_default_expiry(self, mock_settings):
        """Test access token creation with default expiry."""
        mock_settings.JWT_SECRET_KEY = "test-secret"
        mock_settings.JWT_ALGORITHM = "HS256"
        mock_settings.ACCESS_TOKEN_EXPIRE_MINUTES = 30

        token_data = {"sub": "1", "username": "testuser"}
        token = create_access_token(token_data)

        assert token is not None
        assert isinstance(token, str)

        decoded = jwt.decode(token, "test-secret", algorithms=["HS256"])
        assert decoded["sub"] == "1"
        assert decoded["username"] == "testuser"
        assert decoded["type"] == "access"
        assert "exp" in decoded

    @patch('api.auth.settings')
    def test_create_access_token_with_custom_expiry(self, mock_settings):
        """Test access token creation with custom expiry."""
        mock_settings.JWT_SECRET_KEY = "test-secret"
        mock_settings.JWT_ALGORITHM = "HS256"

        token_data = {"sub": "1"}
        expires = timedelta(hours=1)
        token = create_access_token(token_data, expires_delta=expires)

        decoded = jwt.decode(token, "test-secret", algorithms=["HS256"])
        assert decoded["sub"] == "1"

    @patch('api.auth.settings')
    def test_create_refresh_token(self, mock_settings):
        """Test refresh token creation."""
        mock_settings.JWT_SECRET_KEY = "test-secret"
        mock_settings.JWT_ALGORITHM = "HS256"

        token_data = {"sub": "1", "username": "testuser"}
        token = create_refresh_token(token_data)

        assert token is not None
        decoded = jwt.decode(token, "test-secret", algorithms=["HS256"])
        assert decoded["type"] == "refresh"
        assert "exp" in decoded


class TestTokenDecoding:
    """Tests for JWT token decoding."""

    @patch('api.auth.settings')
    def test_decode_valid_token(self, mock_settings):
        """Test decoding a valid token."""
        mock_settings.JWT_SECRET_KEY = "test-secret"
        mock_settings.JWT_ALGORITHM = "HS256"

        token = jwt.encode(
            {"sub": "1", "exp": datetime.utcnow() + timedelta(hours=1)},
            "test-secret",
            algorithm="HS256"
        )

        payload = decode_token(token)
        assert payload["sub"] == "1"

    @patch('api.auth.settings')
    def test_decode_invalid_token_raises_exception(self, mock_settings):
        """Test that decoding invalid token raises HTTPException."""
        mock_settings.JWT_SECRET_KEY = "test-secret"
        mock_settings.JWT_ALGORITHM = "HS256"

        from fastapi import HTTPException

        with pytest.raises(HTTPException) as exc_info:
            decode_token("invalid-token")

        assert exc_info.value.status_code == 401

    @patch('api.auth.settings')
    def test_decode_expired_token_raises_exception(self, mock_settings):
        """Test that decoding expired token raises HTTPException."""
        mock_settings.JWT_SECRET_KEY = "test-secret"
        mock_settings.JWT_ALGORITHM = "HS256"

        from fastapi import HTTPException

        token = jwt.encode(
            {"sub": "1", "exp": datetime.utcnow() - timedelta(hours=1)},
            "test-secret",
            algorithm="HS256"
        )

        with pytest.raises(HTTPException) as exc_info:
            decode_token(token)

        assert exc_info.value.status_code == 401


class TestUserToResponse:
    """Tests for user to response conversion."""

    def test_user_to_response_converts_correctly(self):
        """Test user model to response conversion."""
        user = MagicMock(spec=User)
        user.id = 1
        user.username = "testuser"
        user.email = "test@example.com"
        user.full_name = "Test User"
        user.role = UserRole.ANALYST
        user.department = "Security"
        user.is_active = True
        user.created_at = datetime(2024, 1, 1, 0, 0, 0)
        user.last_login = datetime(2024, 1, 15, 10, 0, 0)

        response = user_to_response(user)

        assert response.id == 1
        assert response.username == "testuser"
        assert response.email == "test@example.com"
        assert response.full_name == "Test User"
        assert response.role == "analyst"
        assert response.department == "Security"
        assert response.is_active is True

    def test_user_to_response_handles_none_values(self):
        """Test user to response with None optional values."""
        user = MagicMock(spec=User)
        user.id = 1
        user.username = "testuser"
        user.email = "test@example.com"
        user.full_name = None
        user.role = UserRole.VIEWER
        user.department = None
        user.is_active = True
        user.created_at = datetime.utcnow()
        user.last_login = None

        response = user_to_response(user)

        assert response.full_name is None
        assert response.department is None
        assert response.last_login is None


class TestUserRoles:
    """Tests for user role functionality."""

    def test_user_role_enum_values(self):
        """Test UserRole enum has correct values."""
        assert UserRole.VIEWER.value == "viewer"
        assert UserRole.ANALYST.value == "analyst"
        assert UserRole.ADMIN.value == "admin"
        assert UserRole.SUPER_ADMIN.value == "super_admin"

    def test_user_role_from_string(self):
        """Test creating UserRole from string."""
        role = UserRole("analyst")
        assert role == UserRole.ANALYST

    def test_invalid_user_role_raises_error(self):
        """Test that invalid role string raises ValueError."""
        with pytest.raises(ValueError):
            UserRole("invalid_role")


class TestPasswordStrengthValidation:
    """Tests for password strength validation."""

    def test_valid_strong_password(self):
        """Test that a strong password passes validation."""
        is_valid, error = validate_password_strength("SecurePass123!")
        assert is_valid is True
        assert error == ""

    def test_password_too_short(self):
        """Test password shorter than 8 characters fails."""
        is_valid, error = validate_password_strength("Pass1!")
        assert is_valid is False
        assert "8 characters" in error

    def test_password_too_long(self):
        """Test password longer than 128 characters fails."""
        long_password = "A" * 100 + "a" * 20 + "1" * 10 + "!"
        is_valid, error = validate_password_strength(long_password)
        assert is_valid is False
        assert "128 characters" in error

    def test_password_missing_uppercase(self):
        """Test password without uppercase letter fails."""
        is_valid, error = validate_password_strength("securepass123!")
        assert is_valid is False
        assert "uppercase" in error

    def test_password_missing_lowercase(self):
        """Test password without lowercase letter fails."""
        is_valid, error = validate_password_strength("SECUREPASS123!")
        assert is_valid is False
        assert "lowercase" in error

    def test_password_missing_digit(self):
        """Test password without digit fails."""
        is_valid, error = validate_password_strength("SecurePassword!")
        assert is_valid is False
        assert "digit" in error

    def test_password_missing_special_character(self):
        """Test password without special character fails."""
        is_valid, error = validate_password_strength("SecurePass123")
        assert is_valid is False
        assert "special character" in error

    def test_various_valid_passwords(self):
        """Test various valid password combinations."""
        valid_passwords = [
            "MyP@ssw0rd!",
            "Complex1ty$",
            "Str0ng#Pass",
            "Valid123!@#",
            "P@ssword99"
        ]
        for password in valid_passwords:
            is_valid, _ = validate_password_strength(password)
            assert is_valid is True, f"Password '{password}' should be valid"

    def test_various_special_characters(self):
        """Test that various special characters are accepted."""
        special_chars = "!@#$%^&*(),.?\":{}|<>"
        for char in special_chars:
            password = f"Password1{char}"
            is_valid, error = validate_password_strength(password)
            assert is_valid is True, f"Password with '{char}' should be valid: {error}"
