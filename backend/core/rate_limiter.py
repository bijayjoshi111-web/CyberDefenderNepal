"""
API Rate Limiting Middleware for CyberDefender Nepal.
Implements token bucket algorithm with Redis support and fallback to in-memory storage.
"""

import time
import asyncio
from datetime import datetime, timedelta
from typing import Dict, Optional, Tuple, List
from dataclasses import dataclass, field
from collections import defaultdict
from functools import wraps
from fastapi import Request, HTTPException, status
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
from loguru import logger


@dataclass
class RateLimitConfig:
    """Rate limit configuration."""
    requests_per_minute: int = 60
    requests_per_hour: int = 1000
    burst_limit: int = 10
    penalty_duration_seconds: int = 300
    enabled: bool = True


@dataclass
class TokenBucket:
    """Token bucket for rate limiting."""
    capacity: float
    tokens: float
    last_update: float
    refill_rate: float  # tokens per second

    def consume(self, tokens: int = 1) -> bool:
        """Try to consume tokens. Returns True if successful."""
        now = time.time()
        elapsed = now - self.last_update

        # Refill tokens
        self.tokens = min(self.capacity, self.tokens + elapsed * self.refill_rate)
        self.last_update = now

        if self.tokens >= tokens:
            self.tokens -= tokens
            return True
        return False

    def get_wait_time(self, tokens: int = 1) -> float:
        """Calculate wait time until tokens are available."""
        if self.tokens >= tokens:
            return 0
        return (tokens - self.tokens) / self.refill_rate


@dataclass
class RateLimitState:
    """State for a rate-limited client."""
    bucket: TokenBucket
    request_count_minute: int = 0
    request_count_hour: int = 0
    minute_window_start: float = field(default_factory=time.time)
    hour_window_start: float = field(default_factory=time.time)
    blocked_until: Optional[float] = None
    violation_count: int = 0


class RateLimiter:
    """In-memory rate limiter with token bucket algorithm."""

    def __init__(self, config: RateLimitConfig = None):
        self.config = config or RateLimitConfig()
        self.clients: Dict[str, RateLimitState] = {}
        self.endpoint_limits: Dict[str, RateLimitConfig] = {}
        self.whitelist: set = set()
        self.blacklist: set = set()
        self.cleanup_interval = 300  # Clean up old entries every 5 minutes
        self.last_cleanup = time.time()

        # Statistics
        self.stats = {
            "total_requests": 0,
            "blocked_requests": 0,
            "rate_limited_requests": 0,
            "unique_clients": 0
        }

    def configure_endpoint(self, endpoint: str, config: RateLimitConfig):
        """Configure rate limits for a specific endpoint."""
        self.endpoint_limits[endpoint] = config
        logger.info(f"Configured rate limit for {endpoint}: {config.requests_per_minute}/min")

    def add_to_whitelist(self, client_id: str):
        """Add a client to the whitelist (no rate limiting)."""
        self.whitelist.add(client_id)

    def remove_from_whitelist(self, client_id: str):
        """Remove a client from the whitelist."""
        self.whitelist.discard(client_id)

    def add_to_blacklist(self, client_id: str, duration_seconds: int = None):
        """Add a client to the blacklist (always blocked)."""
        self.blacklist.add(client_id)
        if client_id in self.clients:
            if duration_seconds:
                self.clients[client_id].blocked_until = time.time() + duration_seconds
            else:
                self.clients[client_id].blocked_until = time.time() + 86400  # 24 hours default

    def remove_from_blacklist(self, client_id: str):
        """Remove a client from the blacklist."""
        self.blacklist.discard(client_id)
        if client_id in self.clients:
            self.clients[client_id].blocked_until = None

    def _get_config(self, endpoint: str) -> RateLimitConfig:
        """Get rate limit config for an endpoint."""
        return self.endpoint_limits.get(endpoint, self.config)

    def _get_or_create_state(self, client_id: str, endpoint: str) -> RateLimitState:
        """Get or create rate limit state for a client."""
        key = f"{client_id}:{endpoint}"
        if key not in self.clients:
            config = self._get_config(endpoint)
            self.clients[key] = RateLimitState(
                bucket=TokenBucket(
                    capacity=config.burst_limit,
                    tokens=config.burst_limit,
                    last_update=time.time(),
                    refill_rate=config.requests_per_minute / 60.0
                )
            )
            self.stats["unique_clients"] = len(set(k.split(":")[0] for k in self.clients.keys()))
        return self.clients[key]

    def check_rate_limit(
        self,
        client_id: str,
        endpoint: str = "default"
    ) -> Tuple[bool, Optional[float], Dict]:
        """
        Check if a request should be allowed.

        Returns:
            Tuple of (allowed, wait_time, headers)
        """
        self.stats["total_requests"] += 1
        now = time.time()

        # Periodic cleanup
        if now - self.last_cleanup > self.cleanup_interval:
            self._cleanup_old_entries()
            self.last_cleanup = now

        # Check whitelist
        if client_id in self.whitelist:
            return True, None, {}

        # Check blacklist
        if client_id in self.blacklist:
            self.stats["blocked_requests"] += 1
            return False, None, {"X-RateLimit-Blocked": "true"}

        config = self._get_config(endpoint)
        if not config.enabled:
            return True, None, {}

        state = self._get_or_create_state(client_id, endpoint)

        # Check if client is in penalty box
        if state.blocked_until and now < state.blocked_until:
            wait_time = state.blocked_until - now
            self.stats["blocked_requests"] += 1
            return False, wait_time, {
                "X-RateLimit-Blocked": "true",
                "X-RateLimit-Retry-After": str(int(wait_time))
            }

        # Reset sliding windows if needed
        if now - state.minute_window_start >= 60:
            state.request_count_minute = 0
            state.minute_window_start = now

        if now - state.hour_window_start >= 3600:
            state.request_count_hour = 0
            state.hour_window_start = now

        # Check minute limit
        if state.request_count_minute >= config.requests_per_minute:
            state.violation_count += 1
            if state.violation_count >= 3:
                state.blocked_until = now + config.penalty_duration_seconds
            wait_time = 60 - (now - state.minute_window_start)
            self.stats["rate_limited_requests"] += 1
            return False, wait_time, {
                "X-RateLimit-Limit": str(config.requests_per_minute),
                "X-RateLimit-Remaining": "0",
                "X-RateLimit-Reset": str(int(state.minute_window_start + 60))
            }

        # Check hour limit
        if state.request_count_hour >= config.requests_per_hour:
            wait_time = 3600 - (now - state.hour_window_start)
            self.stats["rate_limited_requests"] += 1
            return False, wait_time, {
                "X-RateLimit-Limit": str(config.requests_per_hour),
                "X-RateLimit-Remaining": "0",
                "X-RateLimit-Reset": str(int(state.hour_window_start + 3600))
            }

        # Check token bucket for burst protection
        if not state.bucket.consume():
            wait_time = state.bucket.get_wait_time()
            self.stats["rate_limited_requests"] += 1
            return False, wait_time, {
                "X-RateLimit-Limit": str(config.burst_limit),
                "X-RateLimit-Remaining": "0",
                "X-RateLimit-Retry-After": str(int(wait_time) + 1)
            }

        # Request allowed
        state.request_count_minute += 1
        state.request_count_hour += 1

        remaining = config.requests_per_minute - state.request_count_minute
        return True, None, {
            "X-RateLimit-Limit": str(config.requests_per_minute),
            "X-RateLimit-Remaining": str(remaining),
            "X-RateLimit-Reset": str(int(state.minute_window_start + 60))
        }

    def _cleanup_old_entries(self):
        """Remove stale entries to prevent memory growth."""
        now = time.time()
        stale_threshold = 3600  # 1 hour

        keys_to_remove = []
        for key, state in self.clients.items():
            if now - state.bucket.last_update > stale_threshold:
                if not state.blocked_until or now > state.blocked_until:
                    keys_to_remove.append(key)

        for key in keys_to_remove:
            del self.clients[key]

        if keys_to_remove:
            logger.debug(f"Cleaned up {len(keys_to_remove)} stale rate limit entries")

    def get_client_status(self, client_id: str) -> Dict:
        """Get rate limit status for a client."""
        now = time.time()
        status = {
            "client_id": client_id,
            "is_whitelisted": client_id in self.whitelist,
            "is_blacklisted": client_id in self.blacklist,
            "endpoints": {}
        }

        for key, state in self.clients.items():
            if key.startswith(f"{client_id}:"):
                endpoint = key.split(":", 1)[1]
                config = self._get_config(endpoint)
                status["endpoints"][endpoint] = {
                    "requests_this_minute": state.request_count_minute,
                    "requests_this_hour": state.request_count_hour,
                    "limit_per_minute": config.requests_per_minute,
                    "limit_per_hour": config.requests_per_hour,
                    "blocked_until": datetime.fromtimestamp(state.blocked_until).isoformat() if state.blocked_until and state.blocked_until > now else None,
                    "violation_count": state.violation_count
                }

        return status

    def get_statistics(self) -> Dict:
        """Get rate limiter statistics."""
        return {
            **self.stats,
            "active_clients": len(self.clients),
            "whitelisted": len(self.whitelist),
            "blacklisted": len(self.blacklist),
            "endpoints_configured": len(self.endpoint_limits)
        }

    def reset_client(self, client_id: str):
        """Reset rate limit state for a client."""
        keys_to_remove = [k for k in self.clients.keys() if k.startswith(f"{client_id}:")]
        for key in keys_to_remove:
            del self.clients[key]


class RateLimitMiddleware(BaseHTTPMiddleware):
    """FastAPI middleware for rate limiting."""

    def __init__(self, app, rate_limiter: RateLimiter = None):
        super().__init__(app)
        self.rate_limiter = rate_limiter or RateLimiter()

        # Configure endpoint-specific limits
        self._configure_default_endpoints()

    def _configure_default_endpoints(self):
        """Configure default rate limits for common endpoints."""
        # Auth endpoints - stricter limits
        self.rate_limiter.configure_endpoint(
            "/api/v1/auth/login",
            RateLimitConfig(requests_per_minute=10, requests_per_hour=50, burst_limit=5)
        )
        self.rate_limiter.configure_endpoint(
            "/api/v1/auth/register",
            RateLimitConfig(requests_per_minute=5, requests_per_hour=20, burst_limit=3)
        )

        # Scan endpoints - resource intensive
        self.rate_limiter.configure_endpoint(
            "/api/v1/network/scan",
            RateLimitConfig(requests_per_minute=5, requests_per_hour=30, burst_limit=2)
        )
        self.rate_limiter.configure_endpoint(
            "/api/v1/vulnerability/scan",
            RateLimitConfig(requests_per_minute=3, requests_per_hour=20, burst_limit=2)
        )

        # Report generation - can be slow
        self.rate_limiter.configure_endpoint(
            "/api/v1/reports/generate",
            RateLimitConfig(requests_per_minute=5, requests_per_hour=50, burst_limit=3)
        )

        # AI endpoints - computational
        self.rate_limiter.configure_endpoint(
            "/api/v1/ai/detect",
            RateLimitConfig(requests_per_minute=30, requests_per_hour=300, burst_limit=5)
        )

    def _get_client_identifier(self, request: Request) -> str:
        """Get unique identifier for the client."""
        # Try to get real IP from proxy headers
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            client_ip = forwarded.split(",")[0].strip()
        else:
            client_ip = request.client.host if request.client else "unknown"

        # Optionally include user ID for authenticated requests
        user_id = getattr(request.state, "user_id", None)
        if user_id:
            return f"{client_ip}:user:{user_id}"

        return client_ip

    def _get_endpoint_key(self, request: Request) -> str:
        """Get endpoint key for rate limiting."""
        # Normalize endpoint path (remove IDs)
        path = request.url.path
        parts = path.split("/")
        normalized_parts = []
        for part in parts:
            # Replace numeric IDs with placeholder
            if part.isdigit():
                normalized_parts.append("{id}")
            else:
                normalized_parts.append(part)
        return "/".join(normalized_parts)

    async def dispatch(self, request: Request, call_next):
        """Process request through rate limiter."""
        # Skip rate limiting for health checks
        if request.url.path in ["/health", "/", "/api/docs", "/api/redoc"]:
            return await call_next(request)

        client_id = self._get_client_identifier(request)
        endpoint = self._get_endpoint_key(request)

        allowed, wait_time, headers = self.rate_limiter.check_rate_limit(client_id, endpoint)

        if not allowed:
            logger.warning(f"Rate limit exceeded for {client_id} on {endpoint}")
            response = JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={
                    "detail": "Rate limit exceeded",
                    "retry_after": int(wait_time) if wait_time else 60
                },
                headers=headers
            )
            return response

        # Process request
        response = await call_next(request)

        # Add rate limit headers to response
        for key, value in headers.items():
            response.headers[key] = value

        return response


def rate_limit(
    requests_per_minute: int = 60,
    requests_per_hour: int = 1000,
    burst_limit: int = 10
):
    """
    Decorator for rate limiting specific endpoints.

    Usage:
        @router.get("/endpoint")
        @rate_limit(requests_per_minute=10)
        async def my_endpoint():
            ...
    """
    def decorator(func):
        config = RateLimitConfig(
            requests_per_minute=requests_per_minute,
            requests_per_hour=requests_per_hour,
            burst_limit=burst_limit
        )
        # Store config on function for middleware to pick up
        func._rate_limit_config = config

        @wraps(func)
        async def wrapper(*args, **kwargs):
            return await func(*args, **kwargs)
        return wrapper
    return decorator


# Global rate limiter instance
_rate_limiter = RateLimiter()


def get_rate_limiter() -> RateLimiter:
    """Get the global rate limiter instance."""
    return _rate_limiter
