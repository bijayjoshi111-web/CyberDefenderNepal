"""
Request ID Middleware for CyberDefender Nepal.
Adds unique request IDs to each request for tracing and debugging.
"""

import uuid
from contextvars import ContextVar
from typing import Optional
from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from loguru import logger


# Context variable to store request ID across async context
request_id_ctx: ContextVar[Optional[str]] = ContextVar('request_id', default=None)


def get_request_id() -> Optional[str]:
    """Get the current request ID from context."""
    return request_id_ctx.get()


def generate_request_id() -> str:
    """Generate a unique request ID."""
    return f"req-{uuid.uuid4().hex[:12]}"


class RequestIDMiddleware(BaseHTTPMiddleware):
    """Middleware to add request ID to each request."""

    def __init__(self, app, header_name: str = "X-Request-ID"):
        super().__init__(app)
        self.header_name = header_name

    async def dispatch(self, request: Request, call_next):
        # Check if client provided a request ID
        request_id = request.headers.get(self.header_name)

        # Generate one if not provided
        if not request_id:
            request_id = generate_request_id()

        # Store in context variable
        token = request_id_ctx.set(request_id)

        # Store on request state for easy access
        request.state.request_id = request_id

        # Add request ID to logger context
        with logger.contextualize(request_id=request_id):
            try:
                # Log incoming request
                logger.debug(
                    f"Request started: {request.method} {request.url.path}",
                    extra={"client_ip": self._get_client_ip(request)}
                )

                # Process request
                response = await call_next(request)

                # Add request ID to response headers
                response.headers[self.header_name] = request_id

                # Log completed request
                logger.debug(
                    f"Request completed: {request.method} {request.url.path} - {response.status_code}",
                    extra={"status_code": response.status_code}
                )

                return response

            except Exception as e:
                logger.error(
                    f"Request failed: {request.method} {request.url.path} - {str(e)}",
                    exc_info=True
                )
                raise
            finally:
                # Reset context variable
                request_id_ctx.reset(token)

    def _get_client_ip(self, request: Request) -> str:
        """Get client IP from request, handling proxy headers."""
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            return forwarded.split(",")[0].strip()
        return request.client.host if request.client else "unknown"


class RequestIDLogFilter:
    """Log filter to add request ID to log records."""

    def __call__(self, record):
        request_id = get_request_id()
        record["extra"]["request_id"] = request_id or "no-request"
        return True
