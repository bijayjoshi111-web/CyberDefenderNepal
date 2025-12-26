import asyncio
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from loguru import logger
import sys
from jose import jwt, JWTError

from config import get_settings
from database import init_db, close_db
from api.routes import router, threat_intel, ai_detector, security_logger
from api.auth import router as auth_router
from core.websocket import ws_manager, heartbeat_task
from core.rate_limiter import RateLimitMiddleware, get_rate_limiter
from core.request_id import RequestIDMiddleware, get_request_id

settings = get_settings()

logger.remove()
logger.add(
    sys.stdout,
    format="<green>{time:YYYY-MM-DD HH:mm:ss}</green> | <level>{level: <8}</level> | <cyan>{name}</cyan>:<cyan>{function}</cyan>:<cyan>{line}</cyan> - <level>{message}</level>",
    level=settings.LOG_LEVEL
)
logger.add(
    settings.LOG_FILE,
    rotation="100 MB",
    retention="30 days",
    compression="gz",
    level=settings.LOG_LEVEL
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan manager."""
    logger.info("Starting CyberDefender Nepal...")

    try:
        await init_db()
        logger.info("Database initialized")
    except Exception as e:
        logger.warning(f"Database initialization skipped: {e}")

    try:
        await threat_intel.initialize()
        logger.info("Threat intelligence initialized")
    except Exception as e:
        logger.warning(f"Threat intel initialization error: {e}")

    try:
        await ai_detector.initialize()
        logger.info("AI detector initialized")
    except Exception as e:
        logger.warning(f"AI detector initialization error: {e}")

    asyncio.create_task(security_logger.start_background_flush())
    asyncio.create_task(heartbeat_task())
    logger.info("Background tasks started")

    logger.info(f"{settings.APP_NAME} v{settings.APP_VERSION} started successfully")

    yield

    logger.info("Shutting down...")

    try:
        await threat_intel.close()
        await ai_detector.save_models()
        await close_db()
    except Exception as e:
        logger.error(f"Shutdown error: {e}")

    logger.info("Shutdown complete")


app = FastAPI(
    title=settings.APP_NAME,
    description="AI-powered cybersecurity monitoring and threat detection system for government networks",
    version=settings.APP_VERSION,
    lifespan=lifespan,
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    openapi_url="/api/openapi.json"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_HOSTS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Add request ID middleware (first, so it's available for all other middleware)
app.add_middleware(RequestIDMiddleware)

# Add rate limiting middleware
app.add_middleware(RateLimitMiddleware, rate_limiter=get_rate_limiter())


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    """Global exception handler."""
    import traceback
    request_id = getattr(request.state, 'request_id', None) or get_request_id()
    error_id = f"ERR-{request_id or id(exc)}"
    logger.error(f"[{error_id}] Unhandled exception: {exc}\n{traceback.format_exc()}")

    # In production, don't expose internal error details
    if settings.DEBUG:
        return JSONResponse(
            status_code=500,
            content={
                "detail": "An internal error occurred",
                "error": str(exc),
                "error_id": error_id,
                "request_id": request_id
            }
        )
    return JSONResponse(
        status_code=500,
        content={
            "detail": "An internal error occurred. Please contact support.",
            "error_id": error_id,
            "request_id": request_id
        }
    )


app.include_router(auth_router, prefix=settings.API_V1_PREFIX, tags=["Authentication"])
app.include_router(router, prefix=settings.API_V1_PREFIX, tags=["API v1"])


@app.get("/")
async def root():
    """Root endpoint."""
    return {
        "name": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "status": "operational",
        "api_docs": "/api/docs"
    }


@app.get("/health")
async def health_check():
    """Health check endpoint with service status."""
    from datetime import datetime
    from database.connection import async_session_maker
    from sqlalchemy import text

    health_status = {
        "status": "healthy",
        "timestamp": datetime.utcnow().isoformat(),
        "version": settings.APP_VERSION,
        "services": {
            "api": "up",
            "database": "unknown",
            "websocket": "up"
        }
    }

    # Check database connectivity
    try:
        async with async_session_maker() as session:
            await session.execute(text("SELECT 1"))
            health_status["services"]["database"] = "up"
    except Exception as e:
        health_status["services"]["database"] = "down"
        health_status["status"] = "degraded"
        logger.warning(f"Health check: Database unavailable - {e}")

    # Check WebSocket manager
    try:
        ws_stats = ws_manager.get_stats()
        health_status["services"]["websocket"] = "up"
        health_status["websocket_connections"] = ws_stats.get("total_connections", 0)
    except Exception:
        health_status["services"]["websocket"] = "unknown"

    return health_status


@app.websocket("/ws/alerts")
async def websocket_alerts(
    websocket: WebSocket,
    token: str = Query(default=None)
):
    """WebSocket endpoint for real-time alerts."""
    user_id = None
    user_role = None

    # Validate token if provided
    if token:
        try:
            payload = jwt.decode(token, settings.SECRET_KEY, algorithms=["HS256"])
            user_id = str(payload.get("sub"))
            user_role = payload.get("role", "viewer")
        except JWTError:
            logger.warning("Invalid WebSocket token")
        except Exception as e:
            logger.error(f"Token validation error: {e}")

    await ws_manager.connect(websocket, user_id=user_id, user_role=user_role)

    try:
        while True:
            # Wait for incoming messages (client can send commands)
            data = await websocket.receive_text()
            try:
                import json
                message = json.loads(data) if isinstance(data, str) else data
                if isinstance(message, dict):
                    msg_type = message.get("type")
                    if msg_type == "ping":
                        await websocket.send_json({"type": "pong", "data": {}})
                    elif msg_type == "subscribe":
                        # Handle subscription to specific alert types
                        alert_types = message.get("alert_types", [])
                        if isinstance(alert_types, list):
                            logger.debug(f"Client subscribed to: {alert_types}")
            except json.JSONDecodeError:
                logger.warning("Invalid JSON received on WebSocket")
            except Exception as e:
                logger.error(f"WebSocket message processing error: {e}")

    except WebSocketDisconnect:
        await ws_manager.disconnect(websocket)
    except Exception as e:
        logger.error(f"WebSocket error: {e}")
        await ws_manager.disconnect(websocket)


@app.get("/ws/stats")
async def websocket_stats():
    """Get WebSocket connection statistics."""
    return ws_manager.get_stats()


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=settings.DEBUG,
        workers=1
    )
