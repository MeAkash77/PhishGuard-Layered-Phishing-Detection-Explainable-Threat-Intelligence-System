import logging
import threading

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.core.config import settings
from app.api.v1.routes import (
    health,
    scan,
    history,
    auth,
    reports,
    analytics,
    qr,
)
from app.services.intelligence_engine.threat_feeds.feed_engine import sync_feeds

# -----------------------------------------------------------------------------
# Logging
# -----------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%SZ",
)

logger = logging.getLogger(__name__)

# -----------------------------------------------------------------------------
# FastAPI App
# -----------------------------------------------------------------------------

app = FastAPI(
    title=settings.PROJECT_NAME,
    description=settings.DESCRIPTION,
    version=settings.VERSION,
    openapi_url=f"{settings.API_V1_STR}/openapi.json",
    docs_url=f"{settings.API_V1_STR}/docs",
    redoc_url=None,
)

# -----------------------------------------------------------------------------
# Startup
# -----------------------------------------------------------------------------

@app.on_event("startup")
def startup_event():
    logger.info("Initializing background tasks on startup...")

    # Run feed sync in background
    threading.Thread(
        target=sync_feeds,
        daemon=True
    ).start()

# -----------------------------------------------------------------------------
# Global Exception Handler
# -----------------------------------------------------------------------------

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.exception(
        "Unhandled exception on %s %s",
        request.method,
        request.url.path,
    )

    return JSONResponse(
        status_code=500,
        content={
            "success": False,
            "message": "An unexpected server error occurred. Please try again.",
            "error_code": "INTERNAL_SERVER_ERROR",
        },
    )

# -----------------------------------------------------------------------------
# CORS
# -----------------------------------------------------------------------------

origins = [
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "https://phish-guard-layered-phishing-detect.vercel.app",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_origin_regex=r"https://.*\.vercel\.app",
    allow_credentials=True,
    allow_methods=[
        "GET",
        "POST",
        "OPTIONS",
    ],
    allow_headers=[
        "Authorization",
        "Content-Type",
        "Accept",
    ],
    expose_headers=[
        "Content-Disposition",
    ],
)

# -----------------------------------------------------------------------------
# Routes
# -----------------------------------------------------------------------------

app.include_router(
    health.router,
    prefix=f"{settings.API_V1_STR}/health",
    tags=["Health"],
)

app.include_router(
    auth.router,
    prefix=f"{settings.API_V1_STR}/auth",
    tags=["Auth"],
)

app.include_router(
    scan.router,
    prefix=f"{settings.API_V1_STR}/scan",
    tags=["Scan"],
)

app.include_router(
    history.router,
    prefix=f"{settings.API_V1_STR}/history",
    tags=["History"],
)

app.include_router(
    reports.router,
    prefix=f"{settings.API_V1_STR}/reports",
    tags=["Reports"],
)

app.include_router(
    analytics.router,
    prefix=f"{settings.API_V1_STR}/analytics",
    tags=["Analytics"],
)

app.include_router(
    qr.router,
    prefix=f"{settings.API_V1_STR}/qr",
    tags=["QR"],
)

# -----------------------------------------------------------------------------
# Root
# -----------------------------------------------------------------------------

@app.get("/")
def root():
    return {
        "status": "healthy",
        "version": settings.VERSION,
        "message": "PhishGuard Backend Running"
    }
