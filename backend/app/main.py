from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse
import structlog
import uuid

from app.config import settings
from app.database import init_db, close_db
from app.core.exceptions import SecureGuardException

logger = structlog.get_logger()

@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("secureguard.startup", version=settings.APP_VERSION, env=settings.ENVIRONMENT)
    await init_db()
    yield
    await close_db()
    logger.info("secureguard.shutdown")

app = FastAPI(
    title="SecureGuard API",
    description="Enterprise Autonomous Security Agent Platform",
    version=settings.APP_VERSION,
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

# Middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

if settings.ENVIRONMENT == "production":
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["*"])

@app.middleware("http")
async def request_id_middleware(request: Request, call_next):
    request_id = request.headers.get("X-Request-ID", str(uuid.uuid4()))
    structlog.contextvars.bind_contextvars(request_id=request_id)
    response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    return response

@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response

# Exception handlers
@app.exception_handler(SecureGuardException)
async def secureguard_exception_handler(request: Request, exc: SecureGuardException):
    status_code = getattr(exc, "status_code", status.HTTP_500_INTERNAL_SERVER_ERROR)
    logger.warning("secureguard.exception", code=exc.code, message=exc.message)
    return JSONResponse(
        status_code=status_code,
        content={"error": exc.code, "message": exc.message, "details": exc.details},
    )

@app.exception_handler(Exception)
async def generic_exception_handler(request: Request, exc: Exception):
    logger.error("unhandled.exception", error=str(exc), exc_info=True)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"error": "INTERNAL_ERROR", "message": "An unexpected error occurred"},
    )

# Routers
from app.api.routes import health, organizations, repositories, scans, findings, pull_requests, audit, webhooks, slack, policies, auth

app.include_router(health.router, tags=["Health"])
app.include_router(auth.router, prefix="/api/v1", tags=["Auth"])
app.include_router(organizations.router, prefix="/api/v1", tags=["Organizations"])
app.include_router(repositories.router, prefix="/api/v1", tags=["Repositories"])
app.include_router(scans.router, prefix="/api/v1", tags=["Scans"])
app.include_router(findings.router, prefix="/api/v1", tags=["Findings"])
app.include_router(pull_requests.router, prefix="/api/v1", tags=["Pull Requests"])
app.include_router(audit.router, prefix="/api/v1", tags=["Audit"])
app.include_router(webhooks.router, prefix="/api/v1", tags=["Webhooks"])
app.include_router(slack.router, prefix="/api/v1", tags=["Slack"])
app.include_router(policies.router, prefix="/api/v1", tags=["Policies"])
