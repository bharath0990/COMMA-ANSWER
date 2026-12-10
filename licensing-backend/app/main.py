from contextlib import asynccontextmanager
from typing import Optional

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import dashboard as dashboard_routes
from app.api.deps import get_db
from app.api.v1 import admin as admin_v1
from app.api.v1 import auth as auth_v1
from app.api.v1 import challenges as challenges_v1
from app.api.v1 import keys as keys_v1
from app.api.v1 import licenses as licenses_v1
from app.core.config import Settings, get_settings
from app.core.rate_limit import create_rate_limiter
from app.database.session import build_async_engine, build_session_factory
from app.schemas.health import HealthResponse
from app.services.licensing import resolve_app_signing_keypair


def create_app(settings: Optional[Settings] = None) -> FastAPI:
    """Create the FastAPI application with hardened security middleware and readiness checks."""
    resolved_settings = settings or get_settings()
    signing_kid, signing_private_key, signing_public_pem = resolve_app_signing_keypair(
        resolved_settings
    )

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        engine = build_async_engine(resolved_settings.database_url)
        application.state.engine = engine
        application.state.session_factory = build_session_factory(engine)
        try:
            yield
        finally:
            if engine is not None:
                await engine.dispose()

    application = FastAPI(
        title=resolved_settings.app_name,
        version="0.5.0-stage2f",
        docs_url="/docs" if not resolved_settings.is_production else None,
        redoc_url="/redoc" if not resolved_settings.is_production else None,
        lifespan=lifespan,
    )
    application.state.settings = resolved_settings
    application.state.rate_limiter = create_rate_limiter(
        redis_url=resolved_settings.redis_url,
        fail_closed_sensitive=resolved_settings.rate_limit_fail_closed_sensitive,
    )
    application.state.signing_kid = signing_kid
    application.state.signing_private_key = signing_private_key
    application.state.signing_public_pem = signing_public_pem

    @application.exception_handler(SQLAlchemyError)
    async def sqlalchemy_exception_handler(_request: Request, _exc: SQLAlchemyError):
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "detail": {
                    "code": "DATABASE_UNAVAILABLE",
                    "message": "Database service is temporarily unavailable.",
                }
            },
        )

    @application.exception_handler(Exception)
    async def unhandled_exception_handler(_request: Request, _exc: Exception):
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "detail": {
                    "code": "INTERNAL_ERROR",
                    "message": "An unexpected internal error occurred.",
                }
            },
        )

    @application.middleware("http")
    async def security_and_size_middleware(request: Request, call_next):
        # 1. Enforce HTTPS in production; honor X-Forwarded-Proto ONLY when proxy headers are trusted
        if resolved_settings.is_production and request.url.path != "/health":
            is_https = request.url.scheme == "https"
            if not is_https and resolved_settings.trust_proxy_headers:
                forwarded_proto = (
                    (request.headers.get("x-forwarded-proto") or "")
                    .split(",")[0]
                    .strip()
                    .lower()
                )
                is_https = forwarded_proto == "https"
            if not is_https:
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"detail": {"code": "HTTPS_REQUIRED", "message": "HTTPS is required."}},
                )

        # 2. Enforce strict request body size limit
        max_bytes = resolved_settings.max_request_body_bytes
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > max_bytes:
                    return JSONResponse(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        content={
                            "detail": {
                                "code": "REQUEST_TOO_LARGE",
                                "message": "Request body exceeds size limit.",
                            }
                        },
                    )
            except ValueError:
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={
                        "detail": {
                            "code": "INVALID_CONTENT_LENGTH",
                            "message": "Invalid Content-Length header.",
                        }
                    },
                )
        elif request.method.upper() in {"POST", "PUT", "PATCH"}:
            body = await request.body()
            if len(body) > max_bytes:
                return JSONResponse(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    content={
                        "detail": {
                            "code": "REQUEST_TOO_LARGE",
                            "message": "Request body exceeds size limit.",
                        }
                    },
                )

        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Cache-Control"] = "no-store"
        if request.url.path.startswith("/admin"):
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; script-src 'self'; style-src 'self'; "
                "img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
            )
        if resolved_settings.is_production:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    @application.get("/health", response_model=HealthResponse, tags=["system"])
    async def health() -> HealthResponse:
        """Liveness endpoint."""
        return HealthResponse(
            status="ok",
            app=resolved_settings.app_name,
            environment=resolved_settings.app_env,
        )

    @application.get("/ready", tags=["system"])
    async def ready(db: AsyncSession = Depends(get_db)) -> dict[str, str]:
        """Readiness endpoint verifying database connectivity without leaking details."""
        try:
            await db.execute(text("SELECT 1"))
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail={
                    "code": "DATABASE_UNAVAILABLE",
                    "message": "Database readiness check failed.",
                },
            ) from exc
        return {"status": "ready"}

    application.include_router(dashboard_routes.router)
    application.include_router(auth_v1.router, prefix=resolved_settings.api_prefix)
    application.include_router(licenses_v1.router, prefix=resolved_settings.api_prefix)
    application.include_router(admin_v1.router, prefix=resolved_settings.api_prefix)
    application.include_router(challenges_v1.router, prefix=resolved_settings.api_prefix)
    application.include_router(keys_v1.router, prefix=resolved_settings.api_prefix)
    return application


app = create_app()
