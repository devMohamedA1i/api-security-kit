"""Hardened FastAPI application factory."""

from __future__ import annotations

import secrets

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from .config import SecuritySettings

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    ),
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
}


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, settings=None):
        super().__init__(app)
        self.settings = settings or SecuritySettings()

    async def dispatch(self, request, call_next):
        if request.method in {"POST", "PUT", "PATCH"}:
            raw_length = request.headers.get("content-length")
            if raw_length is not None:
                try:
                    declared = int(raw_length)
                except ValueError:
                    return JSONResponse(
                        status_code=400, content={"detail": "invalid content-length header"}
                    )
                if declared < 0:
                    return JSONResponse(
                        status_code=400, content={"detail": "invalid content-length header"}
                    )
                if declared > self.settings.max_body_bytes:
                    return JSONResponse(
                        status_code=413, content={"detail": "request body too large"}
                    )
            body = await request.body()
            if len(body) > self.settings.max_body_bytes:
                return JSONResponse(status_code=413, content={"detail": "request body too large"})
        response = await call_next(request)
        headers = dict(SECURITY_HEADERS)
        headers["Content-Security-Policy"] = self.settings.content_security_policy
        headers["Strict-Transport-Security"] = (
            f"max-age={self.settings.hsts_max_age}; includeSubDomains"
        )
        for name, value in headers.items():
            response.headers[name] = value
        if not request.headers.get("x-request-id"):
            response.headers["X-Request-ID"] = secrets.token_hex(12)
        return response


def create_app(settings=None):
    settings = settings or SecuritySettings()
    app = FastAPI(
        title=settings.service_name,
        version="0.1.0",
        docs_url="/docs" if settings.enable_docs else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.enable_docs else None,
    )
    app.state.settings = settings
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=settings.cors_allow_credentials,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
    )
    app.add_middleware(SecurityHeadersMiddleware, settings=settings)

    @app.get("/health")
    async def health():
        return {"status": "ok"}

    @app.get("/protected")
    async def protected(request: Request):
        auth = request.headers.get("authorization", "")
        if not auth.lower().startswith("bearer ") or not auth[7:].strip():
            return JSONResponse(status_code=401, content={"detail": "bearer token required"})
        return {"authenticated": True}

    return app
