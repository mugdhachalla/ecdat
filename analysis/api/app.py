"""
FastAPI application factory for the ECDAT backend application layer.

Conceptually:  HTTP Route -> Application Service -> Intelligence/Persistence -> Response DTO.

This module wires routers, CORS, and error handlers together. It contains
no business logic of its own.
"""

import os

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from analysis.api.errors import register_exception_handlers
from analysis.api.routes import dashboard, findings, repositories, runtime, scans

API_V1_PREFIX = "/api/v1"

# Environment-based CORS (Step 22): a comma-separated allow-list via
# ECDAT_CORS_ORIGINS, defaulting to the standard local dev origins for the
# React frontend (frontend/): Vite dev server on 5173 and the Docker/nginx
# frontend on 3000. Never wildcard ("*") by
# default -- that would also require disabling credentials, and there is no
# justification for unrestricted production CORS in this MVP.
_DEFAULT_DEV_ORIGINS = [
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]


def _resolve_cors_origins() -> list[str]:
    raw = os.environ.get("ECDAT_CORS_ORIGINS")
    if raw is None:
        return _DEFAULT_DEV_ORIGINS
    return [origin.strip() for origin in raw.split(",") if origin.strip()]


def create_app() -> FastAPI:
    app = FastAPI(
        title="ECDAT API",
        description=(
            "Enterprise Cryptographic Discovery & Analysis Tool -- application "
            "layer exposing existing ECDAT intelligence over HTTP. See "
            "docs/api_specification.md."
        ),
        version="0.5.0",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=_resolve_cors_origins(),
        allow_credentials=True,
        allow_methods=["GET", "POST"],
        allow_headers=["*"],
    )

    register_exception_handlers(app)

    app.include_router(repositories.router, prefix=API_V1_PREFIX)
    app.include_router(scans.router, prefix=API_V1_PREFIX)
    app.include_router(findings.router, prefix=API_V1_PREFIX)
    app.include_router(dashboard.router, prefix=API_V1_PREFIX)
    app.include_router(runtime.router, prefix=API_V1_PREFIX)

    return app


app = create_app()
