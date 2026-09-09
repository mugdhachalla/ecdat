"""
Consistent API error handling for the ECDAT application layer.

Design rule (docs/api_specification.md, Step 23 of the Phase 0.5 task):
- 404 for a missing repository/finding.
- 400 for a malformed request the route itself can detect.
- 422 for a request body/query FastAPI's own schema validation rejects, or
  for a value an intelligence contract's __post_init__ rejected (e.g. an
  out-of-range RiskContext field) -- surfaced, never swallowed.
- 500 only for a genuinely unexpected failure; the raw exception/traceback
  is never sent to the client, only logged server-side conceptually.

UNKNOWN and UNCERTAIN are valid ECDAT states, not errors -- nothing in this
module ever raises because a RiskAssessment is UNCERTAIN or a
QuantumVulnerabilityStatus is UNKNOWN. Those values are returned as normal
200 response fields.
"""

from typing import Any, Dict, Optional

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel


class ErrorResponse(BaseModel):
    """Uniform error envelope returned by every non-2xx ECDAT API response."""

    error: str
    message: str
    details: Optional[Dict[str, Any]] = None


class NotFoundError(Exception):
    """Raised when a repository, finding, or other addressed resource does not exist."""

    def __init__(self, message: str):
        self.message = message
        super().__init__(message)


class InvalidRequestError(Exception):
    """Raised for a malformed request the route/service layer itself detects (HTTP 400)."""

    def __init__(self, message: str):
        self.message = message
        super().__init__(message)


def _error_response(status_code: int, error: str, message: str, details: Optional[Dict[str, Any]] = None) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content=ErrorResponse(error=error, message=message, details=details).model_dump(),
    )


def register_exception_handlers(app: FastAPI) -> None:
    """Attach ECDAT's uniform error envelope to every handled exception type."""

    @app.exception_handler(NotFoundError)
    async def _not_found_handler(request: Request, exc: NotFoundError) -> JSONResponse:
        return _error_response(404, "NOT_FOUND", exc.message)

    @app.exception_handler(InvalidRequestError)
    async def _invalid_request_handler(request: Request, exc: InvalidRequestError) -> JSONResponse:
        return _error_response(400, "INVALID_REQUEST", exc.message)

    @app.exception_handler(RequestValidationError)
    async def _validation_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        # FastAPI's own request schema validation (missing/malformed fields).
        return _error_response(422, "VALIDATION_ERROR", "Request failed schema validation.", {"errors": exc.errors()})

    @app.exception_handler(ValueError)
    async def _value_error_handler(request: Request, exc: ValueError) -> JSONResponse:
        # Raised by an ECDAT contract's own __post_init__ validation (e.g. an
        # out-of-range RiskContext field) when constructing a request-supplied
        # value -- a meaningful intelligence-layer validation error, not a
        # generic crash, so it is surfaced as 422 rather than hidden as 500.
        return _error_response(422, "CONTRACT_VALIDATION_ERROR", str(exc))

    @app.exception_handler(Exception)
    async def _unexpected_error_handler(request: Request, exc: Exception) -> JSONResponse:
        # Deliberately generic: never leak raw database exceptions, file
        # paths, or stack traces to the frontend.
        return _error_response(500, "INTERNAL_ERROR", "An unexpected server error occurred.")
