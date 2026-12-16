"""The contract's error envelope, as exceptions.

Every refusal the service makes is an `ApiError` carrying the status and the
`error.code` the specification names, so the HTTP layer has one place to turn a
refusal into `{"error": {"code": ..., "message": ...}}`.
"""
from __future__ import annotations


class ApiError(Exception):
    """A refusal: the status and `error.code` of a response the contract names."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message

    def envelope(self) -> dict:
        """The response body of this refusal."""
        return {"error": {"code": self.code, "message": self.message}}


def validation(message: str = "the request is not valid") -> ApiError:
    """422 validation_failed."""
    return ApiError(422, "validation_failed", message)


def not_found(message: str = "not found") -> ApiError:
    """404 not_found."""
    return ApiError(404, "not_found", message)


def unauthenticated(message: str = "a known bearer token is required") -> ApiError:
    """401 unauthenticated."""
    return ApiError(401, "unauthenticated", message)


def forbidden(message: str = "this caller may not make that request") -> ApiError:
    """403 forbidden."""
    return ApiError(403, "forbidden", message)


def conflict(code: str, message: str) -> ApiError:
    """409 with one of the contract's conflict codes."""
    return ApiError(409, code, message)
