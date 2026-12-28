from __future__ import annotations

from typing import Any


class ModelGateError(Exception):
    """Base class for anticipated domain errors."""

    code = "error"
    status_code = 400

    def __init__(self, message: str, *, details: Any = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.details is not None:
            payload["details"] = self.details
        return payload


class InvalidInputError(ModelGateError):
    code = "invalid_input"
    status_code = 422


class NotFoundError(ModelGateError):
    code = "not_found"
    status_code = 404


class ConflictError(ModelGateError):
    code = "conflict"
    status_code = 409


class AuthError(ModelGateError):
    code = "unauthorized"
    status_code = 401


class PermissionDeniedError(ModelGateError):
    code = "forbidden"
    status_code = 403


class GateFailedError(ModelGateError):
    code = "gate_failed"
    status_code = 409
