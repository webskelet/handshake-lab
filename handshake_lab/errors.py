"""Uygulama genelinde kullanılan, kullanıcıya gösterilebilir hatalar."""

from __future__ import annotations


class AppError(Exception):
    """HTTP API ve CLI tarafından anlamlı bir mesaja dönüştürülen hata."""

    def __init__(self, message: str, *, status: int = 400, code: str = "bad_request") -> None:
        super().__init__(message)
        self.message = message
        self.status = status
        self.code = code


class NotFoundError(AppError):
    def __init__(self, message: str, *, code: str = "not_found") -> None:
        super().__init__(message, status=404, code=code)


class ConflictError(AppError):
    def __init__(self, message: str, *, code: str = "conflict") -> None:
        super().__init__(message, status=409, code=code)


class ValidationError(AppError):
    def __init__(self, message: str, *, code: str = "validation_error") -> None:
        super().__init__(message, status=400, code=code)


class DependencyError(AppError):
    def __init__(self, message: str, *, code: str = "dependency_missing") -> None:
        super().__init__(message, status=400, code=code)
