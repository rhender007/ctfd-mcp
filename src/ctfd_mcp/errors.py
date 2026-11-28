"""Exceptions raised by the CTFd client."""

from __future__ import annotations


class CTFdClientError(Exception):
    """Base error for CTFd client issues."""


class AuthError(CTFdClientError):
    """Authentication or authorization error."""


class ForbiddenError(AuthError):
    """
    CTFd refused a request for a stated reason (CTF ended, challenge locked, ...).

    Subclasses AuthError so existing handling keeps working; the credentials
    themselves are usually fine.
    """


class NotFoundError(CTFdClientError):
    """Requested resource not found."""


class RateLimitError(CTFdClientError):
    """CTFd rate limit hit."""

    def __init__(self, message: str, retry_after: str | None = None):
        super().__init__(message)
        self.retry_after = retry_after


class NoInstanceError(CTFdClientError):
    """The challenge has no per-player instance (not a whale, owl or k8s type)."""


class NetworkError(CTFdClientError):
    """CTFd could not be reached (DNS, connect, TLS or timeout failure)."""
