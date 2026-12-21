"""Typed errors. Callers can catch ShieldError without string matching."""
from __future__ import annotations


class ShieldError(Exception):
    """Base class for every error raised by prompt_shield."""


class EmptyInputError(ShieldError, ValueError):
    """Input was empty or whitespace only. (ValueError for back-compat.)"""


class InputTooLargeError(ShieldError, ValueError):
    """Input exceeded the configured maximum length."""


class ConfigError(ShieldError, ValueError):
    """Invalid configuration (thresholds, profile, store path, ...)."""


class StoreError(ShieldError):
    """Audit store could not be opened, written, or read."""


class DatasetError(ShieldError):
    """Benchmark dataset is missing or malformed."""
