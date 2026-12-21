"""Prompt Shield AI: screening layer between untrusted input and your LLM."""
from .config import ShieldConfig
from .errors import (ConfigError, DatasetError, EmptyInputError,
                     InputTooLargeError, ShieldError, StoreError)
from .models import Action, AuditEntry, Category, Finding, InspectionResult
from .pii import PIIVault, redact_text
from .service import PromptShield
from .store import AuditStore, InMemoryAuditStore, SQLiteAuditStore

__version__ = "1.0.0"
__all__ = ["PromptShield", "ShieldConfig", "PIIVault", "redact_text",
           "Action", "Category", "Finding", "InspectionResult", "AuditEntry",
           "AuditStore", "InMemoryAuditStore", "SQLiteAuditStore",
           "ShieldError", "EmptyInputError", "InputTooLargeError",
           "ConfigError", "StoreError", "DatasetError", "__version__"]
