"""Back-compat shim: v0.1 imported everything from .core. Use the package."""
from .models import AuditEntry
from .service import PromptShield

__all__ = ["PromptShield", "AuditEntry"]
