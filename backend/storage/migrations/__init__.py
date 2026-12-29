"""SQLite startup migrations and the explicit offline conversion entry point."""

from .indexes import STORAGE_INDEXES
from .runner import migrate
from .schema import COMPACT_VERSION, DEFAULT_VERSION, SCHEMA
from .v15 import migrate_copy

__all__ = [
    "COMPACT_VERSION", "DEFAULT_VERSION", "SCHEMA", "STORAGE_INDEXES",
    "migrate", "migrate_copy",
]
