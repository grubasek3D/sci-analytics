from __future__ import annotations

import importlib.util

import pytest

# Module whose store opener every engine test replaces; an engine copy without the module has no
# store to protect, so the replacement is skipped there.
CREDENTIALS_MODULE = "sci_analytics.credentials"


class MemoryStore:
    """Credential store in memory; `error` is raised on every call."""

    def __init__(self) -> None:
        self.entries: dict[tuple[str, str], str] = {}
        self.error: Exception | None = None
        self.opened = 0

    def _check(self) -> None:
        if self.error is not None:
            raise self.error

    def get_password(self, service: str, username: str) -> str | None:
        self._check()
        return self.entries.get((service, username))

    def set_password(self, service: str, username: str, password: str) -> None:
        self._check()
        self.entries[(service, username)] = password

    def delete_password(self, service: str, username: str) -> None:
        self._check()
        del self.entries[(service, username)]


@pytest.fixture(autouse=True)
def store(monkeypatch: pytest.MonkeyPatch) -> MemoryStore:
    """No engine test reaches the real system credential store."""
    memory = MemoryStore()

    def open_store() -> MemoryStore:
        memory.opened += 1
        return memory

    if importlib.util.find_spec(CREDENTIALS_MODULE) is not None:
        monkeypatch.setattr(f"{CREDENTIALS_MODULE}.open_store", open_store)
    return memory
