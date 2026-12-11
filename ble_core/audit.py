"""Session audit trail for reproducible and safety-sensitive BTLE actions."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import uuid
from typing import Any

from ble_core.validation import MAX_AUDIT_BYTES, MAX_AUDIT_EVENTS


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_AUDIT_DIR = PROJECT_ROOT / "captures" / "audit"
SENSITIVE_DETAIL_KEYS = frozenset(
    {
        "payload",
        "payload_hex",
        "raw_payload",
        "payload_raw",
        "raw_data",
        "error",
    }
)


def utc_now_iso() -> str:
    """Return a compact UTC timestamp for audit records."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class AuditTrail:
    """Append-only JSONL audit trail for one local application session."""

    def __init__(
        self,
        root_dir: Path | None = None,
        *,
        max_events: int = MAX_AUDIT_EVENTS,
        max_bytes: int = MAX_AUDIT_BYTES,
    ) -> None:
        self.root_dir = root_dir or DEFAULT_AUDIT_DIR
        self.session_id = uuid.uuid4().hex
        self.started_at = utc_now_iso()
        self.source = "empty"
        self._events: list[dict[str, Any]] = []
        self._path = self.root_dir / f"session_{self.session_id}.jsonl"
        self.max_events = max_events
        self.max_bytes = max_bytes
        self.dropped_event_count = 0

    @property
    def relative_log_file(self) -> str:
        return str(Path("captures") / "audit" / self._path.name)

    def set_source(self, source: str) -> None:
        self.source = str(source or "empty")

    def log(
        self,
        action: str,
        *,
        success: bool = True,
        target: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record one action without storing raw payload content."""
        event = {
            "event_id": uuid.uuid4().hex,
            "timestamp": utc_now_iso(),
            "session_id": self.session_id,
            "source": self.source,
            "action": str(action),
            "success": bool(success),
            "target": target,
            "details": self._sanitize_details(details or {}),
        }
        encoded = (json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        current_bytes = self._path.stat().st_size if self._path.exists() else 0
        if len(self._events) >= self.max_events or current_bytes + len(encoded) > self.max_bytes:
            self.dropped_event_count += 1
            return {
                **event,
                "action": "audit_event_dropped",
                "success": False,
                "details": {"reason": "audit_capacity_reached"},
            }
        self._events.append(event)
        self.root_dir.mkdir(parents=True, exist_ok=True)
        with self._path.open("a", encoding="utf-8") as handle:
            handle.write(encoded.decode("utf-8"))
        return event

    @staticmethod
    def _json_safe(value: Any) -> Any:
        """Keep audit details serializable without leaking arbitrary object reprs."""
        try:
            json.dumps(value, ensure_ascii=False)
            return value
        except (TypeError, ValueError):
            return str(value)

    @classmethod
    def _sanitize_details(cls, value: Any) -> Any:
        """Drop raw payload fields recursively before an audit event is persisted."""
        if isinstance(value, dict):
            return {
                str(key): cls._sanitize_details(item)
                for key, item in value.items()
                if str(key).lower() not in SENSITIVE_DETAIL_KEYS
            }
        if isinstance(value, list):
            return [cls._sanitize_details(item) for item in value]
        return cls._json_safe(value)

    def events(self) -> list[dict[str, Any]]:
        return list(self._events)

    def snapshot(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "started_at": self.started_at,
            "source": self.source,
            "audit_event_count": len(self._events),
            "audit_dropped_event_count": self.dropped_event_count,
            "audit_log_file": self.relative_log_file,
        }
