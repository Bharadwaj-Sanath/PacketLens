from collections import OrderedDict
from dataclasses import dataclass
import secrets
from threading import RLock
import time
from typing import Any, Callable

from backend.app.config import CAPTURE_TTL_SECONDS, MAX_STORED_CAPTURES

CapturePayload = dict[str, Any]


@dataclass(frozen=True)
class StoredCapture:
    payload: CapturePayload
    expires_at: float


class CaptureStore:
    """Thread-safe, process-local storage for short-lived capture results."""

    def __init__(
        self,
        *,
        ttl_seconds: int,
        max_captures: int,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be greater than zero.")

        if max_captures <= 0:
            raise ValueError("max_captures must be greater than zero.")

        self._ttl_seconds = ttl_seconds
        self._max_captures = max_captures
        self._clock = clock
        self._captures: OrderedDict[str, StoredCapture] = OrderedDict()
        self._lock = RLock()

    def create(self, payload: CapturePayload) -> str:
        now = self._clock()

        with self._lock:
            self._purge_expired(now)

            while len(self._captures) >= self._max_captures:
                self._captures.popitem(last=False)

            capture_id = self._new_capture_id()
            self._captures[capture_id] = StoredCapture(
                payload=payload,
                expires_at=now + self._ttl_seconds,
            )

        return capture_id

    def get(self, capture_id: str) -> CapturePayload | None:
        now = self._clock()

        with self._lock:
            self._purge_expired(now)
            stored = self._captures.get(capture_id)

            if stored is None:
                return None

            return stored.payload

    def clear(self) -> None:
        with self._lock:
            self._captures.clear()

    def __len__(self) -> int:
        with self._lock:
            self._purge_expired(self._clock())
            return len(self._captures)

    def _purge_expired(self, now: float) -> None:
        expired_ids = [
            capture_id
            for capture_id, stored in self._captures.items()
            if stored.expires_at <= now
        ]

        for capture_id in expired_ids:
            del self._captures[capture_id]

    def _new_capture_id(self) -> str:
        capture_id = secrets.token_urlsafe(24)

        while capture_id in self._captures:
            capture_id = secrets.token_urlsafe(24)

        return capture_id


CAPTURE_STORE = CaptureStore(
    ttl_seconds=CAPTURE_TTL_SECONDS,
    max_captures=MAX_STORED_CAPTURES,
)
