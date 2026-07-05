from backend.app.storage.capture_store import CaptureStore


class FakeClock:
    def __init__(self) -> None:
        self.value = 0.0

    def __call__(self) -> float:
        return self.value


def test_capture_store_expires_results() -> None:
    clock = FakeClock()
    store = CaptureStore(
        ttl_seconds=5,
        max_captures=2,
        clock=clock,
    )
    capture_id = store.create({"name": "capture"})

    assert store.get(capture_id) == {"name": "capture"}

    clock.value = 5.0

    assert store.get(capture_id) is None
    assert len(store) == 0


def test_capture_store_evicts_oldest_at_capacity() -> None:
    store = CaptureStore(
        ttl_seconds=60,
        max_captures=2,
    )
    first_id = store.create({"name": "first"})
    second_id = store.create({"name": "second"})
    third_id = store.create({"name": "third"})

    assert store.get(first_id) is None
    assert store.get(second_id) == {"name": "second"}
    assert store.get(third_id) == {"name": "third"}
    assert len(store) == 2


def test_capture_store_rejects_invalid_limits() -> None:
    try:
        CaptureStore(ttl_seconds=0, max_captures=1)
    except ValueError as exc:
        assert str(exc) == "ttl_seconds must be greater than zero."
    else:
        raise AssertionError("Expected invalid TTL to fail.")

    try:
        CaptureStore(ttl_seconds=1, max_captures=0)
    except ValueError as exc:
        assert str(exc) == "max_captures must be greater than zero."
    else:
        raise AssertionError("Expected invalid capacity to fail.")
