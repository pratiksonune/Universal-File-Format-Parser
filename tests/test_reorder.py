import time

from ufp.concurrent.reorder import OrderedWorkerStream
from ufp.record import RecordKind


def _maybe_fail_worker(fail: bool, index: int) -> int:
    if fail:
        raise RuntimeError("deliberate")
    return index


def _slow_worker(sleep_sec: float, index: int) -> int:
    time.sleep(sleep_sec)
    return index


def test_reorder_twenty_units_out_of_order():
    # Later indices finish first
    delays = [0.05 * (20 - i) for i in range(20)]
    units = [(i, (delays[i], i), {}) for i in range(20)]
    stream = OrderedWorkerStream(_slow_worker, max_workers=4, timeout_sec=30.0, format_name="test", unit_type="unit")
    results = list(stream.run_ordered(units))
    assert results == list(range(20))


def test_failing_worker_does_not_stall():
    units = [(i, (i == 5, i), {}) for i in range(10)]
    stream = OrderedWorkerStream(_maybe_fail_worker, max_workers=4, timeout_sec=10.0)
    results = list(stream.run_ordered(units))
    assert results[4] == 4
    assert results[5].kind == RecordKind.ERROR
    assert results[9] == 9
