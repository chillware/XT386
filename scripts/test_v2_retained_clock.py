"""Use synthetic timestamps. No emulator, machine state or guest disk is opened."""
from v2_retained_clock import RetainedClock


def expect(error, fn, *args):
    try:
        fn(*args)
    except error:
        return
    raise AssertionError(f"{fn.__name__} returned without {error.__name__}")


def clock(times, seconds):
    return RetainedClock(times[0] + seconds, lambda: times[0], lambda: times[1])


times = [1000, 10]
guard = clock(times, 52 * 3600)
expect(ValueError, guard.begin_call, 19776)
assert guard.begin_call(19775) == 19775
expect(RuntimeError, guard.begin_call, 100)
times[:] = [20774, 19784]
guard.end_call()
assert guard.begin_call(19775) == 19775
times[:] = [20776, 19786]
guard.check_call()
times[1] += 19773
expect(TimeoutError, guard.check_call)
expect(TimeoutError, guard.end_call)

for action in ("monotonic", "wall", "between calls"):
    times[:] = [1000, 10]
    guard = clock(times, 125)
    assert guard.begin_call(19775) == 100
    if action == "monotonic":
        times[:] = [900, 110]
        expect(TimeoutError, guard.check_call)
    elif action == "wall":
        times[:] = [1100, 11]
        expect(TimeoutError, guard.check_call)
    else:
        guard.end_call()
        times[:] = [1100, 110]
        expect(TimeoutError, guard.begin_call, 19775)
expect(ValueError, clock, times, 52 * 3600 + 1)
expect(ValueError, clock, times, 25)
print("PASS: per-call, cumulative time, absolute deadline, clock jumps, cleanup reserve, range and re-entry")
