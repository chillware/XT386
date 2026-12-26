"""Mode3 test-setup raster on the SAME timebase as the existing test clock.

4096 guest retirements per BIOS tick is an explicit functional-test surrogate,
not a native8088 timing model. Never use it to claim latency or native speed.
Native XT386 still reads the real card. Periods retain the earlier fixture's
nominal values;this module does not certify VGA timings or implement a card.
"""
PIT_HZ=1193182
RETIRED_PER_TICK=4096


def retired_ticks(retired):
    assert type(retired)is int and retired>=0
    return retired//RETIRED_PER_TICK


def retired_ns(retired):
    assert type(retired)is int and retired>=0
    return retired*65536*1000000000//(RETIRED_PER_TICK*PIT_HZ)


def mode3_status(now_ns):
    assert type(now_ns)is int and now_ns>=0
    vertical=now_ns%14268000
    return int(vertical>=13156000 or now_ns%31778>=25422)|(8 if 13156000<=vertical<13315000 else 0)
