"""Literal functional raster-clock coupling, not native VGA timing proof."""
from v2_vga_ports_fixture import VgaPorts


def main():
    stamp = [0]
    d = VgaPorts(clock_ns=lambda: stamp[0])
    d.retired = lambda: 0  # An explicit clock must replace this old timebase.
    cases = ((0, 0), (25421, 0), (25422, 1), (31777, 1),
             (31778, 0), (13156000, 9), (13314999, 9),
             (13315000, 1), (14268000, 1))
    for now, want in cases:
        stamp[0] = now
        d.attr_data = True
        assert d.read(0x3da, 1) == want, (now, want)
        assert not d.attr_data  # Status read still resets the attribute phase.
    # The Windows diagnostic advances its declared PIT by256clocks/retirement.
    # At64retirements it has advanced16384PITclocks,or13,731,350ns.
    # Legacy VGA was only1,024PITclocks/858,209ns at that same point.
    stamp[0] = 16384 * 1000000000 // 1193182
    assert stamp[0] == 13731350
    assert d.read(0x3da, 1) == 1
    old = VgaPorts(); old.retired = lambda: 64
    assert old.read(0x3da, 1) == 0
    assert d.misc == old.misc == 0x67
    for invalid in (-1, 1.5, None):
        stamp[0] = invalid
        try:
            d.read(0x3da, 1)
        except AssertionError:
            pass
        else:
            raise AssertionError('Invalid explicit clock admitted')
    print('PASS 9 raster edges,explicit-clock coupling,legacy independence,attribute reset,3 invalid clocks')


if __name__ == '__main__':
    main()
