"""Literal shared-time fixture checks;no guest,product or native timing test."""
from v2_video_fixture import retired_ticks,retired_ns,mode3_status


def main():
    assert [retired_ticks(n)for n in(0,1,4095,4096,8192)]==[0,0,0,1,2]
    assert retired_ns(4096)==65536*1000000000//1193182
    assert retired_ns(8192)==2*65536*1000000000//1193182
    assert [mode3_status(n)for n in(0,25421,25422,31777,31778)]==[0,0,1,1,0]
    assert mode3_status(13156000)==9 and mode3_status(13314999)==9
    assert mode3_status(13315000)==1 and mode3_status(14268000)==1
    # The same retirement samples give exactly the same input at any host load.
    a=[mode3_status(retired_ns(n))for n in range(8192)]
    assert a==[mode3_status(retired_ns(n))for n in range(8192)]
    assert set(a)=={0,1,9}
    assert all(retired_ns(n)<retired_ns(n+1)for n in range(8192))
    for f in(retired_ticks,retired_ns,mode3_status):
        try:f(-1)
        except AssertionError:pass
        else:raise AssertionError('Invalid time admitted')
    print('PASS shared test-time:tick boundaries,raster edges,monotonic/deterministic samples,invalid input')


if __name__=='__main__':main()
