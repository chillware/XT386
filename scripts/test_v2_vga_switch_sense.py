"""Literal selected86Box6 VGA DAC0 monitor-sense fixture checks,not CPU authority."""
from v2_vga_ports_fixture import VgaPorts

def main():
    d=VgaPorts()
    cases=((0,0,0,16),(26,26,25,16),(26,26,26,0),(63,63,63,0),(63,14,0,16),(63,15,0,0))
    for r,g,b,want in cases:
        d.write(0x3c8,1,0)
        for v in(r,g,b):d.write(0x3c9,1,v)
        before=(d.misc,d.attr_data,d.dac_addr,d.dac_pos)
        assert d.read(0x3c2,1)==want,(r,g,b,want)
        assert before==(d.misc,d.attr_data,d.dac_addr,d.dac_pos)
        d.write(0x3c8,1,1)
        for v in(63,63,63):d.write(0x3c9,1,v)
        assert d.read(0x3c2,1)==want,'Only DAC0 determines selected connected-monitor sense'
    print('PASS 6 literal VGA DAC0 threshold/read-noeffect/other-entry cases')

if __name__=='__main__':main()
