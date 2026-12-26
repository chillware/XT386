from common import ROOT

def platform(sector):
 e=bytearray(1048576);e[0x7c00:0x7e00]=sector;e[0x410:0x412]=bytes.fromhex('2100');e[0x413:0x415]=bytes.fromhex('8002');e[0x41a:0x41e]=bytes.fromhex('1e001e00');e[0x449:0x451]=bytes.fromhex('0350000010000000');e[0x460:0x466]=bytes.fromhex('070600d40329');e[0x20:0x24]=bytes.fromhex('00ff00f0');e[0x70:0x74]=bytes.fromhex('80ff00f0');rom=(ROOT/'src/bios_irq.bin').read_bytes();e[0xfff00:0xfff00+len(rom)]=rom;e[0xfff80]=0xcf;e[0xffffe]=0xfe
 for page in range(4):e[0xb8000+page*4096:0xb8000+page*4096+4000]=b'\x20\x07'*2000
 return e
