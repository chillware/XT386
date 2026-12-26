"""Build a reproducible DOS release directory inside a ZIP file."""
import argparse
from hashlib import sha256
from pathlib import Path
from zipfile import ZIP_STORED, ZipFile, ZipInfo

from build_v2 import NASM, build, require, verify_inputs
from common import ROOT
from test_v2_release_text import check_release_text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True, type=Path)
    parser.add_argument('--rom', type=Path, default=ROOT/'tools/roms/machines/glabios/GLABIOS_0.4.0_8X.ROM')
    args = parser.parse_args()
    check_release_text()
    args.out.mkdir(parents=True, exist_ok=False)
    product = args.out/'build'
    receipt = build(product,args.rom,external_rom=True)
    require(receipt['source_bookends'] and receipt['layout']['external_rom'], "Build check failed: receipt['source_bookends'] and receipt['layout']['external_rom']")
    license_text = (ROOT/'docs/GLABIOS-GPL-3.0.txt').read_bytes()
    require(sha256(license_text).hexdigest()=='3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986', "Build check failed: sha256(license_text).hexdigest()=='3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986'")
    readme_lines = (ROOT/'README.TXT').read_text(encoding='ascii').split('\n')
    if (not readme_lines[0] or readme_lines[-1]
            or any(len(line) > 72 or any(not ' ' <= ch <= '~' for ch in line) for line in readme_lines)):
        raise ValueError('README.TXT requires printable ASCII, a final newline and at most 72 columns')
    readme = '\r\n'.join(readme_lines).encode('ascii')
    firmware = args.rom.read_bytes()
    verify_inputs(NASM.read_bytes(), firmware)
    files = {
        'XT386.EXE': (product/'XT386.EXE').read_bytes(),
        'GLABIOS.ROM': firmware,
        'GPL3.TXT': license_text,
        'SOURCE.TXT': b'GLaBIOS 0.4.0 source: https://github.com/640-KB/GLaBIOS/tree/v0.4.0\r\n',
        'XT386.CFG': (ROOT/'config/release.cfg').read_bytes().replace(b'\r\n',b'\n').replace(b'\n',b'\r\n'),
        'README.TXT': readme,
        'LICENSE.TXT': (ROOT/'LICENSE').read_bytes(),
    }
    require(sha256(files['XT386.EXE']).hexdigest() == receipt['SHA256'], 'Built executable changed')
    files['SHA256.TXT'] = ''.join(f'{sha256(files[n]).hexdigest()}  {n}\r\n' for n in sorted(files)).encode('ascii')
    archive = args.out/'XT386.ZIP'
    with ZipFile(archive,'x',compression=ZIP_STORED) as output:
        for name in sorted(files):
            info = ZipInfo('XT386/'+name)
            info.create_system = 0
            info.external_attr = 0x20
            output.writestr(info,files[name])
    with ZipFile(archive) as check:
        require(check.testzip() is None, 'Build check failed: check.testzip() is None')
        for name,data in files.items():
            require(check.read('XT386/'+name)==data, "Build check failed: check.read('XT386/'+name)==data")
    print('EXE',receipt['SHA256'])
    print('ZIP',sha256(archive.read_bytes()).hexdigest())


if __name__=='__main__':
    main()
