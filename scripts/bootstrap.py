"""Windows host bootstrap. Pinned downloads stay in ignored tools/ only."""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import urllib.request
import zipfile
from common import ROOT

ROM_REV = "c69660478eeab51a1ad32e586841bca878f292d0"
ASSETS = [
    ("nasm.zip", "https://www.nasm.us/pub/nasm/releasebuilds/2.16.03/win64/nasm-2.16.03-win64.zip",
     "3ee4782247bcb874378d02f7eab4e294a84d3d15f3f6ee2de2f47a46aa7226e6", "."),
    ("86box.zip", "https://github.com/86Box/86Box/releases/download/v6.0/86Box-Windows-64-b9001.zip",
     "b86722ed547089f095e8875805411f83c76aafd7d318f67286a5a69aecdd7644", "86box"),
    ("freedos.zip", "https://fd.lod.bz/releases/1.4/FD14-FloppyEdition.zip",
     "45b1fa7c52dd996c3bfa5e352ffcd410781b952a6ad629f15a4c9ec4bbaefc5a", "freedos"),
    ("roms/machines/glabios/GLABIOS_0.4.0_8X.ROM", f"https://raw.githubusercontent.com/86Box/roms/{ROM_REV}/machines/glabios/GLABIOS_0.4.0_8X.ROM",
     "21ad46a0bcf85261c283f9b00d5871984c0c1aabcc8a76d59d1d59bf11ec840d", None),
    ("roms/video/mda/mda.rom", f"https://raw.githubusercontent.com/86Box/roms/{ROM_REV}/video/mda/mda.rom",
     "37527f661580e5a09710051cec67422abfadf31c61b841537a91e7f27be19304", None),
]


def main():
    p = argparse.ArgumentParser()
    group = p.add_mutually_exclusive_group()
    group.add_argument("--xt", action="store_true", help="Also provision 86Box, FreeDOS and firmware")
    group.add_argument("--release", action="store_true", help="Fetch only the pinned assembler and GLaBIOS")
    args = p.parse_args()
    if os.name != "nt":
        raise SystemExit("Bootstrap supplies Windows x64 tools; on other hosts install NASM 2.16.03 and requirements-host.txt")
    records = []
    assets = ASSETS if args.xt else ASSETS[:1]
    if args.release:
        assets = [row for row in ASSETS if row[0]=='nasm.zip' or row[0].endswith('GLABIOS_0.4.0_8X.ROM')]
    for name, url, digest, destination in assets:
        path = ROOT / "tools" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            temporary = path.with_suffix(path.suffix + ".download")
            print("Download " + url, flush=True)
            with urllib.request.urlopen(url, timeout=60) as remote, temporary.open("wb") as local:
                __import__("shutil").copyfileobj(remote, local)
            if hashlib.sha256(temporary.read_bytes()).hexdigest() != digest:
                raise SystemExit("Download checksum mismatch: " + name)
            temporary.replace(path)
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise SystemExit("Checksum mismatch: " + name)
        if destination is not None:
            with zipfile.ZipFile(path) as archive:
                target = (ROOT / "tools" / destination).resolve()
                for entry in archive.infolist():
                    output = (target / entry.filename).resolve()
                    if not output.is_relative_to(target):
                        raise SystemExit("Unsafe archive path: " + entry.filename)
                    if entry.is_dir():
                        output.mkdir(parents=True, exist_ok=True)
                        continue
                    content = archive.read(entry)
                    # Do not reopen an unchanged executable while a VM uses it.
                    if not output.is_file() or output.read_bytes() != content:
                        output.parent.mkdir(parents=True, exist_ok=True)
                        output.write_bytes(content)
        records.append({"name": name, "url": url, "sha256": digest})
    # The guest timer handler is assembled from source on a clean checkout.
    timer = ROOT / "src/bios_irq.bin"
    subprocess.run([ROOT / "tools/nasm-2.16.03/nasm.exe", "-f", "bin", "-o",
                    timer, ROOT / "src/bios_irq.asm"], check=True)
    if hashlib.sha256(timer.read_bytes()).hexdigest() != "88124a8a22d345de6c56b9f85cd01a814b02b5704dfecf91bc71ad15e83b6d30":
        raise SystemExit("Timer handler checksum mismatch")
    from importlib.metadata import distributions
    if args.release:
        print("Release assembler and firmware verified.")
        return
    deps = ROOT / "tools/pydeps"
    installed = {d.metadata["Name"].lower(): d.version for d in distributions(path=[str(deps)])}
    if installed.get("unicorn") != "2.1.4" or installed.get("capstone") != "5.0.6":
        subprocess.run([sys.executable, "-m", "pip", "install", "--only-binary=:all:",
                        "--target", str(deps), "-r", str(ROOT / "requirements-host.txt")], check=True)
    (ROOT / "tools/provenance.json").write_text(json.dumps(records, indent=2) + "\n")
    print("Host tools ready; no DOS runtime dependencies were installed.")


if __name__ == "__main__":
    main()
