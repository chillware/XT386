"""Workspace-local host tools; never used by the DOS runtime."""
from pathlib import Path
import sys,json

ROOT = Path(__file__).resolve().parents[1]
# Copied performance inputs retain the installed dependency location in their
# existing manifest;do not import working-tree scripts or copy libraries.
_manifest=ROOT/'manifest.json'
_dependencies=Path(json.loads(_manifest.read_text())['dependencies'])if _manifest.is_file()else ROOT/'tools'/'pydeps'
sys.path.insert(0, str(_dependencies))
BUILD = ROOT / "build"


