"""Reject damaged UTF-8 in the documentation before packaging."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
# Leading bytes of common two- and three-byte UTF-8 sequences misread as
# Windows-1252, plus the Unicode replacement character.
DAMAGE = re.compile(r'[\u00c2\u00c3\u00e2][\u0080-\u00bf\u0152\u0153\u0160\u0161\u0178'
                    r'\u017d\u017e\u0192\u02c6\u02dc\u2013-\u2026\u2030\u2039\u203a\u20ac\u2122]|\ufffd')


def check_release_text():
    for path in [ROOT/'README.TXT', *sorted(ROOT.glob('*.md')), *sorted((ROOT/'docs').rglob('*.md'))]:
        for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
            if DAMAGE.search(line):
                raise ValueError(f'Check UTF-8 encoding in {path.relative_to(ROOT)} line {number}')


class ReleaseText(unittest.TestCase):
    def test_documents(self):
        check_release_text()

    def test_corrupted_punctuation(self):
        for good in ('2022\u20132025', 'owners\u2019', ' \u00b7 '):
            self.assertIsNone(DAMAGE.search(good))
            self.assertIsNotNone(DAMAGE.search(good.encode('utf-8').decode('cp1252')))
        self.assertIsNotNone(DAMAGE.search('\ufffd'))


if __name__ == '__main__':
    unittest.main()
