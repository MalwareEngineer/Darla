"""EMAIL_PATTERN must run in linear time on attacker-controlled kit files.

The unbounded ``[...]+@`` form backtracked quadratically: on a long run of
local-part characters with no ``@``, every start position consumed the rest
of the run before failing.  IOC extraction scans each *line*, and minified
or padded kit files are often one huge line — 200 KB took ~26 s, enough for
a kit author to push ``extract_iocs`` past its 5-minute limit and skip the
files holding the real exfil addresses.
"""

from __future__ import annotations

import re
import time

import pytest

from darla.analysis.ioc_engine import IOCExtractor
from darla.analysis.patterns import EMAIL_PATTERN

# The pre-fix pattern, kept only as a reference for "no behaviour change".
LEGACY_EMAIL = re.compile(
    r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}", re.IGNORECASE
)

SIZE = 50_000  # the legacy pattern needs ~6 s here; a linear one, milliseconds

ADVERSARIAL = {
    "letters": "a" * SIZE,
    "dotted": "a." * (SIZE // 2),
    "base64ish": "QUJD" * (SIZE // 4),
    "at_signs": "a@" * (SIZE // 2),
    "long_local_parts": ("a" * 70 + "@") * (SIZE // 71),
    "domain_without_tld": "x@" + "a" * SIZE,
}


@pytest.mark.parametrize("name", ADVERSARIAL)
def test_email_pattern_is_linear_on_adversarial_input(name):
    text = ADVERSARIAL[name]
    start = time.perf_counter()
    list(EMAIL_PATTERN.finditer(text))
    elapsed = time.perf_counter() - start
    assert elapsed < 1.0, f"{name}: {elapsed:.2f}s on {len(text)} chars"


def test_ioc_scan_of_padded_file_stays_fast():
    # A real exfil address after a padding line must still be found quickly.
    # (``.tld`` rather than ``.test``: the engine drops reserved TLDs.)
    content = "a" * SIZE + "\n$to = 'exfil@evildomain.tld';\n"
    start = time.perf_counter()
    iocs = IOCExtractor().scan_content(content, "padded.php")
    elapsed = time.perf_counter() - start
    assert elapsed < 2.0, f"scan took {elapsed:.2f}s"
    assert "exfil@evildomain.tld" in {ioc.value for ioc in iocs}


VALID_SAMPLES = [
    "drop@acme.test",
    "first.last+tag@sub.acme.test",
    "x_y%z@a-b.acme.test",
    "UPPER.Case@ACME.TEST",
    "$to = 'drop@acme.test'; $cc = \"two@x.acme.test\";",
    "mailto:drop@acme.test?subject=hi",
    "<a href='mailto:a.b@c.acme.test'>a.b@c.acme.test</a>",
    "u003cdrop@acme.test u003e",
    "a@b.cc,c@d.ee;e@f.gg",
    "user@" + "sub." * 20 + "acme.test",
    "l" * 64 + "@acme.test",  # longest RFC 5321 local part
]


@pytest.mark.parametrize("text", VALID_SAMPLES)
def test_valid_addresses_match_exactly_as_before(text):
    new = [m.group(0) for m in EMAIL_PATTERN.finditer(text)]
    old = [m.group(0) for m in LEGACY_EMAIL.finditer(text)]
    assert new == old
