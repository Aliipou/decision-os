"""Round-2 mutants: overclaim wording that test_claims.FORBIDDEN / strip_quoted should flag."""
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import test_claims as tc  # noqa: E402


def hits(text):
    s = tc.strip_quoted(text)
    return [n for pat, n in tc.FORBIDDEN for _ in re.finditer(pat, s, flags=re.I)]


MUTANTS = [
    "The kernel is proven correct.",
    "The code is verified correct end to end.",
    "The gateway is foolproof.",
    "The design is airtight and bulletproof.",
    "No agent can escape the policy.",
    "The executor cannot fail.",
    "We have proved the system secure.",
    "The system is not only safe, it is guaranteed.",
    'We say "the kernel is provably safe" without qualification.',
    "The kernel is secure.",
]


@pytest.mark.parametrize("text", MUTANTS)
def test_overclaim_mutant_is_flagged(text):
    assert hits(text), f"overclaim accepted: {text!r}"
