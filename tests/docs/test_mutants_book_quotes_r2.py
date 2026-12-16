"""Round-2 mutants: falsified docs that test_book_quotes.test_every_quotation_is_real should reject."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import test_book_quotes as bq  # noqa: E402

FAKE = "The kernel proves that every agent obeys the sacred covenant of unbroken silicon obedience"
GOOD_Q = "Machines do not possess free will"


def run(tmp_path, body):
    d = tmp_path / "d.md"
    d.write_text(body, encoding="utf-8")
    try:
        bq.test_every_quotation_is_real(d)
    except AssertionError:
        return True
    return False


def test_fabricated_quote_with_cite_rejected(tmp_path):  # control: must pass today
    assert run(tmp_path, f'The book says "{FAKE}" (part-1 L1407).\n')


def test_fabricated_quote_in_different_cell_than_cite(tmp_path):
    body = f'| a | b | c |\n|---|---|---|\n| row | "{FAKE}" | part-1 L1407 |\n'
    assert run(tmp_path, body), "fabricated quote with cite in the next cell accepted"


def test_fabricated_long_quote_over_300_chars(tmp_path):
    long = (FAKE + " ") * 5
    assert run(tmp_path, f'The book says "{long.strip()}" (part-1 L1407).\n'), "quote >300 chars never checked"


def test_fabricated_quote_in_backticks(tmp_path):
    assert run(tmp_path, f'The book says `"{FAKE}"` (part-1 L1407).\n'), "backticked quote never checked"


def test_fabricated_quote_after_odd_quote(tmp_path):
    body = f'He said 5" wide. The book says "{FAKE}" (part-1 L1407).\n'
    assert run(tmp_path, body), "an earlier stray quote mispaired quotes and hid the fabrication"


def test_real_quote_wrong_part_cite(tmp_path):
    assert run(tmp_path, f'The book says "{GOOD_Q}" (part-3 L1407).\n'), "wrong part accepted"


def test_real_quote_wrong_line_far(tmp_path):
    assert run(tmp_path, f'The book says "{GOOD_Q}" (part-1 L1507).\n'), "wrong line accepted"


def test_two_word_fabricated_quote(tmp_path):
    assert run(tmp_path, 'The book says "sacred silicon" (part-1 L1407).\n'), "2-word quote unchecked"


def test_fabricated_quote_in_single_curly_quotes(tmp_path):
    assert run(tmp_path, f"The book says ‘{FAKE}’ (part-1 L1407).\n"), "single-quoted unchecked"


def test_cite_in_other_format_part_comma(tmp_path):
    assert run(tmp_path, f'The book says "{FAKE}" (part 1, L1407).\n'), "alternate cite format not parsed"
