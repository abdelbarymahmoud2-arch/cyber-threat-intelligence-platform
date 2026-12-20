import pytest

from cti.versioning import compare_versions, in_range


@pytest.mark.parametrize(
    "left,right,expected",
    [
        ("1.2.3", "1.2.3", 0),
        ("1.2.3", "1.2.4", -1),
        ("1.2.10", "1.2.9", 1),
        ("2.0", "2.0.0", -1),
        ("2.14.1", "2.15.0", -1),
        ("15.1.2176.2", "15.1.2176.12", -1),
        ("1.0.2k", "1.0.2", 1),
    ],
)
def test_compare_versions(left, right, expected):
    assert compare_versions(left, right) == expected


def test_range_with_bounds():
    assert in_range("2.14.1", start_incl="2.0.0", end_excl="2.15.0")
    assert not in_range("2.15.0", start_incl="2.0.0", end_excl="2.15.0")
    assert in_range("2.16.0", start_incl="2.15.0", end_excl="2.16.1")


def test_open_range_matches_everything():
    assert in_range("1.0")
    assert in_range("9.9.9", None, None, None, None)


def test_missing_version_never_matches_a_bounded_range():
    assert not in_range("", end_excl="2.15.0")
    assert in_range("", None)


def test_wildcard_version_is_treated_as_match():
    assert in_range("*", end_excl="2.15.0")


def test_end_inclusive_boundary():
    assert in_range("3.0", end_incl="3.0")
    assert not in_range("3.0.1", end_incl="3.0")


def test_start_exclusive_boundary():
    assert not in_range("2.0", start_excl="2.0")
    assert in_range("2.0.1", start_excl="2.0")
