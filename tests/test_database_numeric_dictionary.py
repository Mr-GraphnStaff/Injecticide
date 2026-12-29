"""Database value classes share the scanner's numeric syntax and typed spans."""
import pytest

from skill_sandbox.database_analysis import ColumnState, _phone_value


def classes(value, column="misc"):
    state = ColumnState("records", column, "TEXT")
    state.observe_text(value)
    state.finalize(None)
    return set(state.classes)


@pytest.mark.parametrize("value", [
    "2026-12-28", "2026-12-28T18:12:34Z", "2026-12-28 18:12:34+00:00",
    "2026-12-28T18:12:34.123456Z", "000-12-3456", "666-12-3456",
    "912-12-3456", "123-00-3456", "123-12-0000", "111-111-1111",
    "212-055-1212", "555-1212", "12345678901234567890",
])
def test_dates_invalid_groups_and_arbitrary_numbers_are_not_phone_values(value):
    assert not _phone_value(value)
    assert "work_phone" not in classes(value)


@pytest.mark.parametrize("value", ["2125551212", "212-555-1212", "(212) 555-1212",
    "+1 (212) 555-1212", "1-212-555-1212", "212-555-1212 ext. 123", "2125551212x123"])
def test_supported_real_phone_formats_and_extensions_remain_contacts(value):
    assert _phone_value(value)
    assert "work_phone" in classes(value)


@pytest.mark.parametrize("column", ["confluence_space_id", "master_template_page_id",
    "wsr_index_page_id", "weekly_pages_parent_id", "pageId", "homepage_id"])
@pytest.mark.parametrize("value", ["2125551212", "12125551212", "123456789"])
def test_only_exact_typed_resource_numbers_avoid_phone_and_ssn_classes(column, value):
    assert not _phone_value(value, column)
    assert not ({"work_phone", "ssn"} & classes(value, column))


@pytest.mark.parametrize("value,expected", [("(212) 555-1212", "work_phone"),
    ("123-45-6789", "ssn"), ("SSN: 123-45-6789", "ssn")])
def test_formatted_contact_or_sensitive_text_is_not_exempted_by_resource_column(value, expected):
    assert expected in classes(value, "confluence_space_id")


@pytest.mark.parametrize("value", ["123-45-6789", "123 45 6789", "123456789"])
def test_supported_ssn_shapes_are_still_classified(value):
    assert "ssn" in classes(value)


@pytest.mark.parametrize("value", ["000-12-3456", "666-12-3456", "912-12-3456",
    "123-00-3456", "123-12-0000", "000123456"])
def test_invalid_ssn_groups_do_not_gain_an_independent_database_class(value):
    assert "ssn" not in classes(value)
