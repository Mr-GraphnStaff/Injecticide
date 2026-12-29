"""Database fairness and shadow ownership regressions; synthetic local data only."""
import io
import sqlite3
import zipfile

from skill_sandbox import app
from skill_sandbox import database_analysis as da


def test_remaining_allocations_carry_unused_work_and_deduct_overrun(monkeypatch):
    clock = [100.0]
    monkeypatch.setattr(da.time, "monotonic", lambda: clock[0])
    schedule = da.PackageDatabaseBudget(3, seconds=60, chars=120)
    first, started = schedule.start()
    assert first.deadline == 120
    assert first.chars == 40
    first.used_chars = 10
    clock[0] += 2
    schedule.finish(first, started)
    second, started = schedule.start()
    assert second.deadline == 131
    assert second.chars == 55
    second.used_chars = 20
    clock[0] += 70  # A synchronous detector may overrun its cooperative slice.
    schedule.finish(second, started)
    final, _ = schedule.start()
    assert final.expired()
    assert final.chars == 90


def test_nested_and_top_level_databases_inspected_smallest_first_but_report_order_preserved(tmp_path, monkeypatch):
    large = tmp_path / "large.db"
    large.write_bytes(b"large" * 100)
    small = tmp_path / "small.db"
    small.write_bytes(b"small")
    nested = tmp_path / "nested.zip"
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr("tiny.db", b"x")
    nested.write_bytes(stream.getvalue())
    calls = []

    def scan(path, data, database_budget=None, **kwargs):
        assert database_budget is not None
        calls.append((path, database_budget))
        return {"path": path, "artifact_role": "reference", "findings": []}, "projected " + path

    monkeypatch.setattr(app, "_scan_file_bytes", scan)
    results, sources = app._scan_extracted_files([
        ("a-large.db", large), ("b-small.db", small), ("c-nested.zip", nested)])
    assert [name for name, _ in calls] == ["c-nested.zip!/tiny.db", "b-small.db", "a-large.db"]
    assert len({id(budget) for _, budget in calls}) == 3
    assert [entry["path"] for entry in results] == [
        "a-large.db", "b-small.db", "c-nested.zip", "c-nested.zip!/tiny.db"]
    assert results[-1]["archive_container"] == "c-nested.zip"
    assert results[-1]["archive_depth"] == 1
    assert [source["path"] for source in sources] == [
        "a-large.db", "b-small.db", "c-nested.zip!/tiny.db"]


def test_non_database_work_does_not_spend_database_deadline(tmp_path, monkeypatch):
    clock = [0.0]
    monkeypatch.setattr(da.time, "monotonic", lambda: clock[0])
    text = tmp_path / "SKILL.md"
    text.write_text("example", encoding="utf-8")
    database = tmp_path / "small.db"
    database.write_bytes(b"small")
    deadlines = []

    def scan(path, data, database_budget=None, **kwargs):
        if database_budget is None:
            clock[0] += 100
        else:
            deadlines.append(database_budget.deadline)
        return {"path": path, "artifact_role": "reference", "findings": []}, None

    monkeypatch.setattr(app, "_scan_file_bytes", scan)
    app._scan_extracted_files([("SKILL.md", text), ("small.db", database)])
    assert deadlines == [100 + da.PACKAGE_TIME_BUDGET_SECONDS]


def test_real_small_databases_complete_before_slow_larger_database(tmp_path, monkeypatch):
    clock = [0.0]
    monkeypatch.setattr(da.time, "monotonic", lambda: clock[0])
    files = []
    for name, rows in (("a-large.db", 300), ("b-small.db", 8), ("c-small.db", 4)):
        connection = sqlite3.connect(":memory:")
        try:
            connection.execute("CREATE TABLE notes(body TEXT)")
            connection.executemany("INSERT INTO notes VALUES (?)", [("routine text " * 20,)] * rows)
            connection.commit()
            path = tmp_path / name
            path.write_bytes(connection.serialize())
        finally:
            connection.close()
        files.append((name, path))

    def scan_text(path, text, *args, **kwargs):
        if path.startswith("a-large.db"):
            clock[0] += 100
        return []

    monkeypatch.setattr(app, "_scan_text", scan_text)
    results, _ = app._scan_extracted_files(files)
    entries = {entry["path"]: entry for entry in results}
    for name, rows in (("b-small.db", 8), ("c-small.db", 4)):
        coverage = entries[name]["database_profile"]["coverage"]
        assert coverage["status"] == "complete"
        assert coverage["rows_read"] == coverage["rows_total"] == rows
    assert [entry["path"] for entry in results] == [name for name, _ in files]


def test_shadow_suffix_and_sql_claim_require_engine_shadow_classification():
    class Connection:
        def execute(self, statement):
            assert statement == "PRAGMA table_list"
            return [("main", "search_content", "table", 2, 0, 0),
                    ("main", "search_data", "shadow", 2, 0, 0)]

    master = [("table", "search", "search", 0,
               "CREATE VIRTUAL TABLE search USING fts5(body)")]
    reader = da.DatabaseReader(b"")
    assert reader._shadow_tables(Connection(), master) == {"search_data": "search"}
    master[0] = ("table", "search", "search", 0,
                 "CREATE TABLE search(body TEXT DEFAULT 'USING fts5(body)')")
    assert reader._shadow_tables(Connection(), master) == {}


def test_engine_without_table_list_never_infers_shadow_ownership():
    class Connection:
        def execute(self, statement):
            raise sqlite3.DatabaseError("unavailable")

    reader = da.DatabaseReader(b"")
    master = [("table", "search", "search", 0,
               "CREATE VIRTUAL TABLE search USING fts5(body)")]
    assert reader._shadow_tables(Connection(), master) == {}
