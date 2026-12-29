"""Synthetic SQLite contention recovery; no network, models or production DBs."""
import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from research_mcp import catalog as catalog_module
from research_mcp import collector as collector_module
from research_mcp.catalog import Catalog, is_sqlite_busy
from research_mcp.collector import Collector
from research_mcp.fetch import Response

URL = 'https://example.org/docs/skills'


def _error(code):
    error = sqlite3.OperationalError('Deliberately unrelated diagnostic')
    if code is not None:
        error.sqlite_errorcode = code
    return error


def _catalog(tmp_path, monkeypatch, journal='delete'):
    if journal == 'wal' and (os.name == 'nt' or sqlite3.sqlite_version_info < (3, 55, 0)):
        pytest.skip('WAL contention runs only on native local storage with the verified patched runtime')
    monkeypatch.setenv('RESEARCH_SQLITE_JOURNAL_MODE', journal)
    config = tmp_path / 'sources.json'
    config.write_text(json.dumps({'sources': [{'id': 'test', 'seeds': [URL],
                                             'scopes': ['https://example.org/docs/']}]}), encoding='utf-8')
    return Catalog(tmp_path / 'catalog.sqlite3', config)


def _response(body=b'synthetic'):
    return Response(URL, 200, {'content-type': 'text/plain'}, body)


@pytest.mark.parametrize('code,expected', [(5, True), (261, True), (517, True),
                                          (6, False), (11, False), (10, False), (None, False)])
def test_busy_classification_uses_primary_code_not_message(code, expected):
    assert is_sqlite_busy(_error(code)) is expected
    assert not is_sqlite_busy(sqlite3.OperationalError('database is locked'))
    assert not is_sqlite_busy(ValueError('database is locked'))


@pytest.mark.parametrize('journal', ['delete', 'wal'])
@pytest.mark.parametrize('operation', ['record', 'failure'])
def test_real_concurrent_writer_releases_and_operation_recovers(tmp_path, monkeypatch, journal, operation):
    catalog = _catalog(tmp_path, monkeypatch, journal)
    page = catalog.due_pages('test', 1)[0]
    catalog.record(page, _response(b'baseline'), 'baseline', [])
    original_connect = sqlite3.connect
    # Real engine contention, but a short test-only timeout avoids waiting5 s.
    monkeypatch.setattr(catalog_module.sqlite3, 'connect',
                        lambda *a, **kw: original_connect(*a, **{**kw, 'timeout': 0.05}))
    first_retry, unlocked = threading.Event(), threading.Event()
    delays, errors, outcomes = [], [], []

    def pause(delay):
        delays.append(delay)
        first_retry.set()
        assert unlocked.wait(3), 'writer did not release'

    monkeypatch.setattr(catalog_module.time, 'sleep', pause)

    def attempt():
        try:
            if operation == 'record':
                outcomes.append(catalog.record(page, _response(), 'synthetic', []))
            else:
                outcomes.append(catalog.failure(page, ValueError('synthetic source failure')))
        except Exception as error:
            errors.append(error)

    thread = threading.Thread(target=attempt)
    try:
        with catalog.db() as writer:
            writer.execute('BEGIN IMMEDIATE')
            writer.execute("UPDATE pages SET error='held' WHERE source='test'")
            thread.start()
            assert first_retry.wait(3), 'real SQLite busy condition was not observed'
    finally:
        unlocked.set()
        if thread.ident is not None:
            thread.join(5)
    assert not thread.is_alive() and not errors
    assert len(outcomes) == 1 and delays == [catalog_module.BUSY_RETRY_DELAYS[0]]
    with catalog.db() as db:
        assert db.execute('SELECT count(*) FROM snapshots').fetchone()[0] == (2 if operation == 'record' else 1)
        assert db.execute('PRAGMA quick_check').fetchone()[0] == 'ok'
        assert db.execute('SELECT error FROM pages').fetchone()[0] == (None if operation == 'record' else 'ValueError: synthetic source failure')
    if operation == 'record':
        assert not catalog.record(page, _response(), 'synthetic', [])


def test_partial_insert_is_rolled_back_and_replayed_on_fresh_closed_connection(tmp_path, monkeypatch):
    catalog = _catalog(tmp_path, monkeypatch)
    page = catalog.due_pages('test', 1)[0]
    original_db = catalog.db
    connections = []
    injected = []

    class Proxy:
        def __init__(self, db):
            self.db = db
        def execute(self, sql, *args):
            result = self.db.execute(sql, *args)
            if sql.lstrip().startswith('INSERT INTO snapshots') and not injected:
                injected.append(True)
                raise _error(517)
            return result

    @contextmanager
    def fail_after_insert():
        with original_db() as db:
            connections.append(db)
            yield Proxy(db)

    delays = []
    monkeypatch.setattr(catalog, 'db', fail_after_insert)
    monkeypatch.setattr(catalog_module.time, 'sleep', delays.append)
    assert catalog.record(page, _response(), 'synthetic', [])
    assert len(connections) == 2 and connections[0] is not connections[1]
    for closed in connections:
        with pytest.raises(sqlite3.ProgrammingError):
            closed.execute('SELECT 1')
    with original_db() as db:
        assert db.execute('SELECT count(*) FROM snapshots').fetchone()[0] == 1
        assert db.execute('SELECT checked FROM pages').fetchone()[0]
    assert delays == [catalog_module.BUSY_RETRY_DELAYS[0]]


@pytest.mark.parametrize('operation', ['record', 'failure'])
@pytest.mark.parametrize('code,attempts', [(5, 3), (517, 3), (6, 1), (11, 1), (None, 1)])
def test_persistent_busy_is_bounded_and_other_errors_are_not_retried(tmp_path, monkeypatch, operation, code, attempts):
    catalog = _catalog(tmp_path, monkeypatch)
    page = catalog.due_pages('test', 1)[0]
    calls, delays = [], []
    error = _error(code)

    @contextmanager
    def blocked():
        calls.append(True)
        raise error
        yield  # pragma: no cover - keeps the failed contextmanager shape.

    monkeypatch.setattr(catalog, 'db', blocked)
    monkeypatch.setattr(catalog_module.time, 'sleep', delays.append)
    with pytest.raises(sqlite3.OperationalError) as raised:
        if operation == 'record':
            catalog.record(page, _response(), 'synthetic', [])
        else:
            catalog.failure(page, ValueError('synthetic'))
    assert raised.value is error
    assert len(calls) == attempts
    assert delays == list(catalog_module.BUSY_RETRY_DELAYS[:attempts - 1])


@pytest.mark.parametrize('code', [5, 11])
def test_collect_propagates_storage_error_without_remote_failure_write(tmp_path, monkeypatch, code):
    catalog = _catalog(tmp_path, monkeypatch)
    collector = Collector(catalog, fetcher=lambda *a, **k: _response())
    monkeypatch.setattr(collector, 'allowed_by_robots', lambda url: (True, 0))
    error = _error(code)

    def record(*args):
        raise error

    monkeypatch.setattr(catalog, 'record', record)
    monkeypatch.setattr(catalog, 'failure', lambda *args: pytest.fail('Local storage error must not become a source error'))
    with pytest.raises(sqlite3.OperationalError) as raised:
        collector.collect()
    assert raised.value is error


def test_source_failure_reporting_busy_propagates_as_storage_error(tmp_path, monkeypatch):
    catalog = _catalog(tmp_path, monkeypatch)
    def fetch(*args, **kwargs):
        raise ValueError('synthetic remote failure')
    collector = Collector(catalog, fetcher=fetch)
    monkeypatch.setattr(collector, 'allowed_by_robots', lambda url: (True, 0))
    busy = _error(5)
    attempts = []
    def failure(*args):
        attempts.append(True)
        raise busy
    monkeypatch.setattr(catalog, 'failure', failure)
    with pytest.raises(sqlite3.OperationalError) as raised:
        collector.collect()
    assert raised.value is busy and len(attempts) == 1


@pytest.mark.parametrize('errors,expected_times,healthy', [
    ([5, None], [100, 130], True),
    ([5, 5, 5], [100, 130, 160], False),
    ([11], [100], False),
    ([5, 11], [100, 130], False),
])
def test_worker_only_retries_busy_and_clears_health_after_completed_collection(
        tmp_path, monkeypatch, errors, expected_times, healthy):
    catalog = _catalog(tmp_path, monkeypatch)
    collector = Collector(catalog, interval=86400)
    clock, calls, waits = [100.0], [], []
    monkeypatch.setattr(collector_module.time, 'monotonic', lambda: clock[0])
    collector.triage = SimpleNamespace(run_due=lambda: None, wait_seconds=lambda: 3600)

    def collect(source_ids):
        calls.append((clock[0], source_ids, collector.status['last_error']))
        code = errors[len(calls) - 1]
        if code is not None:
            raise _error(code)
        return {'attempted': 1, 'changed': 1, 'failures': 0}

    class Wake:
        def clear(self):
            pass
        def wait(self, seconds):
            waits.append((seconds, collector.status['last_error']))
            clock[0] += seconds
            if len(waits) >= 4 or (healthy and len(calls) == 2) or (errors == [5, 5, 5] and len(calls) == 3):
                collector.stop_event.set()

    monkeypatch.setattr(collector, 'collect', collect)
    collector.wake = Wake()
    collector.run()
    assert [call[0] for call in calls] == expected_times
    assert all(call[1] is None for call in calls)
    assert waits[0] == (30, 'OperationalError')
    if len(calls) > 1:
        assert calls[1][2] == 'OperationalError'
    assert (collector.status['last_error'] is None) is healthy
    assert not collector.status['running']
