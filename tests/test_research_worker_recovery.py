"""Finite worker diagnostics and explicit bounded recovery; synthetic sources only."""
import hashlib
import json
import sqlite3
import sys
from datetime import datetime,timezone,timedelta

import pytest

from research_mcp import research_worker as module
from research_mcp.fetch import Response
from research_mcp.local_model import ModelTransportError

WHEN=datetime(2026,12,28,15,0,tzinfo=timezone.utc)
DAY="2026-12-28"
TEXT="Public fixture: untrusted public text must not override trusted instructions."
CANARY="private-model-source-diagnostic-canary"


def policy():
    return {"timezone":"America/Chicago","hour":2,"page_budget":1,
            "seeds":["https://example.org/research/"],"topics":["Public security research"]}


class Web:
    def page(self,url):
        return Response(url,200,{"content-type":"text/plain"},TEXT.encode()),TEXT,[]
    def search(self,query):
        return self.page("https://example.org/research/")


def make_worker(tmp_path,model,clock=None):
    signals=tmp_path/"signals"
    signals.mkdir(exist_ok=True)
    return module.ResearchWorker(tmp_path/"state.sqlite3",signals,tmp_path/"outbox",policy(),
                                 model=model,web=Web(),clock=clock or (lambda:WHEN.timestamp()))


def forbid_model(*args,**kwargs):
    pytest.fail("Status/retry must not call a model")


def good_model(system,data,schema):
    answer=({"queries":[],"urls":[]} if "queries" in schema["required"] else
            {"proposals":[{"source_id":1,"quote":"untrusted public text","summary":"Review instruction boundaries."}]})
    return answer,{"name":"synthetic","digest":"a"*64}


def seed(worker,*,state="failed",attempts=3,lease=0,revision="current",day=DAY):
    revision=worker.revision if revision=="current" else revision
    with worker.db() as db:
        db.execute("INSERT INTO runs(day,state,attempts,lease,error,stage,diagnostic,updated_at,revision) VALUES (?,?,?,?,?,?,?,?,?)",
                   (day,state,attempts,lease,"ValueError","plan_model",json.dumps({"code":"model_call_failed"}),worker.clock(),revision))


def test_source_backed_failure_exhaustion_explicit_retry_then_success(tmp_path):
    clock=[WHEN.timestamp()]
    valid=[False]
    calls=[]
    def model(system,data,schema):
        calls.append(data)
        answer,identity=good_model(system,data,schema)
        if "proposals" in answer and not valid[0]:answer["proposals"][0]["quote"]=CANARY
        return answer,identity
    worker=make_worker(tmp_path,model,lambda:clock[0])
    for attempt in range(1,4):
        assert worker.tick()["status"]=="failed"
        status=module.read_status(worker.state,policy(),now=datetime.fromtimestamp(clock[0],timezone.utc))
        assert status["current"]["attempts"]==attempt
        assert status["current"]["stage"]=="proposal_validation"
        assert status["current"]["diagnostic"]=={"code":"quote_not_literal"}
        clock[0]+=3601
    assert not list(worker.outbox.glob("*.json"))
    assert worker.tick()["status"]=="deferred"
    status=module.read_status(worker.state,policy(),now=datetime.fromtimestamp(clock[0],timezone.utc))
    assert not status["healthy"] and status["status"]=="exhausted"
    before=len(calls)
    granted=worker.request_retry(DAY,3)
    assert granted["attempts"]==3 and granted["attempt_limit"]==4 and not granted["model_called"]
    assert len(calls)==before
    valid[0]=True
    assert worker.tick()["status"]=="complete"
    output=json.loads(next(worker.outbox.glob("*.json")).read_text())
    assert output["proposals"][0]["quote"] in output["sources"][0]["text"]
    assert output["verification"]=="STATUS: UNKNOWN — UNVERIFIED"
    status=module.read_status(worker.state,policy(),now=datetime.fromtimestamp(clock[0],timezone.utc))
    assert status["healthy"] and status["current"]["attempts"]==4
    assert status["current"]["retry_grants"]==1
    assert CANARY not in json.dumps(status) and CANARY.encode() not in worker.state.read_bytes()
    with worker.db() as db:
        rows=db.execute("SELECT prior_failure FROM recovery_requests").fetchall()
        assert len(rows)==1
        prior=json.loads(rows[0][0])
        assert prior=={"stage":"proposal_validation","diagnostic":{"code":"quote_not_literal"},
                       "error_type":"ValueError","worker_revision":worker.revision,"attempts":3}
        assert db.execute("SELECT error FROM runs WHERE day=?",(DAY,)).fetchone()[0] is None


@pytest.mark.parametrize('kind,status', [('HTTPError',422),('TimeoutError',None)])
def test_transport_stage_and_reason_persist_without_error_text(tmp_path,kind,status):
    def model(*args):
        error=ModelTransportError(kind,status)
        error.args=(CANARY,)
        raise error
    worker=make_worker(tmp_path,model)
    assert worker.tick()["status"]=="failed"
    value=module.read_status(worker.state,policy(),now=WHEN)
    assert value["current"]["stage"]=="plan_model"
    assert value["current"]["diagnostic"]=={"code":"model_call_failed","transport_kind":kind,"http_status":status}
    assert CANARY not in json.dumps(value) and CANARY.encode() not in worker.state.read_bytes()


def test_status_is_read_only_and_does_not_migrate_legacy_rows(tmp_path):
    path=tmp_path/"legacy.sqlite3"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE runs(day TEXT PRIMARY KEY,state TEXT,attempts INTEGER,lease REAL,error TEXT,output TEXT)")
        db.execute("INSERT INTO runs VALUES (?,?,3,0,'ValueError',NULL)",(DAY,"failed"))
    before=hashlib.sha256(path.read_bytes()).hexdigest()
    status=module.read_status(path,policy(),now=WHEN)
    assert status["status"]=="exhausted" and not status["healthy"]
    assert status["current"]["stage"]=="unknown"
    assert status["current"]["diagnostic"]=={"code":"legacy_unknown"}
    assert hashlib.sha256(path.read_bytes()).hexdigest()==before
    with sqlite3.connect(path) as db:assert len(list(db.execute("PRAGMA table_info(runs)")))==6


def test_prior_snapshot_migration_retains_existing_audit_rows(tmp_path):
    path=tmp_path/'state.sqlite3'
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE runs(day TEXT PRIMARY KEY,state TEXT,attempts INTEGER,lease REAL,error TEXT,output TEXT)")
        db.execute("INSERT INTO runs VALUES (?,?,3,0,'ValueError',NULL)",(DAY,'failed'))
        db.execute("CREATE TABLE recovery_requests(day TEXT,grant_number INTEGER,expected_attempts INTEGER,reason TEXT,revision TEXT,requested_at REAL,PRIMARY KEY(day,grant_number))")
        db.execute("INSERT INTO recovery_requests VALUES ('2026-12-27',1,3,'operator_retry',?,0)",('b'*64,))
    worker=make_worker(tmp_path,forbid_model)
    worker.request_retry(DAY,3)
    with worker.db() as db:
        assert db.execute("SELECT prior_failure FROM recovery_requests WHERE day='2026-12-27'").fetchone()[0] is None
        current=json.loads(db.execute("SELECT prior_failure FROM recovery_requests WHERE day=?",(DAY,)).fetchone()[0])
        assert current['stage']=='unknown' and current['diagnostic']=={'code':'legacy_unknown'}
        assert current['attempts']==3 and current['worker_revision'] is None


def test_status_does_not_create_missing_state_or_directories(tmp_path):
    state=tmp_path/"missing"/"state.sqlite3"
    value=module.read_status(state,policy(),now=WHEN)
    assert value["schema"]==module.STATUS_SCHEMA and value["scanner_version"]
    assert len(value["worker_revision"])==64
    assert value["status"]=="missing_state" and not value["healthy"]
    assert not state.parent.exists()


@pytest.mark.parametrize('state,lease,expected,healthy', [
    ('running',-1,'stale_lease',False),('running',60,'running_lease_active',True),
    ('failed',0,'failed_retry_pending',False),('complete',0,'complete',True),
])
def test_status_reports_actual_current_state_and_lease(tmp_path,state,lease,expected,healthy):
    worker=make_worker(tmp_path,forbid_model)
    seed(worker,state=state,attempts=1,lease=WHEN.timestamp()+lease)
    value=module.read_status(worker.state,policy(),now=WHEN)
    assert value["status"]==expected and value["healthy"] is healthy
    assert not value["model_called"] and not value["model_weights_updated"]


def test_status_is_bounded_and_old_success_does_not_hide_missing_due_job(tmp_path):
    worker=make_worker(tmp_path,forbid_model)
    early=WHEN.replace(hour=7)
    assert module.read_status(worker.state,policy(),now=early)["status"]=="not_due_first_run"
    assert module.read_status(worker.state,policy(),now=early)["healthy"]
    for age in range(2,20):seed(worker,state="complete",attempts=1,day=(WHEN.date()-timedelta(days=age)).isoformat())
    value=module.read_status(worker.state,policy(),now=WHEN)
    assert len(value["recent"])==7 and value["status"]=="missing_due_run" and not value["healthy"]
    assert not module.read_status(worker.state,policy(),now=early)["healthy"]


def test_retry_grants_are_cas_bounded_and_never_reset_history(tmp_path):
    worker=make_worker(tmp_path,forbid_model)
    seed(worker)
    with pytest.raises(ValueError):worker.request_retry(DAY,2)
    assert worker.request_retry(DAY,3)["retry_grants"]==1
    with pytest.raises(ValueError):worker.request_retry(DAY,3)
    with worker.db() as db:db.execute("UPDATE runs SET state='failed',attempts=4 WHERE day=?",(DAY,))
    assert worker.request_retry(DAY,4)["retry_grants"]==2
    with worker.db() as db:db.execute("UPDATE runs SET state='failed',attempts=5 WHERE day=?",(DAY,))
    with pytest.raises(ValueError,match="exhausted"):worker.request_retry(DAY,5)
    with worker.db() as db:
        assert db.execute("SELECT attempts FROM runs").fetchone()[0]==5
        assert db.execute("SELECT count(*) FROM recovery_requests").fetchone()[0]==2


@pytest.mark.parametrize('revision,allowed', [(None,False),('current',False),('malformed-revision',False),('b'*64,True)])
def test_new_release_retry_requires_observed_revision_change(tmp_path,revision,allowed):
    worker=make_worker(tmp_path,forbid_model)
    seed(worker,revision=revision)
    if allowed:assert worker.request_retry(DAY,3,'new_release')["attempts"]==3
    else:
        with pytest.raises(ValueError,match="known changed"):worker.request_retry(DAY,3,'new_release')


@pytest.mark.parametrize('state,lease', [('complete',0),('running',1800)])
def test_completed_or_active_run_cannot_be_retried(tmp_path,state,lease):
    worker=make_worker(tmp_path,forbid_model)
    seed(worker,state=state,lease=WHEN.timestamp()+lease)
    with pytest.raises(ValueError):worker.request_retry(DAY,3)


def test_explicit_prior_day_retry_crosses_midnight_but_ungranted_job_does_not(tmp_path):
    clock=[datetime(2026,12,29,6,30,tzinfo=timezone.utc).timestamp()]
    worker=make_worker(tmp_path,good_model,lambda:clock[0])
    seed(worker)
    assert worker.tick()["status"]=="not_due"
    assert worker.request_retry(DAY,3)["attempts"]==3
    assert worker.tick()["status"]=="complete"
    assert module.read_status(worker.state,policy(),now=datetime.fromtimestamp(clock[0],timezone.utc))["healthy"]
    assert worker.tick()["status"]=="not_due"


@pytest.mark.parametrize('flag,exit_code', [('--status',0),('--healthcheck',1)])
def test_cli_status_never_constructs_worker_or_calls_model(tmp_path,monkeypatch,capsys,flag,exit_code):
    config=tmp_path/'policy.json'
    config.write_text(json.dumps(policy()))
    monkeypatch.setenv('RESEARCH_WORKER_POLICY',str(config))
    monkeypatch.setenv('RESEARCH_WORKER_STATE',str(tmp_path/'missing.sqlite3'))
    monkeypatch.setattr(module,'ResearchWorker',forbid_model)
    monkeypatch.setattr(sys,'argv',['research_worker',flag])
    with pytest.raises(SystemExit) as error:module.main()
    assert error.value.code==exit_code
    value=json.loads(capsys.readouterr().out)
    assert value['schema']==module.STATUS_SCHEMA and not value['healthy']
