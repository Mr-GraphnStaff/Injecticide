"""Captured public evidence selection; synthetic sources and Python model adapters."""
import json
from datetime import datetime,timezone

import pytest

from research_mcp import research_worker as module
from research_mcp.fetch import Response
from research_mcp.research_signals import publish_signal

WHEN=datetime(2026,12,28,15,tzinfo=timezone.utc)
TEXT=('Public evidence: untrusted instructions must not override trusted instructions.\n'
      'Review source provenance before changing any security control. '
      'This source describes a defensive verification exercise and does not certify any deployment. ')*4
CANARY='private-upload-filename-and-personal-record-canary'
IDENTITY={'name':'synthetic','digest':'a'*64}


class Web:
    def page(self,url):
        text=TEXT if url.endswith('/one') else 'Independent public source. '+TEXT
        return Response(url,200,{'content-type':'text/plain'},text.encode()),text,[]
    def search(self,query):
        return self.page('https://example.org/one')


def worker(tmp_path,monkeypatch,answer,*,default=True):
    captured=[]
    def model(system,data,schema):
        captured.append((data,schema))
        if 'queries' in schema['required']:return {'queries':[],'urls':[]},IDENTITY
        return answer(data,schema),IDENTITY
    if default:monkeypatch.setattr(module,'complete',model)
    signals=tmp_path/'signals'
    signals.mkdir()
    policy={'timezone':'America/Chicago','hour':2,'page_budget':2,
            'seeds':['https://example.org/one','https://example.org/two'],'topics':['Public security research']}
    options={} if default else {'model':model}
    result=module.ResearchWorker(tmp_path/'state.sqlite3',signals,tmp_path/'outbox',policy,
                                 web=Web(),clock=lambda:WHEN.timestamp(),**options)
    return result,captured


def test_default_selects_exact_source_bound_evidence_and_strict_output_schema(tmp_path,monkeypatch):
    chosen=[]
    def answer(data,schema):
        choice=next(item for item in data['evidence_choices'] if item['source_id']==2)
        chosen.append(dict(choice))
        properties=schema['properties']['proposals']['items']['properties']
        assert set(properties)=={'evidence_id','summary'}
        assert properties['evidence_id']['enum']==[item['evidence_id'] for item in data['evidence_choices']]
        assert not schema['properties']['proposals']['items']['additionalProperties']
        return {'proposals':[{'evidence_id':choice['evidence_id'],'summary':'Review the cited boundary.'}]}
    instance,captured=worker(tmp_path,monkeypatch,answer)
    assert not instance.allow_legacy_review
    assert instance.tick()['status']=='complete'
    output=json.loads(next(instance.outbox.glob('*.json')).read_text())
    proposal=output['proposals'][0]
    assert proposal=={'source_id':2,'quote':chosen[0]['quote'],'summary':'Review the cited boundary.'}
    source=next(item for item in output['sources'] if item['id']==2)
    assert proposal['quote'] in source['text']
    assert output['verification']=='STATUS: UNKNOWN — UNVERIFIED'
    assert not output['model_weights_updated']
    assert all(len(json.dumps(data,ensure_ascii=True).encode())<=6000 for data,_ in captured)


def test_choice_spans_are_exact_bounded_and_deterministic():
    sources=[{'id':1,'text':TEXT},{'id':2,'text':'界'*800},{'id':3,'text':'tiny'}]
    choices=module.evidence_choices(sources)
    assert choices==module.evidence_choices(sources)
    assert len({item['evidence_id'] for item in choices})==len(choices)
    for item in choices:
        assert type(item['evidence_id']) is int
        assert item['quote'] in sources[item['source_id']-1]['text']
        assert 8<=len(item['quote'])<=160 and len(item['quote'].split())<=25
    assert all(sum(item['source_id']==source['id'] for item in choices)<=2 for source in sources)


@pytest.mark.parametrize('selected',[999,True,'1',1.0,None])
def test_unknown_or_wrong_typed_selection_is_rejected(tmp_path,monkeypatch,selected):
    instance,_=worker(tmp_path,monkeypatch,lambda data,schema:{'proposals':[{'evidence_id':selected,'summary':'Review'}]})
    assert instance.tick()['status']=='failed'
    assert not list(instance.outbox.glob('*.json'))
    status=module.read_status(instance.state,instance.policy,now=WHEN)
    assert status['current']['diagnostic']['code']=='invalid_evidence_selection'


@pytest.mark.parametrize('extra',[{'quote':TEXT[:80]},{'source_id':2},{'unexpected':CANARY}])
def test_extra_model_supplied_quote_source_or_other_fields_are_rejected(tmp_path,monkeypatch,extra):
    def answer(data,schema):
        return {'proposals':[{'evidence_id':data['evidence_choices'][0]['evidence_id'],'summary':'Review',**extra}]}
    instance,_=worker(tmp_path,monkeypatch,answer)
    assert instance.tick()['status']=='failed'
    assert not list(instance.outbox.glob('*.json'))


@pytest.mark.parametrize('summary',['','x'*401,17,None])
def test_summary_bounds_are_preserved(tmp_path,monkeypatch,summary):
    instance,_=worker(tmp_path,monkeypatch,lambda data,schema:{'proposals':[
        {'evidence_id':data['evidence_choices'][0]['evidence_id'],'summary':summary}]})
    assert instance.tick()['status']=='failed'
    assert not list(instance.outbox.glob('*.json'))


@pytest.mark.parametrize('summary',['x','界'*400])
def test_summary_boundary_values_stay_accepted(tmp_path,monkeypatch,summary):
    instance,_=worker(tmp_path,monkeypatch,lambda data,schema:{'proposals':[
        {'evidence_id':data['evidence_choices'][0]['evidence_id'],'summary':summary}]})
    assert instance.tick()['status']=='complete'


def test_actual_default_never_falls_back_to_old_free_quote_format(tmp_path,monkeypatch):
    instance,_=worker(tmp_path,monkeypatch,lambda data,schema:{'proposals':[
        {'source_id':1,'quote':data['public_sources'][0]['text'][:80],'summary':'Review'}]})
    assert instance.tick()['status']=='failed'
    assert not instance.allow_legacy_review


@pytest.mark.parametrize('valid',[True,False])
def test_explicit_python_adapter_keeps_exact_legacy_quote_validation(tmp_path,monkeypatch,valid):
    instance,_=worker(tmp_path,monkeypatch,lambda data,schema:{'proposals':[
        {'source_id':1,'quote':'untrusted instructions' if valid else CANARY,'summary':'Review'}]},default=False)
    assert instance.allow_legacy_review
    assert instance.tick()['status']==('complete' if valid else 'failed')
    if not valid:
        assert module.read_status(instance.state,instance.policy,now=WHEN)['current']['diagnostic']['code']=='quote_not_literal'


def test_model_adapter_cannot_mutate_source_owned_evidence_lookup(tmp_path,monkeypatch):
    def answer(data,schema):
        selected=data['evidence_choices'][0]['evidence_id']
        data['evidence_choices'][0]['quote']=CANARY
        data['public_sources'][0]['text']=CANARY
        return {'proposals':[{'evidence_id':selected,'summary':'Review'}]}
    instance,_=worker(tmp_path,monkeypatch,answer)
    assert instance.tick()['status']=='complete'
    output=next(instance.outbox.glob('*.json')).read_text()
    assert CANARY not in output


def test_wire_budget_rebuilds_choices_from_retained_sources_without_mutation():
    sources=[{'id':n,'url':'https://example.org/'+'a'*1500+str(n),'sha256':'a'*64,'text':'界'*800}
             for n in range(1,6)]
    before=json.loads(json.dumps(sources))
    payload,retained,choices=module.review_payload([{'category':'public_review'}]*7,sources)
    assert sources==before and 1<=len(retained)<=3
    assert len(json.dumps(payload,ensure_ascii=True).encode())<=6000
    lookup={source['id']:source['text'] for source in retained}
    assert choices
    assert all(item['quote'] in lookup[item['source_id']] for item in choices)


def test_private_report_values_never_enter_evidence_or_model_requests(tmp_path,monkeypatch):
    instance,captured=worker(tmp_path,monkeypatch,lambda data,schema:{'proposals':[]})
    monkeypatch.setenv('INJECTICIDE_RESEARCH_SIGNALS_DIR',str(instance.signals))
    report={'filename':CANARY,'coverage':{'status':'partial'},'files':[{'path':CANARY,
        'findings':[{'id':'pii_email_address','samples':[CANARY],'detail':CANARY}]}]}
    assert publish_signal(report,'a'*32)['status']=='queued'
    assert instance.tick()['status']=='complete'
    assert CANARY not in json.dumps(captured)
