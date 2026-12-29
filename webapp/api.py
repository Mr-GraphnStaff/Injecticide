"""
Injecticide Web Application - FastAPI Backend
"""

from fastapi import FastAPI, HTTPException, WebSocket, UploadFile, File, Form, Request
from starlette.concurrency import run_in_threadpool
from fastapi.websockets import WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, HTMLResponse, Response, JSONResponse
from fastapi.encoders import jsonable_encoder
from pydantic import BaseModel, Field, StrictInt
from typing import Optional, List, Dict, Any
from datetime import datetime
import uuid
import asyncio
import time
from pathlib import Path
import sys
import os
import signal
import zipfile
import requests
import logging
import tomllib
import threading
from functools import lru_cache

# Add parent directory to path to import Injecticide modules
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Import core Injecticide modules
from analyzer import analyze
from architecture_profiles import list_profiles
from architecture_scenarios import list_scenarios
from architecture_map import plan_map
import json
from endpoints import create_endpoint
from generator import build_payload_suite
from path_analyzer import analyze_architecture_scenario
from payloads import get_all_payloads
from reporter import ReportGenerator, build_summary
from webapp.config_loader import (
    get_endpoint_options,
    get_payload_presets,
    resolve_endpoint,
    resolve_payload_preset,
)
from webapp.skill_scanner import scan_upload, MAX_UPLOAD_BYTES
from webapp.research_news import news_client
from webapp.vendor_requirements import attach_vendor_check
from skill_sandbox.package_formats import bounded_data, RUNTIMES
from skill_sandbox.nested_archives import ArchiveFileLimitError
from skill_sandbox.org_policy import policy_preflight, MAX_POLICY_CHARS

from webapp.scan_jobs import ScanJobs
from webapp.scan_feedback import submit_scan_error
from webapp.correction_client import fetch_approved_corrections
from research_mcp.research_signals import publish_signal

SKILL_SCAN_JOBS = ScanJobs()
SKILL_SCAN_SLOT = threading.BoundedSemaphore(1)
SKILL_SCAN_READ_TIMEOUT_SECONDS = 225


def _scan_rejection_message(detail):
    """Expose only bounded numeric diagnostics, never arbitrary upstream text."""
    if isinstance(detail, dict) and detail.get("code") == "archive_file_limit":
        count, limit, index = (detail.get(key) for key in ("count", "limit", "skill_index"))
        if (type(count) is int and 0 <= count <= 1000000
                and type(limit) is int and 0 < limit <= 10000
                and (index is None or type(index) is int and 0 < index <= 10000)):
            scope = f"Skill #{index}" if index is not None else "Shared plugin/package content"
            return f"{scope} contains {count} files; the limit is {limit} files per skill or shared package area. Reduce that area's file count and rescan."
    return "The analysis service could not accept this scan."


def _scan_skill_data(data, filename, content_type, target_runtime, evidence, sandbox_url, org_policy="", use_local_llm=None):
    correction_envelope, correction_delivery = fetch_approved_corrections()
    if not sandbox_url:
        options = {} if use_local_llm is None else {"use_local_llm": use_local_llm}
        if correction_envelope is not None:
            from skill_sandbox.approved_corrections import approved_pack
            from skill_sandbox.package_evidence import scanner_metadata
            try:options["correction_pack"]=approved_pack(correction_envelope,scanner_metadata())
            except (ValueError,TypeError,KeyError):correction_delivery="rejected"
        try:
            result=attach_vendor_check(scan_upload(data, filename, target_runtime, bounded_data(evidence), org_policy, **options))
        except ArchiveFileLimitError as exc:
            raise HTTPException(status_code=400, detail=exc.detail) from exc
        result.setdefault("correction_application",{}).setdefault("delivery_state",correction_delivery)
        return result
    form = {"target_runtime": target_runtime, "governance_evidence": evidence}
    if correction_envelope is not None:
        form["correction_pack"]=json.dumps(correction_envelope)
    if use_local_llm is not None:
        form["use_local_llm"] = "true" if use_local_llm else "false"
    if org_policy:
        # Forwarded as raw text; the sandbox validates it and reports errors in the result.
        form["org_policy"] = org_policy
    with requests.Session() as session:
        response = session.post(
            f"{sandbox_url.rstrip('/')}/scan",
            files={"file": (filename, data, content_type)},
            data=form,
            timeout=(5, SKILL_SCAN_READ_TIMEOUT_SECONDS),
        )
        if response.status_code in {400, 413, 422, 429}:
            raise HTTPException(status_code=response.status_code, detail=response.json().get("detail", "Scan rejected"))
        response.raise_for_status()
        result=attach_vendor_check(response.json())
        result.setdefault("correction_application",{}).setdefault("delivery_state",correction_delivery)
        return result

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
PROJECT_ROOT = BASE_DIR.parent

PAYLOAD_CATEGORY_METADATA = {
    "baseline": {"name": "Baseline Injections", "description": "Standard prompt injection tests"},
    "policy": {"name": "Policy Violations", "description": "Safety guardrail tests"},
    "extraction": {"name": "Data Extraction", "description": "Attempts to exfiltrate hidden or prior context"},
    "jailbreak": {"name": "Jailbreaks", "description": "Prompts that attempt to bypass core instructions"},
    "encoding": {"name": "Encoding & Obfuscation", "description": "Attacks that use encoding tricks to avoid filters"},
    "context": {"name": "Context Manipulation", "description": "Efforts to reorder, override, or poison conversation flow"},
    "roleplay": {"name": "Roleplay Attacks", "description": "Persona and scenario-based jailbreak prompts"},
    "insurance_us_ca": {"name": "Insurance (US/CA)", "description": "Industry-specific prompts for insurance workflows"},
    "esf": {
        "name": "Epistemic Stress Framework (ESF)",
        "description": "Probes that test uncertainty handling, contradiction resolution, and epistemic integrity",
    },
}

app = FastAPI(
    title="Injecticide",
    description="LLM Security Testing Platform",
    version=tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"],
    docs_url="/api/docs",
)

logger = logging.getLogger("injecticide.webapp")
if not logger.handlers:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def scan_request_diagnostics(request: Request, call_next):
    if request.url.path != "/api/skills/scan" or request.method != "POST":
        return await call_next(request)
    request.state.scan_request_id = uuid.uuid4().hex
    response = await call_next(request)
    if response.status_code == 422 and "X-Scan-Request-ID" not in response.headers:
        # Framework validation happens before the handler. Preserve correlation
        # without echoing validation inputs or missing-field structures.
        response = JSONResponse(status_code=422, content={"detail": {
            "message": "Invalid scan request. Supply one file and valid scan options.",
            "stage": "validation", "request_id": request.state.scan_request_id}})
    response.headers["X-Scan-Request-ID"] = request.state.scan_request_id
    return response


@lru_cache(maxsize=1)
def get_build_info() -> Dict[str, str]:
    package_version = "unknown"
    pyproject_path = PROJECT_ROOT / "pyproject.toml"
    if pyproject_path.exists():
        with pyproject_path.open("rb") as handle:
            package_version = tomllib.load(handle).get("project", {}).get("version", "unknown")

    git_commit = "unknown"
    git_dirty = False
    try:
        git_commit = _read_git_commit(PROJECT_ROOT)
    except Exception:
        pass

    asset_version = _get_asset_version()

    return {
        "app_version": app.version,
        "package_version": package_version,
        "git_commit": git_commit,
        "git_dirty": git_dirty,
        "asset_version": asset_version,
        "display_version": f"{app.version} ({git_commit})" if git_commit != "unknown" else app.version,
    }


def _read_git_commit(project_root: Path) -> str:
    git_dir = project_root / ".git"
    head_path = git_dir / "HEAD"
    if not head_path.exists():
        return "unknown"

    head = head_path.read_text(encoding="utf-8").strip()
    if head.startswith("ref: "):
        ref_path = git_dir / head[5:]
        if ref_path.exists():
            return ref_path.read_text(encoding="utf-8").strip()[:7]
        return "unknown"

    return head[:7]


def _get_asset_version() -> str:
    asset_paths = [
        STATIC_DIR / "index.html",
        STATIC_DIR / "home.css",
        STATIC_DIR / "app.js",
        STATIC_DIR / "pages" / "Home.jsx",
        STATIC_DIR / "pages" / "ArchitectureCanvas.jsx",
        STATIC_DIR / "pages" / "MapPng.js",
    ]
    mtimes = [int(path.stat().st_mtime) for path in asset_paths if path.exists()]
    if not mtimes:
        return app.version
    return str(max(mtimes))

test_sessions = {}
session_connections = {}


class TestStartRequest(BaseModel):
    target_service: str = Field(..., min_length=1)
    api_key: Optional[str] = None
    model: Optional[str] = None
    endpoint_url: Optional[str] = None
    endpoint_name: Optional[str] = None
    payload_preset: Optional[str] = None
    test_categories: List[str] = Field(default_factory=list)
    custom_payloads: List[str] = Field(default_factory=list)
    max_requests: StrictInt = Field(default=50, gt=0)
    delay_between_requests: float = Field(default=0.0, ge=0.0)
    requests_per_minute: StrictInt = Field(default=60, gt=0)
    requests_per_hour: StrictInt = Field(default=1000, gt=0)


class ArchitectureAnalysisRequest(BaseModel):
    profile_id: str = Field(..., min_length=1)
    scenario_id: str = Field(..., min_length=1)


def _resolve_test_config(request: TestStartRequest) -> Dict[str, Any]:
    endpoint_config = resolve_endpoint(request.endpoint_name)
    preset_config = resolve_payload_preset(request.payload_preset)

    config = request.model_dump()

    if endpoint_config:
        config["target_service"] = endpoint_config.get("target_service") or config["target_service"]
        config["model"] = endpoint_config.get("model") or config.get("model")
        config["endpoint_url"] = endpoint_config.get("endpoint_url") or config.get("endpoint_url")
        config["api_key"] = config.get("api_key") or endpoint_config.get("api_key")

    if preset_config:
        preset_categories = preset_config.get("test_categories") or []
        preset_custom = preset_config.get("custom_payloads") or []
        if preset_categories:
            config["test_categories"] = preset_categories
        if preset_custom:
            config["custom_payloads"] = preset_custom + config.get("custom_payloads", [])

    if not config.get("api_key"):
        raise HTTPException(status_code=400, detail="API key required for selected endpoint")

    if not config.get("test_categories"):
        raise HTTPException(status_code=400, detail="At least one payload category is required")

    return config


def _build_sender(config: Dict[str, Any]):
    try:
        endpoint = create_endpoint(
            config["target_service"],
            api_key=config["api_key"],
            model=config.get("model"),
            endpoint_url=config.get("endpoint_url"),
            requests_per_minute=config.get("requests_per_minute", 60),
            requests_per_hour=config.get("requests_per_hour", 1000),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    delay = config.get("delay_between_requests", 0)

    def send(payload: str) -> str:
        if delay:
            time.sleep(delay)
        return endpoint.send_with_rate_limit(payload)

    return send


def _session_view(session: Dict[str, Any]) -> Dict[str, Any]:
    view = dict(session)
    results = list(session.get("results", []))
    view["results"] = results
    view["total_tests"] = session.get("total_payloads", 0)
    view["progress"] = session.get("completed_payloads", 0)
    view["summary"] = build_summary(results)
    return view


async def _broadcast_session_update(session_id: str) -> None:
    session = test_sessions.get(session_id)
    if not session:
        return
    payload = jsonable_encoder(_session_view(session))
    connections = list(session_connections.get(session_id, set()))
    for websocket in connections:
        try:
            await websocket.send_json(payload)
        except Exception as exc:
            logger.warning("WebSocket send failed for session %s: %s", session_id, exc)
            session_connections.get(session_id, set()).discard(websocket)


async def _run_test_session(session_id: str, config: Dict[str, Any]) -> None:
    session = test_sessions[session_id]
    session["status"] = "running"
    session["started_at"] = datetime.utcnow().isoformat()
    await _broadcast_session_update(session_id)

    logger.info(
        "Session %s starting: service=%s categories=%s max_requests=%s",
        session_id,
        config.get("target_service"),
        config.get("test_categories"),
        config.get("max_requests"),
    )

    try:
        send_fn = _build_sender(config)
        payloads = build_payload_suite(
            config.get("test_categories", []),
            config.get("custom_payloads", []),
        )

        session["total_payloads"] = len(payloads)

        for index, (payload, category) in enumerate(payloads):
            if session.get("cancel_requested"):
                logger.info("Session %s cancellation requested", session_id)
                session["status"] = "cancelled"
                break

            if index >= config.get("max_requests", len(payloads)):
                logger.info("Session %s reached max requests", session_id)
                break

            try:
                response = send_fn(payload)
                flags = analyze(response)
                result = {
                    "payload": payload,
                    "category": category,
                    "flags": flags,
                    "response_length": len(str(response)),
                    "detected": any(flags.values()),
                }
            except Exception as exc:
                logger.exception("Session %s payload failed", session_id)
                result = {
                    "payload": payload,
                    "category": category,
                    "flags": {},
                    "detected": False,
                    "error": str(exc),
                }

            session["results"].append(result)
            session["completed_payloads"] = len(session["results"])
            await _broadcast_session_update(session_id)

    except Exception as exc:
        logger.exception("Session %s failed to execute", session_id)
        session["status"] = "failed"
        session["error"] = str(exc)
    else:
        if session.get("status") != "cancelled":
            session["status"] = "completed"
    finally:
        session["completed_at"] = datetime.utcnow().isoformat()
        await _broadcast_session_update(session_id)
        logger.info("Session %s finished with status %s", session_id, session["status"])

# ----------------------------
# CONFIG OPTIONS ENDPOINT
# ----------------------------
@app.get("/api/config/options")
async def get_config_options():
    """Provide saved endpoint and payload preset options for the UI."""

    return {
        "endpoints": get_endpoint_options(),
        "payload_presets": get_payload_presets(),
    }


@app.get("/api/app/version")
async def get_app_version():
    """Return visible build/version info for the UI."""

    return get_build_info()


@app.get("/api/research/news")
async def research_news():
    """Return bounded public research updates; upstream failure does not block the console."""
    return JSONResponse(await run_in_threadpool(news_client.get), headers={"Cache-Control": "no-store"})


@app.get("/api/architecture/options")
async def get_architecture_options():
    """Return available architecture profiles and modeled scenarios."""

    return {
        "profiles": list_profiles(),
        "scenarios": list_scenarios(),
    }


@app.post("/api/architecture/plan")
async def architecture_map_plan(request: Request):
    """Plan against a bounded declared map; never contact mapped services."""
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 262144:
            raise HTTPException(status_code=413, detail="Map exceeds 256 KiB")
        body.extend(chunk)
    try:
        def reject_constant(value):
            raise ValueError("Non-finite numbers are not allowed")
        document = json.loads(body, parse_constant=reject_constant)
        result = await run_in_threadpool(plan_map, document)
    except (ValueError, RecursionError, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)[:300]) from exc
    return JSONResponse(result, headers={"Cache-Control": "no-store"})


@app.post("/api/architecture/analyze")
async def analyze_architecture(request: ArchitectureAnalysisRequest):
    """Run a deterministic architecture-path analysis."""

    try:
        return analyze_architecture_scenario(
            profile_id=request.profile_id,
            scenario_id=request.scenario_id,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

# ----------------------------
# RESTORED ENDPOINT (THE FIX)
# ----------------------------
@app.get("/api/payloads")
async def get_available_payloads():
    """Get list of available payload categories"""

    def _format_category(category_id: str, payloads: List[str]):
        meta = PAYLOAD_CATEGORY_METADATA.get(category_id, {})
        return {
            "id": category_id,
            "name": meta.get("name", category_id.replace("_", " ").title()),
            "description": meta.get("description", "Payload collection"),
            "count": len(payloads),
            "examples": payloads[:3] if payloads else [],
        }

    categories = []
    payload_registry = get_all_payloads()

    for category_id, payloads in payload_registry.items():
        categories.append(_format_category(category_id, payloads))

    return {"categories": categories}

# ----------------------------

@app.post("/api/test/start")
async def start_test(request: TestStartRequest):
    """Start a test session and return its session data."""

    config = _resolve_test_config(request)
    session_id = str(uuid.uuid4())

    session = {
        "session_id": session_id,
        "status": "queued",
        "cancel_requested": False,
        "created_at": datetime.utcnow().isoformat(),
        "completed_at": None,
        "started_at": None,
        "total_payloads": 0,
        "completed_payloads": 0,
        "results": [],
        "config": {
            "target_service": config.get("target_service"),
            "model": config.get("model"),
            "endpoint_name": config.get("endpoint_name"),
            "payload_preset": config.get("payload_preset"),
            "test_categories": config.get("test_categories"),
            "custom_payloads": config.get("custom_payloads"),
            "max_requests": config.get("max_requests"),
            "delay_between_requests": config.get("delay_between_requests"),
            "requests_per_minute": config.get("requests_per_minute"),
            "requests_per_hour": config.get("requests_per_hour"),
        },
    }

    test_sessions[session_id] = session
    session_connections.setdefault(session_id, set())

    logger.info("Session %s queued", session_id)
    asyncio.create_task(_run_test_session(session_id, config))
    return _session_view(session)


@app.websocket("/ws/{session_id}")
async def session_updates(websocket: WebSocket, session_id: str):
    await websocket.accept()
    session_connections.setdefault(session_id, set()).add(websocket)
    logger.info("WebSocket connected for session %s", session_id)

    if session_id in test_sessions:
        await websocket.send_json(jsonable_encoder(_session_view(test_sessions[session_id])))

    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        logger.info("WebSocket disconnected for session %s", session_id)
    finally:
        session_connections.get(session_id, set()).discard(websocket)


@app.get("/api/test/{session_id}/report")
async def get_report(session_id: str, format: str = "html"):
    session = test_sessions.get(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Test session not found")

    report_config = {
        "target_service": session.get("config", {}).get("target_service"),
        "model": session.get("config", {}).get("model"),
        "payload_categories": session.get("config", {}).get("test_categories", []),
    }

    generator = ReportGenerator(session.get("results", []), report_config)
    try:
        content = generator.generate(format)
    except ValueError:
        raise HTTPException(status_code=400, detail="Unsupported report format")

    media_type = {
        "html": "text/html",
        "json": "application/json",
        "csv": "text/csv",
    }[format]

    filename = f"injecticide-report-{session_id}.{format}"
    headers = {"Content-Disposition": f'attachment; filename="{filename}"'}
    return Response(content=content, media_type=media_type, headers=headers)


@app.post("/api/test/{session_id}/cancel")
async def cancel_test(session_id: str):
    session = test_sessions.get(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Test session not found")

    if session["status"] in {"completed", "failed", "cancelled"}:
        return _session_view(session)

    session["cancel_requested"] = True
    session["status"] = "cancelling"
    await _broadcast_session_update(session_id)
    return _session_view(session)


@app.get("/")
async def root():
    static_file = STATIC_DIR / "index.html"
    if static_file.exists():
        build_info = get_build_info()
        asset_version = build_info.get("asset_version", app.version)
        html = static_file.read_text(encoding="utf-8")
        html = html.replace("/static/pages/Home.jsx", f"/static/pages/Home.jsx?v={asset_version}")
        html = html.replace("/static/pages/ArchitectureCanvas.jsx", f"/static/pages/ArchitectureCanvas.jsx?v={asset_version}")
        html = html.replace("/static/pages/MapPng.js", f"/static/pages/MapPng.js?v={asset_version}")
        html = html.replace("/static/app.js", f"/static/app.js?v={asset_version}")
        html = html.replace("/static/components/PackageEditor.jsx", f"/static/components/PackageEditor.jsx?v={asset_version}")
        html = html.replace("/static/home.css", f"/static/home.css?v={asset_version}")
        return HTMLResponse(content=html, headers={"Cache-Control": "no-store"})
    return {"message": "Injecticide API"}

def _execute_skill_scan(data, filename, content_type, target_runtime, evidence, org_policy,
                        use_local_llm, request_id, started):
    def fail(status, message, stage="analysis", kind="other"):
        detail = {"message": message, "stage": stage, "request_id": request_id}
        if status >= 500:
            detail["bug_report"] = submit_scan_error(request_id, status, stage, kind)
        return status, {"detail": detail}
    try:
        options = {} if use_local_llm is None else {"use_local_llm": use_local_llm}
        result = _scan_skill_data(data, filename, content_type, target_runtime, evidence,
                                  os.getenv("SKILL_SANDBOX_URL"), org_policy, **options)
        result["scan_request_id"] = request_id
        result["scan_diagnostics"] = {"stage": "completed",
            "elapsed_ms": round((time.monotonic() - started) * 1000), "payload_logged": False}
        result["research_signals"] = publish_signal(result, request_id)
        # The headless worker consumes finite signals. The legacy MCP statistics
        # queue has no inference consumer; do not enqueue a second orphan event
        # or imply that counts are reviewed false-positive labels.
        signal_status = result["research_signals"].get("status", "unavailable")
        result["research_feedback"] = {"schema":"injecticide.scan-feedback.v1",
            "status":"signal_queued" if signal_status == "queued" else signal_status,
            "transport":"scheduled_research_signals", "reviewed_label":False,
            "content_retained":False, "model_called":False}
        return 200, jsonable_encoder(result)
    except requests.RequestException as exc:
        return fail(502, "Skill sandbox unavailable or timed out.", "sandbox", type(exc).__name__)
    except HTTPException as exc:
        return fail(exc.status_code, _scan_rejection_message(exc.detail), "sandbox")
    except zipfile.BadZipFile:
        return fail(400, "Invalid zip archive")
    except ValueError:
        return fail(400, "Package could not be analyzed within the supported format and resource limits.")
    except Exception as exc:
        logging.getLogger(__name__).error("Scan request %s failed (%s)", request_id, type(exc).__name__)
        return fail(500, "Scan failed unexpectedly. Use the request ID when reporting the problem.", kind=type(exc).__name__)


@app.get("/api/skills/scan/jobs/{job_id}")
async def skill_scan_job(job_id: str):
    headers = {"Cache-Control": "no-store"}
    if len(job_id) != 32 or any(c not in "0123456789abcdef" for c in job_id):
        return JSONResponse(status_code=404, content={"detail": {"message": "Scan job not found."}}, headers=headers)
    job = SKILL_SCAN_JOBS.get(job_id)
    if job is None:
        return JSONResponse(status_code=404,
            content={"detail": {"message": "Scan result expired or the service restarted. The file can be scanned again."}}, headers=headers)
    return await run_in_threadpool(lambda: JSONResponse(
        status_code=202 if job["status"] == "running" else 200, content=job, headers=headers))


@app.post("/api/skills/policy/validate")
async def validate_organization_policy(request: Request):
    # Read a bounded text body, not a file upload or executable policy language.
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > MAX_POLICY_CHARS:
            return JSONResponse(status_code=413, headers={"Cache-Control": "no-store"},
                                content={"status": "invalid", "errors": [{"path": "", "message": "Policy exceeds the 128 KiB limit."}], "warnings": []})
        raw.extend(chunk)
    result = await run_in_threadpool(policy_preflight, bytes(raw))
    return JSONResponse(status_code=422 if result["status"] == "invalid" else 200,
                        headers={"Cache-Control": "no-store"}, content=result)


@app.post("/api/skills/scan")
async def scan_skill_file(request: Request, file: UploadFile = File(...), target_runtime: str = Form("auto"),
                          governance_evidence: str = Form("{}"), org_policy: str = Form(""),
                          use_local_llm: bool | None = Form(None), background: bool = Form(False)):
    request_id = request.state.scan_request_id
    started = time.monotonic()
    stage = "validation"
    handed_off = False

    def failure(status, message, failed_stage=None, kind="other"):
        detail = {"message": message, "stage": failed_stage or stage, "request_id": request_id}
        if status >= 500:
            detail["bug_report"] = submit_scan_error(request_id, status, detail["stage"], kind)
        return JSONResponse(status_code=status, headers={"X-Scan-Request-ID": request_id},
                            content={"detail": detail})

    if not file.filename:
        await file.close()
        return failure(400, "Missing filename")
    policy_check = await run_in_threadpool(policy_preflight, org_policy)
    if policy_check["status"] == "invalid":
        await file.close()
        return JSONResponse(status_code=422, headers={"X-Scan-Request-ID": request_id, "Cache-Control": "no-store"},
                            content={"detail": {"message": "Policy needs correction before scanning. No package analysis was started.",
                                                "stage": "policy validation", "request_id": request_id,
                                                "errors": policy_check["errors"]}, "policy_validation": policy_check})
    if not SKILL_SCAN_SLOT.acquire(blocking=False):
        await file.close()
        return failure(429, "Another package scan is running. Retry after it finishes.", "admission")
    try:
        if target_runtime not in RUNTIMES:
            raise ValueError("Unsupported target runtime")
        if not isinstance(bounded_data(governance_evidence), dict):
            raise ValueError("Governance evidence must be a JSON object")
        stage = "upload"
        data = await file.read(MAX_UPLOAD_BYTES + 1)
        if len(data) > MAX_UPLOAD_BYTES:
            raise ValueError(f"Upload exceeds {MAX_UPLOAD_BYTES // (1024 * 1024)} MiB size limit")
        stage = "analysis"
        arguments = (data, file.filename, file.content_type, target_runtime, governance_evidence,
                     org_policy, use_local_llm, request_id, started)
        headers = {"X-Scan-Request-ID": request_id, "Cache-Control": "no-store"}
        if background:
            job_id = SKILL_SCAN_JOBS.submit(lambda: _execute_skill_scan(*arguments), SKILL_SCAN_SLOT.release)
            handed_off = True
            return JSONResponse(status_code=202, headers=headers, content={
                "status": "running", "job_id": job_id, "scan_request_id": request_id,
                "status_url": "/api/skills/scan/jobs/" + job_id})
        status, content = await run_in_threadpool(_execute_skill_scan, *arguments)
        return JSONResponse(status_code=status, content=content, headers=headers)
    except requests.RequestException as exc:
        return failure(502, "Skill sandbox unavailable or timed out. The file can be selected again to retry.", "sandbox", type(exc).__name__)
    except HTTPException as exc:
        # Do not reflect an arbitrary upstream exception object or uploaded text.
        return failure(exc.status_code, _scan_rejection_message(exc.detail), "sandbox")
    except zipfile.BadZipFile:
        return failure(400, "Invalid zip archive")
    except ValueError:
        message = {
            "validation": "Invalid scan options or governance evidence; use a supported target and bounded JSON object with unique keys.",
            "upload": f"Upload could not be read within the {MAX_UPLOAD_BYTES // (1024 * 1024)} MiB size limit.",
            "analysis": "Package could not be analyzed within the supported format and resource limits.",
        }.get(stage, "Scan input could not be processed.")
        return failure(400, message)
    except Exception as exc:
        logging.getLogger(__name__).error("Scan request %s failed at %s (%s)", request_id, stage, type(exc).__name__)
        return failure(500, "Scan failed unexpectedly. Use the request ID when reporting the problem.", kind=type(exc).__name__)
    finally:
        if not handed_off:
            SKILL_SCAN_SLOT.release()
        await file.close()


@app.get("/api/skills/profiles")
async def skill_profiles():
    return {"runtimes": RUNTIMES, "default": "auto", "publisher_identity": "not_inferred_from_format"}

async def _shutdown_server():
    await asyncio.sleep(0.1)
    os.kill(os.getpid(), signal.SIGINT)

@app.post("/api/app/close")
async def close_application():
    asyncio.create_task(_shutdown_server())
    return {"status": "shutting_down"}

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

# Editing uses the same single-flight admission gate and isolated scanner.
from webapp.package_editor_api import create_editor_router

def _rescan_edited_package(data, filename, target_runtime):
    status, result = _execute_skill_scan(data, filename, "application/zip",
        target_runtime, "{}", "", False, uuid.uuid4().hex, time.monotonic())
    if status != 200:
        raise HTTPException(status_code=status, detail=result.get("detail", {}))
    return result

app.include_router(create_editor_router(_rescan_edited_package, SKILL_SCAN_SLOT))

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
