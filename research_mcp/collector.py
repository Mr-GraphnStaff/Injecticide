"""Recurring approved-source discovery. No LLM, shell or package execution."""
from __future__ import annotations

import logging
import json
import math
import re
import sqlite3
import threading
import time
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit
from urllib.robotparser import RobotFileParser

from .catalog import Catalog, now, is_sqlite_busy
from .recovery import TriageRecovery
from .fetch import USER_AGENT, MAX_BYTES, canonical_url, fetch, in_scope
from .apis import API_CONNECTORS, GITHUB_HEADERS, api_connector, normalize_api

LOG = logging.getLogger(__name__)
STORAGE_BUSY_RETRY_SECONDS = 30


def retry_seconds(value: str | None, default: int = 3600) -> float:
    """Honor provider not-before delay; malformed values use a conservative fallback."""
    try:
        seconds = float(value)
    except (ValueError, TypeError):
        try:
            seconds = parsedate_to_datetime(value).timestamp() - time.time()
        except (ValueError, TypeError, OverflowError, AttributeError):
            seconds = default
    if not math.isfinite(seconds) or seconds < 0:
        seconds = default
    return max(60, seconds)


def rate_key(host: str) -> str:
    return "arxiv.org" if host == "arxiv.org" or host.endswith(".arxiv.org") else host


class PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text, self.links = [], []
        self.hidden = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.hidden += 1
        for key, value in attrs:
            if len(self.links) < 1000 and value and (
                not self.hidden and tag == "a" and key == "href"
            ):
                self.links.append(value)

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self.hidden = max(0, self.hidden - 1)

    def handle_data(self, data):
        if not self.hidden:
            self.text.append(data)


def project(response) -> tuple[str, list[str]]:
    media = response.headers.get("content-type", "").split(";")[0].lower()
    if media not in ("text/html", "application/xhtml+xml", "text/plain", "text/markdown",
                     "application/json", "application/xml", "text/xml", "application/rss+xml",
                     "application/atom+xml"):
        raise ValueError("Unsupported media; binary documents need a separate approved extractor")
    raw = response.body.decode("utf-8", errors="replace")
    parser = PageParser()
    parser.feed(raw)
    # RSS/Atom/sitemaps, Markdown and llms.txt indexes, without XML entity expansion.
    links = parser.links if "html" in media else []
    if media in ("text/plain", "text/markdown"):
        links += re.findall(r"https://[^\s<>\"')\]`{}]+", raw)[:1000]
    if "xml" in media:
        links += re.findall(r"<(?:link|loc)>\s*([^<]+)\s*</", raw)[:1000]
    if media in ("text/plain", "text/markdown"):
        links += re.findall(r"\]\(([^\s)]+)\)", raw)[:1000]
    canonical = []
    for link in links[:2000]:
        try:
            candidate = canonical_url(urljoin(response.url, link))
            if re.search(r"\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map|zip|pdf)$", urlsplit(candidate).path, re.I):
                continue
            canonical.append(candidate)
        except ValueError:
            continue
    text = " ".join(" ".join(parser.text).split()) if "html" in media else raw
    return text, list(dict.fromkeys(canonical))


class Collector:
    def __init__(self, catalog: Catalog, interval: int = 3600, page_budget: int = 150,
                 fetcher=fetch, cycle_seconds: int = 240):
        if interval < 300 or type(page_budget) is not int or not 1 <= page_budget <= 150:
            raise ValueError("Interval must be >=300 seconds and page budget 1–150")
        if type(cycle_seconds) is not int or not 30 <= cycle_seconds <= 900 or cycle_seconds > interval:
            raise ValueError("Cycle deadline must be 30–900 seconds and no longer than the interval")
        self.catalog, self.interval, self.page_budget = catalog, interval, page_budget
        self.cycle_seconds = cycle_seconds
        self.fetcher = fetcher
        self.stop_event, self.wake = threading.Event(), threading.Event()
        self.lock = threading.Lock()
        self.pending: set[str] = set()
        self.last_requested: dict[str, float] = {}
        self.robots: dict[str, tuple[float, RobotFileParser]] = {}
        self.last_fetch: dict[str, float] = {}
        self.api_blocked_until: dict[str, float] = {}
        self.status = {"last_cycle": None, "last_error": None, "running": False}
        self.thread = threading.Thread(target=self.run, name="research-collector", daemon=True)
        self.source_cursor = 0
        self.after_collection = None
        self.triage = TriageRecovery(lambda: self.after_collection() if self.after_collection else None)

    def request(self, source_id: str) -> dict:
        if source_id not in self.catalog.sources:
            raise ValueError("Unknown source_id; use research_list_sources")
        if not self.catalog.sources[source_id].get("enabled", True):
            raise ValueError("Source collection is disabled; retained evidence is preserved")
        with self.lock:
            if time.monotonic() - self.last_requested.get(source_id, -1000) < 60:
                return {"status": "rate_limited", "retry_after_seconds": 60}
            self.last_requested[source_id] = time.monotonic()
            self.pending.add(source_id)
        self.wake.set()
        return {"status": "queued", "source_id": source_id}

    def allowed_by_robots(self, url: str) -> tuple[bool, float]:
        origin = "https://" + urlsplit(url).hostname
        cached = self.robots.get(origin)
        if cached is None or time.monotonic() - cached[0] > 3600:
            key = rate_key(urlsplit(url).hostname)
            spacing = 3 if key == "arxiv.org" else 1
            remaining = spacing - (time.monotonic() - self.last_fetch.get(key, 0))
            if remaining > 0 and self.stop_event.wait(remaining):
                raise InterruptedError("Collector stopping")
            response = self.fetcher(origin + "/robots.txt", [origin + "/robots.txt"])
            self.last_fetch[key] = time.monotonic()
            parser = RobotFileParser()
            if response.status in (404, 410):
                parser.parse([])
            elif response.status == 200:
                parser.parse(response.body.decode("utf-8", errors="replace").splitlines())
            else:
                raise ValueError("robots.txt unavailable; source deferred")
            self.robots[origin] = time.monotonic(), parser
        parser = self.robots[origin][1]
        delay = max(3 if rate_key(urlsplit(url).hostname) == "arxiv.org" else 1,
                    parser.crawl_delay(USER_AGENT) or 0)
        rate = parser.request_rate(USER_AGENT)
        if rate and rate.requests > 0:
            delay = max(delay, rate.seconds / rate.requests)
        if delay > 60:
            raise ValueError("robots crawl delay exceeds this collector's request budget")
        return parser.can_fetch(USER_AGENT, url), delay

    def collect(self, source_ids: list[str] | None = None) -> dict:
        ids = source_ids if source_ids is not None else list(self.catalog.sources)
        ids = [sid for sid in ids if self.catalog.sources[sid].get("enabled", True)]
        # Resume after the last serviced source, rather than moving only one
        # position per day when a cycle cannot reach the end of the registry.
        offset = self.source_cursor % len(ids) if ids and source_ids is None else 0
        ids = ids[offset:] + ids[:offset]
        # The configured registry includes a 12-seed source. An eight-page slice
        # cannot refresh that source fully, even with enough global capacity.
        pages = {sid: self.catalog.due_pages(
            sid, max(8, len(self.catalog.sources[sid]["seeds"]))) for sid in ids}
        planned_pages = sum(len(queue) for queue in pages.values())
        attempted, changed, failures = 0, 0, 0
        started = time.monotonic()
        while attempted < self.page_budget and not self.stop_event.is_set():
            worked = False
            for position, sid in enumerate(ids):
                if attempted >= self.page_budget or time.monotonic() - started > self.cycle_seconds:
                    break
                if not pages[sid] or self.stop_event.is_set():
                    continue
                worked = True
                page = pages[sid].pop(0)
                attempted += 1
                if source_ids is None:
                    self.source_cursor = (offset + position + 1) % len(ids)
                try:
                    source = self.catalog.sources[sid]
                    connector = source.get("connector", "web")
                    api = connector in API_CONNECTORS
                    host = rate_key(urlsplit(page["url"]).hostname)
                    if api and self.api_blocked_until.get(host, 0) > time.time():
                        raise ValueError("API rate-limit backoff active; last-good evidence retained")
                    # Documented API contracts use API limits; web crawling uses robots.txt.
                    allowed, delay = (True, 1) if api else self.allowed_by_robots(page["url"])
                    if not allowed:
                        raise PermissionError("robots.txt disallows this page")
                    remaining = delay - (time.monotonic() - self.last_fetch.get(host, 0))
                    if remaining > 0 and self.stop_event.wait(remaining):
                        break
                    headers = dict(GITHUB_HEADERS) if connector.startswith("github_") else {}
                    if page["etag"]:
                        headers["If-None-Match"] = page["etag"]
                    if page["modified"]:
                        headers["If-Modified-Since"] = page["modified"]
                    self.last_fetch[host] = time.monotonic()
                    def redirect_guard(url):
                        if api:
                            if api_connector(url) != connector or urlsplit(url).hostname != host:
                                raise ValueError("API redirect leaves its provider contract")
                            return
                        permitted, redirect_delay = self.allowed_by_robots(url)
                        if not permitted:
                            raise PermissionError("robots.txt disallows redirect destination")
                        if self.stop_event.wait(redirect_delay):
                            raise InterruptedError("Collector stopping")
                    response = self.fetcher(page["url"], source["scopes"],
                                            headers, redirect_guard=redirect_guard,
                                            max_bytes=source.get("max_response_bytes", MAX_BYTES))
                    if api:
                        if response.headers.get("x-ratelimit-remaining") == "0":
                            try:
                                reset_delay = float(response.headers.get("x-ratelimit-reset", "")) - time.time()
                            except (ValueError, TypeError, OverflowError):
                                reset_delay = 3600
                            self.api_blocked_until[host] = time.time() + retry_seconds(
                                str(reset_delay))
                        if response.status in (403, 429):
                            self.api_blocked_until[host] = max(self.api_blocked_until.get(host, 0),
                                time.time() + retry_seconds(response.headers.get("retry-after")))
                        if response.status not in (200, 304):
                            raise ValueError(f"API HTTP {response.status}")
                        media = response.headers.get("content-type", "").split(";")[0].strip().lower()
                        if response.status == 200 and media not in ("application/json", "application/vnd.github+json"):
                            raise ValueError("API response must use its documented JSON media type")
                        text, links = ("", []) if response.status == 304 else (
                            json.dumps(normalize_api(connector, response.body), ensure_ascii=False, sort_keys=True), [])
                    else:
                        text, links = ("", []) if response.status == 304 else project(response)
                    changed += self.catalog.record(page, response, text, links)
                except sqlite3.Error:
                    # Local storage is not a remote-source failure. In
                    # particular, do not issue another write to a busy catalog.
                    raise
                except Exception as error:
                    failures += 1
                    self.catalog.failure(page, error)
                    LOG.warning("Research fetch failed: source=%s kind=%s", sid, type(error).__name__)
            if not worked or time.monotonic() - started > self.cycle_seconds:
                break
        return {"attempted": attempted, "changed": changed, "failures": failures,
                "planned_pages": planned_pages,
                "unattempted_pages": sum(len(queue) for queue in pages.values()),
                "cycle_budget_reached": attempted >= self.page_budget,
                "deadline_reached": time.monotonic() - started > self.cycle_seconds}

    def run(self):
        next_cycle = 0
        storage_retry_at = None
        while not self.stop_event.is_set():
            self.wake.clear()
            with self.lock:
                requested = sorted(self.pending)
                self.pending.clear()
            periodic = time.monotonic() >= next_cycle
            storage_retry = storage_retry_at is not None and time.monotonic() >= storage_retry_at
            if periodic or requested or storage_retry:
                cycle_started = time.monotonic()
                self.status["running"] = True
                try:
                    self.status["last_result"] = self.collect(None if periodic or storage_retry else requested)
                    self.status["last_error"] = None
                    storage_retry_at = None
                    if self.after_collection is not None:
                        self.triage.schedule()
                        self.triage.run_due()
                except Exception as error:
                    self.status["last_error"] = type(error).__name__
                    storage_retry_at = (time.monotonic() + STORAGE_BUSY_RETRY_SECONDS
                                        if is_sqlite_busy(error) else None)
                    LOG.exception("Research cycle failed")
                finally:
                    self.status["last_cycle"] = now()
                    self.status["running"] = False
                if periodic:
                    # Anchor the period to the start, avoiding a growing daily
                    # drift of one complete collection duration per cycle.
                    next_cycle = cycle_started + self.interval
            if not self.stop_event.is_set():
                self.triage.run_due()
            delays = [30, max(0, next_cycle - time.monotonic()), self.triage.wait_seconds()]
            if storage_retry_at is not None:
                delays.append(max(0, storage_retry_at - time.monotonic()))
            self.wake.wait(min(delays))

    def close(self):
        self.stop_event.set()
        self.wake.set()
        if self.thread.is_alive():
            self.thread.join(timeout=25)
