# Vendor requirements before a package scan

Live-document checks were introduced in 0.6.0. The 0.7.0 evidence update separates
unverified static product advice from documented checks and adds pinned local
reference validators; see [scanner evidence contracts](scanner-evidence.md).
Deployment evidence is recorded separately under
`docs/validation/`.

Research MCP owns official-document collection and freshness. The web scanner
calls its bounded `POST /requirements/check` route for every package scan with a
supported product target. Only a runtime identifier crosses that boundary. No
package bytes, names, findings, model credentials or customer content go to the
research service or vendor. The isolated static sandbox remains offline.

| Runtime | Reviewed surface | Current review coverage |
| --- | --- | --- |
| `openai` | OpenAI plugin skills | Supporting resource layout; unspecified sizes and file/artifact types are unknown |
| `openai-mcp-import` | Legacy OpenAI MCP import profile | Earlier numeric limits were retired when current documentation no longer established them |
| `codex` | Codex skills | Current discovery and metadata guidance; product acceptance is not certified |
| `chatgpt` | ChatGPT skills/plugins | Current skills guidance, separate host acceptance and installation status |
| `claude-code` | Claude Code skills | Optional metadata and Code-specific behavior; the former listing cap is no longer asserted |
| `claude-upload` | Claude custom skill upload guide | Name and description character limits; no assumption these apply to Claude Code/API |
| `claude-api` | Claude API skills | API-specific documented requirements remain separate from Code and upload behavior |
| `claude-cowork` | Claude Cowork plugins/skills | Reviewed component scope; unverified runtime requirements stay unknown |
| `gemini` | Gemini CLI skills | Resource layout; no invented numeric caps or file/artifact allowlists |
| `copilot` | Copilot CLI plugin documentation | Product documentation freshness; unreviewed constraints remain unknown |

These are four platform families. Other existing research sources and static
scanner adapters are preserved; this feature does not add requirement profiles
for smaller vendors. Model API context windows, paid upload probes, tenant
policies and actual plugin execution are outside this documentation check.

## Evidence and drift

`research_check_requirements(runtime, refresh=True)` performs a bounded live
refresh of an existing dedicated approved source. `refresh=False` returns cached
evidence explicitly with `live_check: false`; its maximum age is one hour.
Unknown/ambiguous targets require a supported product selection. Automatic
format detection uses a target only when exactly one runtime is indicated.
The MCP tool never changes rules or takes a caller-provided URL.

`research_mcp/requirements.json` holds reviewed requirements and document
fingerprints. `research_mcp/sources.json` holds their fixed collection URLs.
Markdown documents use full response-byte SHA-256. HTML documents use the
existing collector's visible-text projection, excluding scripts/styles and
collapsing whitespace. This avoids treating changing page framework data as a
requirement change. The complete reviewed projections are below the catalog's
100,000-character text retention limit. Reports also retain raw response hashes,
snapshot IDs, source/final URLs, successful retrieval times and review dates.

A document text/hash change, failed/disabled collection, stale evidence, missing
source, concurrent check or failed requested refresh returns
`STATUS: UNKNOWN — UNVERIFIED`. The prior snapshot remains evidence; it cannot
substitute for a successful live check. Concurrent synchronous requirement
checks return unknown/busy rather than queueing unbounded fetches. The web
client has an eight-second response timeout and bounded response size; a vendor
delay can therefore produce an unknown result while bounded collection finishes.
The collector still enforces public DNS, HTTPS scope, robots, byte/time limits
and conditional requests. A valid 304 revalidates retained evidence.

When documentation changes, review the changed primary source and any linked
applicable sections; update the relevant documented values, review date and
fingerprint together; add regression coverage. Source refresh alone never
rewrites reviewed values. No automatic semantic extraction or LLM-generated
rule activation is used.

## Measured checks and unknowns

The scanner compares documented metadata limits against field lengths, without
exporting raw frontmatter. The legacy `openai-mcp-import` profile retains its
identifier, but earlier numeric limits are no longer asserted after the current
document review. Catalog page count and generated archive size
cannot be measured from a static upload and are explicitly unknown. Measured
directory inventories do not prove that a future MCP resource manifest matches.

Vendor evidence appears in the result panel and Markdown export. Passing an
individual documented check is not an overall compatibility pass. Unknown
limits mean neither unlimited nor allowed. Resource folders are not file-type
allowlists. Output artifact types, tenant policies, runtime acceptance and
security remain separate. Static scanning can finish while the report clearly
states that vendor compatibility is unverified.

Direct sandbox/CLI scans remain deterministic/offline and report vendor status
as unverified. They do not imply a live check occurred.

## Official sources refreshed December 28, 2026

Exact source URLs, response fingerprints, review scope and documented values are
recorded in `research_mcp/requirements.json`. Former constraints are not retained
merely because a source can be retrieved. Source changes still require review.

- [OpenAI plugin skills](https://developers.openai.com/plugins/build/skills)
- [OpenAI MCP server documentation](https://developers.openai.com/plugins/build/mcp-server)
- [ChatGPT and Codex skills](https://learn.chatgpt.com/docs/build-skills)
- [Claude Code skills](https://code.claude.com/docs/en/skills)
- [Claude custom skill uploads](https://support.claude.com/en/articles/12512198-how-to-create-custom-skills)
- [Gemini CLI skill authoring](https://geminicli.com/docs/cli/creating-skills/)
- [GitHub Copilot plugins](https://docs.github.com/en/copilot/concepts/customizations/plugins)
