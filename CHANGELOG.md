# Changelog

## 0.21.0 - 2026-12-29

See [release scope](docs/releases/0.21.0.md).

- Default new scan diagrams to an overview of skills, MCP servers, tools and
  supporting systems. Drill into skill and directory groups with breadcrumbs,
  bounded pages, labeled outside connections, file findings and source evidence.
- Build the hierarchy from the full analyzed component graph before the legacy
  playground's 100-component selection. Preserve static classification, source
  citations and analysis limits; runtime and approval enforcement stay unverified.
- Export each displayed group page as matching PNG and JSON, or download all
  group pages in one ZIP containing PNG/JSON pairs and an index manifest.
- Document canonical checkout path verification before treating mapped-drive
  ownership spelling differences as blockers.

## 0.20.5 - 2026-12-29

See [release scope and acceptance](docs/releases/0.20.5.md).

- Add `accepted_email_domains` to both organization-policy templates, empty by
  default. Classify accepted company addresses using complete domain counts,
  retain mixed-domain review and database citations, and preserve independent
  capability, transfer, secret and coverage requirements.

- Correct the original auditor-reference false high: standalone empty API
  signatures cannot borrow unrelated decoder/fetch mentions from their fence.
  Preserve parsed input flow, bounded adjacent assignment fallback and operative
  fetch/execute instructions; retain the protected corpus controls.
- Keep explicit write-signature notation informational while retaining actual
  skill-write calls. Parsed outbound API call syntax remains inspectable under
  a reference heading and is described as static capability evidence.
- Parse MCP declarations in inline manifests, default `.mcp.json` files and
  manifest-referenced local configuration. Inventory declared remote endpoints
  and cite physical lines/JSON pointers. Detect declarations even when their
  host/path contains no `mcp` token.
- Treat changelog endpoint mentions as references, clean Markdown delimiters,
  and preserve later operative connection requests for the same endpoint.
- Add the exact-HTTPS `mcp_server` policy selector. Accepted endpoint exceptions
  require mandatory enforcement, a rationale and a declared approver, and honor
  expiry. They cannot approve another endpoint in the same file, HTTP transport,
  or unrelated findings. Preserve technical findings and broader policy rules.
- Display connector declaration, reference and accepted organization-approval
  states explicitly. Include connector inventory and approval evidence in the
  detailed export. Malformed/configuration-budget gaps remain explicit.
- Expand the maintained real-intake contrastive catalogue to 37 cases. Package
  the new parser explicitly in the scanner image.

## 0.20.4 - 2026-12-29

See [release scope](docs/releases/0.20.4.md) and the maintained
[regex and false-positive process](docs/regex-and-false-positives.md).

- Distinguish parsed Python comments, literal pattern catalogues and diagnostic
  list appends from execution and skill-file writes. Preserve actual calls,
  runtime arguments, malformed-source fallback and physical source lines.
- Separate website path segments and readable URL slugs from local home paths
  and encoded buffers; distinguish URL parsing from network I/O.
- Require an actual chunk-reading declaration before checking that convention.
- Consume a source-owned numeric regex dictionary with documented scope,
  exclusions and paired regression cases. Preserve contact-data policy evidence.
- Remove summary claims of credential transfer based solely on key mentions,
  and deception or mandatory renaming based solely on document suffixes.
- Add an actual-scanner regression audit to correction administration. Report
  finite learner capability, stale approvals and the unconsumed statistics queue
  separately. Allow reviewed proposals to regenerate for a new scanner release.
- Route normal scan feedback to the existing headless worker's finite signal
  feed, coalesce repeated topics, and stop adding orphan statistics events.
  Retire the obsolete ZIP+4 learned override while retaining its protected tests.
- Make scheduled-worker health reflect persisted failures, stale leases and
  exhaustion. Add sanitized stage diagnostics and bounded explicit recovery
  grants without resetting attempts, approving rules or changing model access.
- Select research quotations by captured evidence ID instead of asking the
  local model to reproduce text. Preserve exact source/literal validation.
  Include correction application and research-feedback state in detailed exports.
- Preserve database field/value provenance through correction application; do
  not duplicate a rendered field label or interpret dates as phone values.
  Use the same numeric dictionary and exact typed-resource spans in database
  classification and detection. Gate revision 3 rejects introduced actionable
  observations and unrelated changes, with real SQLite paired controls.
- Preserve integrity-checked correction history across contract upgrades while
  still rejecting stale packs for new approval or delivery.

## 0.20.3 - 2026-12-28

See [release notes and validation scope](docs/releases/0.20.3.md).

- Retry transient catalog writer contention with bounded transaction replay;
  preserve rollback, retained evidence and explicit storage failures.
- Keep local database failures separate from remote source-fetch failures.
  Recover collection after transient writer contention without waiting for the
  next daily collection, while retaining an unhealthy status until recovery.
- Retain the scanner accuracy, policy evidence and detailed-report improvements
  introduced in 0.20.2. Production acceptance includes concurrent collection
  and scan-policy traffic, not startup health alone.

## 0.20.2 - 2026-12-28

See [release notes and validation scope](docs/releases/0.20.2.md).

- Stop interpreting ZIP+4 postal codes, typed Confluence resource IDs and
  parser-verified PowerPoint structural IDs as phone/SSN data. Preserve genuine
  contact candidates and reject forged Office provenance in uploaded text.
- Distinguish quoted security examples and threat-model questions from active
  disclosure instructions, including instructions that activate quoted text.
- Inspect literal Python package-manager invocations separately from dependency
  setup notes in docstrings; retain informational evidence for documented setup.
- Preserve connector-policy input beyond 4,000 characters instead of silently
  omitting late connector references from organization-policy evaluation.
- Schedule packaged databases independently of unrelated file-processing time,
  inspect smaller members first and fairly allocate the existing cumulative
  database limits. Require engine evidence before treating FTS tables as shadows.
- Inspect extension API literals across all source files within a measured
  aggregate character budget, including text beyond the former per-file prefix.
- Inventory package relationships across the admitted file envelope, inspect
  larger bounded source projections and deduplicate edges before applying the
  local-edge budget. Report measured graph limits and retain unresolved syntax.
- Include every file's inspection record and complete package decision evidence
  in detailed Markdown reports, and remove unconditional inspection-completion
  claims from component-discovery observations.

## 0.20.1 - 2026-12-28

- Repair production research database contention with an explicit WAL opt-in for
  its local named volume. Preserve the existing DELETE default for other callers,
  the per-connection 256 MiB database cap, stored evidence and SQLite durability.
- Close catalog connections when setup fails, and test concurrent readers,
  failure recording, retained data and per-connection limits.
- Build the research runtime against checksum-pinned official SQLite 3.55.0,
  which includes the upstream WAL-reset correction; keep build tools out of the
  final image and verify the library actually loaded by Python.
- Fence rollback inside the deployment lock: stop catalog users and checkpoint
  WAL back to DELETE with the patched runtime before an older image can start.
  A failed conversion blocks rollback and preserves the catalog for recovery.

## 0.20.0 - 2026-12-28

- Refresh sourced vendor profiles and portable plugin assessment for Agent
  Plugins 1.1 while retaining version 1.0 support and separate host compatibility.
- Assess supplied MCP Apps permissions, OpenAI extension declarations, captured
  remote skills and artifact surfaces offline; distinguish declarations,
  integrity evidence, authorization and unverified runtime enforcement.
- Extend organization policy checks for extension access and missing mandatory
  evidence without converting unknown observations into allowances.
- Add source-cited standards evidence review, report views and Markdown/JSON
  export coverage; refresh MITRE ATLAS and explicitly retain draft/beta status.
- Retire vendor constraints no longer supported by the reviewed current sources.
- Export measured file inventories as CycloneDX 1.7 with explicit coverage and
  omission properties, and bind pinned schema bytes into the engine fingerprint.
- Synchronize research/scanner approval versions. Existing correction approvals
  require requalification against the new engine fingerprint; baseline scanning
  remains available while approvals are stale or unavailable.


## 0.19.4 - 2026-11-27

- Explain Claude Code plugin anatomy in scan reports and exports: component
  ownership, declared triggers, custom paths, inactive defaults and server
  replacement. Identify manifest-less layout candidates without claiming load
  success or compatibility with other hosts.
- Inspect resolved custom component configurations and assess declared
  instructions actively, including reference-folder sources. Keep display limits
  separate from instruction analysis and disclose incomplete discovery.

## 0.19.3 - 2026-11-25

- Validate organization policies with the server before package upload; show
  errors in the editor and reject invalid direct API scans before analysis.
- Add supported requirement buttons and a script-presence policy condition that
  covers uninvoked script files and observed embedded scripts, including nested
  archives. Preserve technical findings and report separate organization blocks.
- Correct template editing guidance and remove the fictional verification claim.
  Replace unrelated fuzzy finding suggestions with reviewed correction guidance.

## 0.19.2 - 2026-11-25

- Apply archive file limits per skill instead of rejecting multi-skill plugins
  above 200 combined files. Give shared package files their own allowance while
  retaining separate overall expansion budgets. Explain per-skill file-count
  rejections in web scan diagnostics.

## 0.19.1

- Accept successful bounded Python analysis states during rebuild verification and identify incomplete database coverage with file and row counts.

- Wake retained-evidence research triage at its own due time, retry failures with bounded backoff, and expose unresolved live or persisted failures in health and research status.

- Show package-operation stages and elapsed time, preserve review edits on failure or stopped waiting, and allow ready-download retries.
- Read bounded Office XML text, attributes and embedded workbooks without silent text clipping; report measured scope, shared limits and parser failures.
- Keep incomplete raw inspection blocked while preserving optional refinement limits as explicitly acknowledged download limitations.

## [0.19.0] - 2026-11-10

- Add explicit review, hash-bound text edits and binary removal for single-skill archives; preserve the original upload.
- Rebuild deterministic .skill or .zip packages with cited Claude, OpenAI/Codex, Gemini CLI and Agent Skills validation profiles.
- Gate downloads on final archive/member hashes and static rescan coverage; require acknowledgement of remaining findings and limited binary inspection.
- Keep uploaded content outside every LLM, with local reviewed remediation templates and expiring browser-capability-scoped artifacts.
- Raise the isolated scanner memory cap to 512 MiB after a measured 256 MiB container OOM; preserve single-flight scan admission.
- Document editing, preview, archive, signature and unverified native-installation limits in docs/package-editor.md.

## [0.18.1] - 2026-11-09

- Preserve request-validated informational corrections through final instruction-policy evaluation.
- Gate every proposed rule against complete scan reports, including final governance and native database evidence; reject a broken feature even when other corrections succeed.

## [0.18.0] - 2026-11-09

- Connect trusted, synthetic reviewed false positives to offline local-model correction proposals.
- Gate bounded deterministic corrections against protected examples, bind local approval to actual scanner evidence, and deliver approved packs from Research MCP to subsequent static scans.
- Keep customer content out of model inputs and preserve the worker/MCP one-way boundary; public clients cannot approve or invoke corrections.
- Make activation auditable and reversible; absent, stale or unavailable packs restore baseline scanning.

## 0.17.0 - 2026-11-09

- Run isolated local-model public research daily at 02:00 America/Chicago, with durable scheduling and a one-way, read-only inbox into Research MCP.
- Admit only finite scanner-owned technical categories to model input; exclude all scan-derived prose, PII/PHI/PCI values, paths, identifiers and customer/session data by construction.
- Add trusted review and offline export of approved public research examples; MCP users cannot prompt the model, control research tools, change schedules or start training.

- Limit complete map/report export filenames to 80 safe ASCII characters, preserving extensions and a stable identifier for truncated names. Exported titles and contents are unchanged.

- Record unexpected scan failures and service outages in a separate, deduplicated operational issue list with counts, request IDs and trusted local review. Invalid uploads and busy responses are not automatically filed as bugs.

- Move local model inference out of public package scans into optional background Research MCP proposal generation.
- Capture bounded scanner-owned rule counts and coverage without retaining uploaded text, paths, policy or credentials.
- Persist deduplicated feedback and source-anchored, unverified review proposals with retry and capacity limits; preserve deterministic scan decisions. This does not retrain model weights or activate rules.

## 0.16.1 - 2026-11-08

- Add a separate organization-policy-applied report showing company exceptions, approval requirements, full stops, residual findings and coverage limits while preserving the scanner verdict and evidence.
- Identify supplied policies as unverified declarations, retain their exact hash, and explain expired or incomplete exceptions instead of silently accepting them.

## 0.16.0 - 2026-11-07

- Analyze SQLite assets with complete budgeted row reads, schema and BLOB inspection, explicit unread coverage, and table/column/row citations. Mask business contacts and secrets; report contact directories separately from sensitive personal data (#78).
- Add an architecture overview grouped by areas, shared services, data stores and external systems; improve file kinds and reference resolution (#79, #80).
- Add a grouped What to fix summary and optional organization AI policy with explicit validation and evidence-input status (#81, #82).
- Improve per-file results, finding labels, report exports and documented scanner coverage; add synthetic enterprise-package acceptance tests (#83).
- Share one database deadline across each package and align API, reverse-proxy and browser timeouts; report unsupported SQLite builds as opaque instead of failing the scan.

## 0.15.6 - 2026-11-07

- Detect hardcoded secrets in scanned packages (`hardcoded_secret`). Before this
  release Injecticide had no such detector: credential text was only masked in
  reports, and `docs/scanner-evidence.md` wrongly implied a detector existed.
  Known vendor formats (PEM private keys, AWS, GitHub, Slack, Stripe, Google,
  Anthropic, OpenAI, Azure Storage keys, connection strings with passwords)
  block; JWTs and credential-named high-entropy assignments require review.
  Placeholders and documented example values are skipped. Secrets in reference
  documents are not downgraded. Values are always masked.
- Mask every recognized secret wherever any finding quotes it, including each
  line of a private-key body. Previously a raw-line sample could keep up to 16
  characters at each end of a key.
- Add a planted-secret regression (every supported format must be reported and
  no fragment may appear in the report) and a test that every module imported
  by the sandbox is copied into its image.

## 0.15.5 - 2026-11-07

- Make the skill process map readable in the playground. Package files take
  priority: the entry skill first, then the most-connected files and files
  with findings. At most ten unresolved names and ten capabilities or named
  origins are kept, so passing prose mentions cannot crowd out the files.
  Documented steps are listed inside their file instead of drawn as boxes.
  Boxes are grouped in columns by folder, labels are paths relative to the
  skill with markdown marks removed, and the name states how many components
  and links are shown. Map IDs reuse the evidence view's IDs, so playground
  citations stay attached. The scan page's evidence view is unchanged.
- Name the offending fields when the portable frontmatter allowlist check
  fails (for example "Found: read_pattern, size_note.").
  The improvement plan now tells you to move those named fields, instead of
  the generic "such as version" example that could point at a compliant field.

## 0.15.4 - 2026-11-07

- Show the "Needs review" count in the scan summary and the downloaded report.
  Review findings that were neither security risks nor sensitive data were
  counted but never displayed, so a report could read "Security risks: 0"
  while dozens of findings still needed review.
- Stop reporting packaged files as missing. A reference to `tool.py` that is
  packaged as `tool.py.md` is recorded as `document_suffix_variant`, and a bare
  file name that matches exactly one file in the same skill is recorded as
  `name_only_match`. Both keep their candidate paths and stay distinct from
  resolved references. The process map links them to the packaged file.
- Merge duplicate process-map relationships, drop self-references, and name a
  truncated map as partial (with the omitted counts) when it is added to the
  playground, so a downloaded map no longer looks complete.
- Fix "Testing & scanning" not working from a skill process map opened in the
  playground, and make "Overview" there go to the overview page.

## 0.15.3 - 2026-11-07

- Fix skill scans failing with a server error when a file or a fenced code
  block contains malformed Python, such as an unterminated triple-quoted string
  or inconsistent indentation. The tokenizer error was raised while iterating,
  outside the existing guard. Malformed Python is now scanned as raw text, so
  nothing is skipped and the scan completes.

## 0.15.2 - 2026-11-07

- Add `assessment.py`, typed result-row and coverage helpers for the
  stress-tester result contract v2. Rows are `assessed`, `failed`, `timed_out`,
  `cancelled` or `not_run`, with closed reasons. Coverage enforces its final
  invariants and reports `complete` only when every planned row was assessed.
  Duplicate row IDs and malformed inputs are rejected. Keyword signals are never
  reported as verified findings, and no row is labelled safe. Not yet wired into
  the web API or reports, so behavior is unchanged.
- Append the 2026-11-06 automatic Obsession reference-index evidence update
  (fetch-verified source changes; semantic verification not established).

## 0.15.1 - 2026-11-05

- Size the daily research collection for the current 52-source, 88-URL registry:
  at most 100 pages and a configurable, bounded ten-minute cycle. Include each
  source's configured seed count, rotate past serviced sources on truncated
  cycles, report deferred pages, and avoid drifting the daily start time.
- Re-check a newly created automatic Obsession PR after CI within the same
  scheduled job, for at most ten minutes. Revalidate fresh evidence, exact head,
  trusted CI, current base and the existing no-bypass ruleset before merging.
  Stale proposals stay review-only; deployment remains independently gated.
- Retain bounded stale/ineligible reasons in host delivery outcomes.
- Reject invalid CI wait windows before delivery, receipt a published PR before
  waiting, and preserve its URL, revision and prior state if follow-up fails.
  Keep receipt-write failures distinct from publication or follow-up failures.
- Capture deploy-test events through stdout instead of reopening a shared-drive
  trace file for each event; retain exact event-order and failure-exit checks.
- Align packaged scanner reports and the optional scanner MCP identity with the
  application release; verify an actual scan reports the project version.

## 0.15.0 - 2026-10-29

- Separate retained speech-act, confidence and target evidence from governance
  policy, with adapter-supplied source channels and inspectable per-observation
  responses. Uploaded source/channel claims grant no authority.
- Keep illustrative/quoted/fenced/decoded candidates scanned and flagged; treat
  activated examples and spoofed-authority commands as operative requests.
- Add source-channel minimal pairs, adversarial framing and separately reported
  benign-discussion false positives and operative-attack detections, including
  source-pinned project documentation regression inputs.

- Classify disclosure requests separately from grammatical status descriptions,
  defensive risk statements and documented attack patterns. Preserve operative
  requests in mixed content and passive forms without trusting document labels.
- Separate declared tool execution from evidence of a tool-boundary escape;
  retain sandbox and approval requirements for execution capabilities.
- Bind blocking recommendations to source finding references and align the
  capability summary with the contextual governance decision.
- Parse folded YAML purposes, distinguish reading declarations from EOF claims,
  report bounded SQLite row samples/totals and partial source extraction, and
  include linked documents' explicit workflow steps with source locations.
- Add paired independent contextual acceptance cases and report regression checks.

## 0.14.1 - 2026-10-29

- Include the literal-signature module in the isolated scanner image.
- Execute an actual built-image import and static-scan smoke test in CI.
- Explicitly propagate deployment command failures and require all application
  services healthy, with a validated last-healthy rollback revision.

## 0.14.0 - 2026-10-29

- Add Obsession MCP daily background triage with durable source evidence,
  restart-safe cursors, leases, decisions and audit records, separate from scans.
- Gate official reference changes and locally approved literal recipes; keep
  initial baselines, community submissions and unsupported new code in review.
- Add trusted host delivery through fixed JSON catalogs, paired regression tests,
  scoped PRs, pinned exact-revision Azure CI and strict branch protection.
- Add daily Pi-agent delivery and independently requalified automatic deployment
  while retaining human production acceptance for broader changes.
- Monitor OWASP skill issues/comments and the requested standards/intelligence
  sources with explicit access, projection and applicability limits.
- Document the source assessment and Injecticide architecture. No paid research
  provider or arbitrary Internet code execution is activated.

## 0.13.0 - 2026-10-29

- Distinguish chunk-reading declarations from explicit whole-file EOF claims;
  declarations remain informational without certifying complete inspection.
- Calibrate protective credential language separately from disclosure instructions,
  retaining independent review of mixed clauses and actual sensitive data.
- Focus selected skill-map connections in both the scan and playground views,
  with dimming, optional connection filtering, clearing and keyboard support.
- Explain source resolution separately from runtime, trust and sensitivity
  uncertainty; preserve complete relationships and citations in exports.
- Record primary-source scanner research and a frozen comparison protocol;
  these changes do not establish comparative detection leadership.

## 0.12.0 - 2026-10-28

- Capture the complete nine-page Agent Skills documentation site, its direct
  reference links and pinned validator/evaluation supplements. Expose captured
  evidence through read-only research MCP search and paginated document tools.
- Monitor every published Agent Skills documentation page as an explicit seed;
  retain source URLs, retrieval timestamps, content hashes and unavailable links.
- Enforce the linked reference validator's portable frontmatter field allowlist.
  Reject top-level skill version declarations and non-string metadata.version in
  every runtime profile, without inventing a required version or SemVer pattern.
- Represent the full specification and authoring/client/script/evaluation guidance
  in the assessment matrix. Preserve unimplemented and runtime-only assessments
  explicitly; captured documents never automatically activate scanner rules.

## 0.11.0 - 2026-10-28

- Trace credential origins through bounded package-local Python calls and
  returns, with source/call/sink witnesses and explicit unresolved boundaries.
  Refine legacy findings only at completely modeled matching sites.
- Add a token-usage guide with measured text sizes and clearly labeled rough
  loading scenarios; actual model/runtime usage remains unassessed.
- Organize scan reports into Overview, Security, Structure & process, Standards,
  Token usage and Evidence & coverage; preserve full evidence in exports.
- Add provenance-bound external evaluation tooling with fixed decision profiles,
  explicit abstentions and frozen-input comparison requirements.
- Export a source-linked improvement plan separating mandatory format fixes,
  contextual security review, advisory improvements and unassessed questions.
- Credit Elena in the app as the team's peer-voted contributor spotlight.

## 0.10.0 - 2026-10-28

- Report source-pinned Agent Skills conformance as individual mandatory checks,
  separate from vendor compatibility, authoring guidance, security and runtime
  evaluation. Unassessed requirements and inspection limits remain explicit.
- Correct portable compatibility-field validation and separate extension fields
  from baseline conformance; parser resource limits do not imply invalid syntax.
- Recognize bounded documented script-launcher forms and inventory PEP 723 inline
  dependencies without executing commands, installing packages or fetching code.
- Preserve standards evidence in the UI and Markdown exports. Add a reviewed
  requirements matrix, paired regressions and explicit source-drift comparison
  tooling; source changes never activate detector rules automatically.

## 0.9.1 - 2026-10-28

- Name playground map, test-plan and diagram-prompt downloads after the current
  System name, including renamed maps, with bounded filesystem-safe filenames.
- Export the complete current playground map directly as PNG, including its
  title and static-evidence caveat, using bounded local browser rendering.

## 0.9.0 - 2026-10-28

- Generate bounded, source-linked skill process diagrams from static scan
  evidence, including explicit documented steps, references, capabilities and
  unresolved relationships. Export JSON and Mermaid without executing uploads
  or contacting an external diagram or model service.
- Add an explicit **Add process diagram to playground** action that opens a
  new separate map, preserving existing playground work and scan evidence.
- Keep personal-contact and labeled account-identifier observations under
  review regardless of reference-directory classification. Distinguish
  role-address syntax without claiming public availability or approval.
- Separate empty API-name mentions in prose from executable call
  syntax and retain physical source lines in paragraph and embedded evidence.
- Describe browser scripts in HTML as capabilities and avoid claiming a
  filename-upload-policy bypass without evidence of the applicable policy.
- Align scanner/MCP release metadata with the application version.

## 0.8.0 - 2026-10-27

- Inspect PNG chunk structure, CRCs and bounded text metadata, plus standalone
  TrueType/OpenType table bounds, overlaps, checksums and name metadata. Scan
  extracted metadata with normal security detectors and preserve structural
  findings separately from unperformed visual/font-program/malware analysis.
- Expand nested ZIP/skill archives under shared file, byte and depth budgets;
  preserve container provenance and explicit rejected/unsupported members.
- Follow declared package relationships, resource links, dependencies and
  source-backed capability chains without claiming observed execution.
- Analyze bounded Python credential-source-to-network-payload flows, including
  recognized Python stored in documents and fenced snippets, with source lines.
- Inspect bounded base64 UTF-8 projections without executing decoded content;
  retain encoding/hash/line provenance and redact decoded credential evidence.
- Preserve review observations for clearly labeled educational examples while
  retaining active and multiline fenced instruction detection.
- Prevent audit/reference file labels from downgrading unrelated active
  instruction findings; keep contextual matching within adjacent paragraphs
  and report bare filename references and case mismatches explicitly.
- Provide an offline scan CLI and optional local stdio scanner MCP tools using
  the same engine as the web scanner, with no model or paid-service dependency.
- Add independently authored package regression scenarios, measured detection,
  review burden, coverage and timing; prepare hash-bound external-provider
  comparisons without claiming unperformed model runs or market accuracy.

## 0.7.0 - 2026-10-27

- Report file/detector inspection limits separately from creator chunk-reading
  conventions and verified EOF markers. Retain incomplete coverage and unrelated
  security signals even when a creator mitigation is valid.
- Separate explicit portable-format checks from unverified product compatibility
  advice. Preserve structural parsing errors and fresh documented vendor checks.
- Run pinned, integrity-checked official skill-creator reference validators
  locally as format-only evidence; unavailable validators do not receive a pass.
- Preserve contact-presence observations without treating an email address alone
  as proof of regulated data handling or exfiltration.
- Add local authored evaluation fixtures and hash-bound audit report comparison;
  report coverage and review burden without claiming general market accuracy.
- Present independent evidence states and retain uploads after failed requests
  for explicit retry. Add scan request IDs and failure stages without payload logs.
- Redact credential-bearing evidence after detection while retaining original
  artifact hashes, rule identities and policy outcomes.

- Expand research collection to official skill-validator sources, current MITRE
  ATLAS data, CoSAI MCP guidance and explicit NIST/OWASP/MCP security documents.
  Record source authority and research-only applicability; collecting validators
  does not execute them or activate their checks in package scans.
- Retry alternate pinned public DNS addresses within the existing connection
  budget when a source address is unreachable, preserving full-answer public-IP
  validation, TLS hostname verification and fail-closed certificate errors.

## 0.6.0 - 2026-10-26

- Add per-scan live vendor documentation verification through Research MCP for
  OpenAI plugin skills, Claude Code, Claude skill uploads, Gemini CLI and Copilot
  CLI. Sources, reviewed fingerprints, retrieval times and individual documented
  requirements accompany reports. Vendor changes require review, not automatic
  scanner rule activation. No packages or credentials are sent to vendors.
- Compare documented Claude upload metadata limits separately from portable
  format checks. Missing size, asset-type and output-artifact constraints remain
  explicitly unknown; documented resource folders are not file allowlists.
- Preserve offline static scans with an explicit unverified vendor status.
  Production promotion requires human acceptance.

## 0.5.1 - 2026-10-21

- Give package scans and prompt tests a shared main results workspace, with
  matching controls and retained output when switching views.
- Move package findings, filters and report exports out of the controls sidebar;
  wrap report controls and retain the stacked layout on smaller screens.
- Bring results into view when starting a scan or prompt test, while preserving
  bounded report rendering, cancellation and stale-response protection.

## 0.5.0 - 2026-10-21

- Add public, read-only GitHub advisory, MCP Registry and Crossref research
  adapters with explicit provider query contracts and bounded first-page coverage.
  Existing GitHub release collection remains available. No API credentials or
  paid access are introduced; future credentials require Azure Key Vault.
- Limit shipped documentation/feed collection to explicit approved seeds;
  stop extracting script fragments and static assets as research links.
- Allow bounded per-source response sizes, preserving global byte/time limits,
  strict JSON media/schema checks, source scope and provider retry delays.
- Preserve retired source evidence on disk while excluding it from active
  collection and ordinary research queries.
- Distinguish source freshness, failed/pending collection and saved web-feed
  availability; expose per-source status without fetched prose or diagnostics.
- Full API synchronization, OSV, new arXiv queries, authenticated runtime access
  and Cloudflare bot registration remain future work.

## 0.4.1 - 2026-10-20

- Export a self-contained Markdown prompt for AI diagram assistants, containing
  the current architecture, directed relationships, DAF-TECH branding and optional
  bounded test-plan annotations. No AI service or mapped endpoint is contacted.

## 0.4.0 - 2026-10-20

- Add the DAF-TECH AI architecture playground with movable, keyboard-accessible
  components spanning models, agents, gateways, edge controls, MCP, tools and data.
- Support directed connections, trust/data/control properties, undo/redo, local
  saving and versioned JSON import/export without executing mapped services.
- Generate bounded deterministic test plans with exact component/connection
  references, map hashes, evidence requirements and distinct OWASP source families.
- Keep control declarations unverified and all suggestions explicitly not run;
  retain the built-in scenario explorer as a separate route.


## 0.3.3 - 2026-10-20

- Share the DAF-TECH header, sphere, signature, navigation and footer across the
  overview, testing/scanning and architecture pages; fix the broken console logo.
- Apply consistent teal surfaces and readable controls to workspaces and reports,
  with responsive layouts and a clear route to static package scanning.
- Replace repeated architecture edge endpoints with an ordered component path,
  preserving actual loops and discontinuities; clarify modeled analysis limits.
- Add useful console start guidance and clear stale overview anchors on navigation.

## 0.3.2 - 2026-10-20

- Keep JSON context within individual values; retain declared evaluation inputs
  as reviewable evidence rather than treating test prompts as executed actions.
- Distinguish automatically offered workflow steps from automatic execution, and
  bind secret-disclosure verbs to credential targets instead of earlier topics.
- Require skill-write evidence for self-modification; timing phrases and a skill
  directory mention alone no longer qualify.
- Keep reference contact data in the same Sensitive Data category as other files;
  remove the unsupported internal-contact inference based on path/domain alone.
- Preserve side-effect approval, sandbox and partial-coverage controls.

## 0.3.1 - 2026-10-20

- Apply the Better CaptionKeep v6 DAF-TECH sphere and teal visual identity, with
  the Injecticide signature "Another DAF-TECH Product".

- Update the front page to describe prompt testing, package scanning, modeled
  architecture analysis and research collection without unsupported hardening
  or compliance claims; show the actual package release in the version badge.
- Publish an attributed, bounded research news feed from collected vendor releases
  and observed changes to official guidance, with collector health and freshness.
- Connect the web app to the research service through a read-only projection,
  with bounded requests, cached last-good data and explicit unavailable states.

## 0.3.0 - 2026-10-20

- Add an independent research MCP container with recurring, bounded discovery
  of approved OWASP/NIST and vendor skill, plugin and project documentation.
- Persist source fingerprints, retained snapshots, change cursors, freshness
  and failed-fetch state; expose queries and queued source refresh through MCP.
- Collect public GitHub release API data for agent runtimes and security tools;
  expose structured release records with API rate-limit backoff and provenance.
- Restrict collection to configured public HTTPS scopes, respect robots.txt,
  and keep research data separate from production scanner rules and credentials.
- Research ingestion does not activate detectors or certify compliance.

## 0.2.1 - 2026-10-19

- Allow SQLite archive members up to 32 MiB in any package directory, identified
  by their SQLite header. Keep ordinary files at 5 MiB and raise the total
  decompressed package budget to 64 MiB; database text sampling stays bounded.
- Limit SQLite text fields to 4,096 characters inside SQL before loading rows
  into Python, preserving the existing table, row and output budgets.
- Rotate Injecticide container logs at 10 MiB, retaining three files per container.

## 0.2.0 - 2026-10-19

### Skill and plugin threat analysis

- Added shared skill/plugin/runtime adapters, pinned portable schemas, component and execution-reference analysis, and code stored as Markdown detection.
- Added per-file coverage, fingerprints, partial-scan readiness, governance evidence, optional locally configured OMS verification, and explicit runtime evaluation gaps.
- Added source/version freshness reporting and controlled candidate update validation; no research changes activate themselves.
- Unified the web fallback and sandbox scanner and bounded upload, parsing, scan concurrency and report rendering.
- Added source-attributed benign package fixtures and cross-format, evidence, API and browser regression checks.
- Enabled production host memory control and made deployment fail before stopping the stack when Docker cannot enforce memory limits.


- Raised the skill-bundle upload ceiling from 10 MiB to 32 MiB while retaining
  the 25 MiB unpacked-archive, per-file, and file-count safety limits.
- Added browser-side size validation and a regression test for skill bundles
  that legitimately exceed the former upload ceiling.
- Aligned the Nginx request-body ceiling with the 32 MiB skill-file limit,
  including room for multipart form overhead.

## 0.1.1 - 2026-09-26

- Added Azure Pipelines validation and approval-gated Raspberry Pi deployment.
- Added a restricted, root-owned deployment wrapper with commit validation,
  health checks, persistent report storage, and automatic rollback.
- Added container health checks and immutable per-commit image tags.
- Declared Starlette's `httpx2` test-client dependency for reproducible CI.
- Made Pi deployments stop the existing stack and rebuild Injecticide images
  without cache while leaving unrelated Docker workloads untouched.

## 0.1.0 - 2026-04-22

- Added a separate Architecture Analysis surface for modeled MCP and agent workflow trust-boundary review.
- Added architecture profile loading, deterministic scenario traces, and path-based findings for grouped tool execution.
- Added API endpoints for architecture profile discovery and scenario analysis.
