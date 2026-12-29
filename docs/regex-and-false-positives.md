# Regex, false positives and correction learning

Regex is a first-class candidate detector. The scanner's rules are source-owned,
reviewed and versioned. Uploaded files and organization policies cannot supply
executable regex programs or declare their own exemption.

`skill_sandbox/rules/violations.json` holds the general lexical rules.
`skill_sandbox/rules/numeric_patterns.json` is consumed by `sensitive_data.py`
for email, North American telephone, SSN, labeled birth-date, labeled medical
record and labeled account-identifier candidates. Every numeric entry records
its pattern, flags, purpose, validation scope, known exclusions and sources.
Metadata describes the implementation; it does not implement extra exclusions.
Database column profiling uses these same phone and SSN patterns rather than a
second permissive digit matcher. Complete value checks preserve supported phone
formatting and bounded extensions, reject date-shaped values, and apply typed
resource exclusions only to exact numeric spans. A formatted contact or adjacent
SSN remains inspected even when its column has a resource-like name.

The process is:

1. Match a bounded candidate with the appropriate regex.
2. Apply the detector's structural and format checks. Preserve exact source
   spans so an Office resource ID or typed page ID cannot exempt adjacent data.
3. Classify the context and preserve the evidence. For code, distinguish a real
   call from a parsed comment or literal pattern dictionary. Parsing failure
   retains conservative review rather than asserting safety.
4. Apply organization policy to the resulting findings. A shape match does not
   establish a person's identity, assignment of a number, consent or legality.
5. Review each reported mistake against source. Add a synthetic regression and
   a paired positive control, correct the rule, run the actual scanner, and
   release the verified change. Do not add whole-directory exemptions.

SSN group exclusions follow [SSA's invalid-number guidance](https://secure.ssa.gov/apps10/poms.nsf/lnx/0110201035)
and [randomization FAQ](https://www.ssa.gov/employer/randomizationfaqs.html).
North American phone format follows [NANPA's description](https://nanpa.com/about).
These sources establish format constraints, not whether a particular candidate
was issued or belongs to a person. Birth-date matching currently establishes a
labeled date shape, not full calendar validation. Medical-record syntax varies
by institution. The dictionary states these limits explicitly.

## The maintained regression catalogue

`skill_sandbox/rules/false_positive_cases.json` contains source-owned synthetic
cases, their expected detector outcome, rationale and protected positive
controls. It covers number/resource confusion as well as code/comment, local
path/URL, decoding/URL, network/parser and reading-marker distinctions. It is a
test oracle; it does not suppress matching uploads. Regex exceptions remain
narrow and context-sensitive in the detector implementation.

Run `python -m skill_sandbox.correction_gate --audit` through the repository's
required working-area launcher during development. It exercises real upload
intake with learned packs disabled, binds its receipt to the engine and
catalogue hashes, and exits unsuccessfully if any expected outcome fails.
Every case group must include a protected actionable control. CI discovers the
same audit through pytest. A green baseline means those cases pass; it does not
mean all possible false positives or attacks have been eliminated.

## What the learning Docker service does

The headless `research-agent` collects public research and processes trusted
reviewed correction-case IDs. The correction learner can propose only the finite
features declared in `correction_rules.py`; it does not train model weights or
invent and activate new detector code. New syntax or number classes require an
engine change and paired regression cases. Ordinary scan counts are observations,
not verified true/false-positive labels.

The supported correction path is reviewed source-owned case ID → local-model
proposal → research inbox → actual sandbox gate → trusted local approval →
per-scan envelope validation → applied-rule evidence. The gate requires a real
false-positive reduction and preservation of protected outcomes. A feature
already fixed in the base engine cannot earn an improvement count or justify a
redundant learned override. Remove obsolete features from a proposed replacement
and gate the remaining pack; never weaken that requirement.
Gate revision 3 additionally rejects new actionable observations or changed
unrelated evidence. Source-owned real SQLite controls cover resource identifiers,
dates and mixed contact/instruction values. The correction path removes exactly
one renderer-owned field prefix before restoring typed context; it does not
strip repeated prefixes or arbitrary cell contents. The approval service rejects
old receipts and nonzero introduced/unrelated outcome counters.
When one source-owned negative case intentionally contains two independently
reviewed features, it must declare the additional feature explicitly. Only a
matching rule actually applied in that case can change its target finding.
Every rule still needs its own measured improvement and protected controls.
The reviewed-case registry marks ZIP+4 as fixed in the base engine since 0.20.2;
the learner stops requesting that override while the native gate retains all of
its SSN contrastive controls.
Typed database page/space IDs are handled by the base engine in 0.20.4.
Separate Markdown reference cases can still qualify the reviewed page-ID
correction. The gate counts an improvement only where a base-engine finding
actually changes; a fixed database case cannot earn improvement credit.

On the Docker host, `python tools/corrections_admin.py audit` reads the actual
scanner catalogue outcomes, learner state and correction approval. It performs
no model inference and activates nothing. Exit zero means the maintained base
cases pass and approval is not stale; exit one identifies an engine change or
correction revalidation requirement. `approval.effective_state` distinguishes a
current exact-engine approval from a stale one. Disabled corrections mean the
baseline is used, not that a learned pack was applied.

The legacy `/feedback/scan` statistics queue has no inference consumer in the
MCP process. Normal scans now use the scheduled headless worker's finite signal
feed directly, instead of also adding an orphan statistics event. Repeated topic
sets coalesce into at most 128 files; existing evidence remains retained. Every
file in the bounded scan result contributes to topic selection. No source text,
policy, file path or contact value is copied. The audit reports retained legacy
statistics separately; queued statistics must not be
described as reviewed learning or completed corrections. Keep the MCP inference
boundary intact. Never enable a second worker or send private package/policy
text to a model to conceal this gap.

After each release, read back the approved pack's scanner version and source
hash. A stale pack is unusable. Revalidate a useful replacement through the
current actual-scanner gate; retire obsolete corrections and preserve their
history. The learner's proposal job key includes the target scanner release so
an old proposal does not indefinitely suppress a new reviewed proposal.
Learner job counts are explicitly labeled as historical across retained releases.

## Scheduled worker health and recovery

Docker health now reads the scheduled worker's committed job state. Merely
finding its database is insufficient. Exhausted retries, an expired running
lease and a missed scheduled job remain unhealthy. Status reads are bounded,
read-only and perform no inference. A live lease describes work in progress;
release acceptance still requires a completed job for the deployed revision.

The worker records finite failure stages and diagnostic codes, never raw model
output, source text or exception messages. The local operator can grant a
bounded retry with `python -m research_mcp.research_worker --retry-day YYYY-MM-DD
--expected-attempts N --retry-reason operator_retry` inside the worker container.
The command grants work; it does not perform inference or approve corrections.
It rejects active/completed jobs and stale attempt counts, never resets the
attempt counter, retains recovery evidence and permits at most two explicit
grants per scheduled day. Before 02:00 Chicago, recovery may process an explicitly
granted retry for the previous scheduled day without starting a new daily job.

`--status` prints the sanitized state without starting work. `--healthcheck`
prints that state and exits unsuccessfully when unhealthy. The administration
audit checks this public-research worker separately from correction proposals,
current approval and base-scanner regressions. A failed public job is not proof
that corrections failed, and a successful public job is not proof a correction
was activated.

The default local-model research review selects from finite evidence IDs built
from captured public excerpts. The worker reconstructs the source/quote pair and
still validates literal membership. Free model-generated quotations cannot
become source evidence. Detailed scan exports include correction application,
research-feedback and finite-signal delivery state; activity alone is not proof
that an override affected a finding.
## Context and endpoint controls added in 0.20.5

The maintained catalogue now includes paired cases for empty Markdown API
signatures beside decoder examples, real decoder-to-execution input flow,
explicit skill-write signature notation, actual writes, changelog endpoint
references and typed remote MCP declarations. Parsed outbound call syntax is
kept distinct from a literal detector dictionary and described as static
capability evidence, not observed runtime execution.

Endpoint recognition parses supported MCP configuration and manifest defaults,
inline declarations and local references. It does not infer a connection from
the presence of a URL alone. The original physical line or JSON pointer is
retained; Markdown closing punctuation is excluded from the URL. A later
connection instruction cannot be hidden by an earlier reference to that URL.

Organization approval uses the exact `mcp_server` policy selector documented in
[the policy guide](org-policy.md). It is not an uploaded regex exemption or a
global host allowlist. Invalid/expired/incomplete/advisory exceptions do not
create endpoint approvals. Entry/parser limits and malformed declarations remain
visible in coverage. The detailed export preserves connector inventory and
per-endpoint approval records.
