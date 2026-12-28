# Standards and vendor compatibility refresh — December 28, 2026

This records implementation and verification of the owner-authorized standards
refresh. Production status is established by the release pipeline and live
acceptance receipts, not this document alone. It is not a certification.

## Required outcomes

- Version-aware Agent Plugins 1.0/1.1 assessment and portable hook discovery.
- Separate OpenAI ChatGPT/Codex and Claude API/Cowork/Code requirements where
  documented behavior differs, with retired unsupported limits kept unknown.
- Static MCP Apps, OpenAI permission and artifact capability observations.
- Bounded, offline inspection of captured MCP skills without retrieving servers.
- Organization policy decisions that preserve unknown mandatory evidence.
- Source-cited assurance evidence for ETSI, CIS, OWASP, MITRE and supply chain.
- Report UI, Markdown/JSON exports, isolated-image packaging and regression tests.

## Operating boundary

The recorded checkout is `\\raspberrypi\nvme\projects\Injecticide`, the same
directory exposed by this machine's mapped `Y:` drive. The mandatory ownership
check passes using that recorded UNC path. No ownership marker or policy was
changed. Commands run through `working_area.py run` with that canonical root.
The existing untracked `Claude outputs/` directory is user material and is
preserved. The initial implementation phase made no workflow change, commit,
push or deployment. The owner subsequently directed completion into live use;
release continuation is recorded below.

## Release continuation

The owner directed completing the rollout after local verification. The release
uses the existing protected master/PR/Azure pipeline and installed deployment
wrapper. No workflow or protection changes are needed. The current master differs
from the tested feature baseline only in retained automated research evidence;
that evidence is preserved when creating the release branch.

Avery observes the exact candidate and deployment; Lena independently reviewed
the rollout/rollback plan. Human PR acceptance remains required by AGENTS.md.
The observable completion check is a deployed 0.20.0 scan through the running web
API with the new report sections, correct scanner identity and healthy dependent
services. A green candidate build alone does not satisfy that check. Release
status and the concrete PR/pipeline receipts follow execution.

PR #120 was accepted by the owner in chat and merged as
`77a066406d06e56c0d35cd0fb70f9e9336908749` after CI #1263 passed 2,184 tests
without skips and completed the container checks. During live preflight, the
existing 0.19.4 research service was found unhealthy with repeated SQLite
`database is locked` errors. Its database passed integrity checks and had free
capacity; the failure was reproduced with concurrent readers/writers. The first
production stage was held while preparing the 0.20.1 concurrency repair.

The repair opts the Compose research service into WAL only on its local named
volume. Other callers retain DELETE mode unless explicitly configured; WAL must
not be used across a network filesystem. The per-connection 256 MiB cap and
default SQLite durability remain. A consistent SQLite recovery snapshot is
retained under managed `working/` before rollout. Primary behavior reference:
[SQLite WAL concurrency and filesystem requirements](https://www.sqlite.org/wal.html).
The base image reported SQLite 3.46.1 (`3.46.1-7+deb13u2`), without verified
provenance for the upstream WAL-reset correction. The research image therefore
builds official SQLite 3.55.0 amalgamation bytes, pinned to the publisher's
SHA3-256 digest, in a separate build stage. Only the shared library reaches the
runtime image; Python asserts the loaded version. Source and digest:
[SQLite download page](https://www.sqlite.org/download.html). No downloaded
build source or compiler is installed in the runtime stage.

Public authenticated preflight succeeds using an existing Windows client
certificate; requests without a certificate remain denied with HTTP 403. The
older saved verification certificate expired on December 25 and was not renewed.
No access policy or certificate trust configuration was changed.

The 0.20.1 research module passed all 64 focused native tests without skips in
`bcc8156370aa4348b55572f659d72b44`. Its final ARM image
`sha256:37a1e45ae8b86f0f6eeff1dad52e1179b3a9db9ba3e571ea2c6a5088958ccd5f`
loaded SQLite 3.55.0, preserved the main-database cap and FULL synchronous
defaults, served concurrent reads during a writer transaction, retained an
8 MiB BLOB, rejected a fault-injected vulnerable WAL version before DB creation,
and read the verified existing-database backup with `quick_check=ok`. The
runtime contained no compiler or downloaded source. Actual source ID and compile
options are retained in managed run `f5bd6582759d42d8a877edc2c2aec257`, report
`research-candidate-final.log`. This actual-image result is separate from the
unit tests' explicit version-guard fault injection.

## Verification ledger

Avery owns integration; Ishan implemented formats/editor, Elena extensions and
policy, and Samir standards/research/BOM. Ishan and Elena independently reviewed
each other's implementation; Lena independently reviewed QA and actual mobile
captures. The older team project-context file has mixed encoding and was
preserved; this document is the authoritative record for this assignment.

- Initial managed harness: `python -m pytest tests/test_basic.py -q`, 3 passed;
  launcher exit 0 with no unexpected outside files.
- Independent format/security cross-reviews and QA review completed. Findings
  corrected include malformed hook handlers, capture path identity, binary skill
  frontmatter, mandatory-evidence handling and repeated credential redaction.
- Browser suites passed: `standards_refresh.cjs` and `skill_report_scopes.cjs`
  in managed run `306b95d373e34504a50df7654c2f5ee2`; `plugin_anatomy.cjs` and
  `policy_authoring.cjs` in `89dc55c9f672486b8d4c8a36b10ef6fd`. The standards,
  plugin-anatomy and policy suites exercise the actual local API. The scoped
  presentation suite uses synthetic hostile and legacy API evidence to check
  report views and downloads. Mobile
  captures were visually reviewed; computed contrast and keyboard scrolling
  were checked. Earlier failed harness attempts are retained, not counted as
  passing runs.
- Two generated inventory BOM samples passed validation against the official
  CycloneDX 1.7 schema in `a60c9abee83c4315b7d3f8e2872cc281`. This validates
  export structure, not the completeness or trust of supplied package content.
- Affected Windows regression suites: 308 passed, 1 platform skip in
  `26c04f5fdc914f30a35cb7ef3f88ccd8`, including credential-redaction
  idempotence, source provenance and scan-learning database operations. The
  earlier broad Windows run exposed failures and is not counted as a clean
  full-suite pass; its affected files were rerun after correction.
- Final full native Python suite: **2,183 passed, 1 skipped and 39 subtests
  passed** in `333c183a010d45a88e001489fefb8a64` (248.39 seconds). This ran
  against this same checkout on its native filesystem, including correction
  approval paths and the actual MCP SDK subprocess roundtrip. Earlier failures
  are retained in their own receipts and were resolved before this clean run.
- Final `git diff --check` passed in
  `2864f1bbcb5447f4b89d81d004ab7647`; no unexpected source/scratch paths were
  reported by the successful managed test runs.
- All three candidate images built successfully in
  `2864f1bbcb5447f4b89d81d004ab7647`. Scanner and web smoke checks passed;
  the research image passed its import/version check. Every verification
  container used disabled networking, a read-only root filesystem, dropped
  capabilities and `no-new-privileges`. The web smoke explicitly closes its
  application test-client lifecycle. Image identities were recorded and no
  candidate containers remained running. This is not a production deployment
  or a full live research-service acceptance test.
- Earlier first-invocation image commands exceeded their deadlines and remain
  failed receipts, even where assertions printed success near/after the
  deadline. Only the complete, exit-zero repeat is counted above. No production
  shutdown change was made based on those inconclusive initial deadlines.
- Required final workspace maintenance completed with exit 0 in the same
  managed run. The launcher recorded zero unexpected outside files and zero
  remaining owned processes; acceptance evidence is retained. Verification
  ledgers are finalized after image capture;
  candidate-image checks cover the runtime sources, not a published release.

Candidate image identities (Docker image inspect, not an issuer signature):

| Image | Recorded identity |
| --- | --- |
| `injecticide-sandbox:standards-candidate-0.20.0` | `sha256:244def2e411b6f840a2ed139dd9b6aae02db2d51ca9d5940781f0d277171bce6` |
| `injecticide-web:standards-candidate-0.20.0` | `sha256:85ca704fb330b6449dc6e72505be6a7f18faa21492ba4cd3a593588785a9aed4` |
| `injecticide-research:standards-candidate-0.20.0` | `sha256:1a8461cf62a625327c8bff87278d0d53621e701d13893ce11f0ef71809a6289b` |

## Research coverage

The refresh retained 40 successful official-source byte captures and their
SHA-256 fingerprints. Reviewed source evidence is in managed runs
`60e61a9582bf4cb19967d7de9dfc904b`, `f53dc033bcaf48898f7ddb046dc4990a`
and `462a99cf56dc4beca342d623e7426d6e`. The tracked catalog records exact
source URLs, dates, publication status and reviewed scope; evidence captures
remain excluded from Git and application packaging.

The assurance catalog contains 20 framework records and 25 Injecticide evidence
mappings. These local mapping identifiers do not impersonate publisher control
numbers. The research registry now covers 71 sources and 116 configured seed
attempts; configuration counts do not assert that every source was retrieved.

## Interpretation

Format compatibility, static security findings, organizational authorization,
and runtime enforcement remain separate. Published specifications do not imply
that every host supports every version. Research collection never activates
scanner rules. Missing runtime evidence cannot become a certification pass.

Correction approval receipts are bound to scanner version and exact engine
fingerprint. Prior approvals require requalification for 0.20.0; they are not
silently carried forward or auto-approved. The scanner retains its baseline
behavior while a pack is unavailable, stale or rejected.

## User-visible changes

The Standards report view includes **Standards evidence review** and
**Extensions and permissions**. The matrix separates static observations from
manual review and runtime evidence. Pagination bounds the visible rows;
detailed Markdown and JSON retain the full supported assessment. Old reports
without these sections explicitly request a fresh scan rather than showing pass.

Product selection includes Codex, ChatGPT, Claude API and Claude Cowork while
preserving the earlier profile identifiers. A product selection does not prove
native installation. Live requirements evidence still comes through Research
MCP, and changed or unavailable sources retain unknown compatibility.

## Offline remote-skill capture

Upload a JSON capture, or include it in a ZIP. The format identifier
`injecticide-mcp-skill-capture/v1` describes an Injecticide interchange envelope;
it is **not** a new MCP wire standard. The object contains:

- `server_id`: the declared origin label (not authenticated).
- `skills`: entries with the official `uri`, `frontmatter`, and `resources`
  fields. Each resource has `uri`, raw UTF-8 byte `size`, and a lowercase
  `sha256:<64 hex digits>` digest. The skill's SKILL.md must be listed.
- `captured_resources`: entries with `uri` and exactly one of UTF-8 `text` or
  standard `base64` bytes. Each URI must be in the retained resource manifest.

The conservative capture profile accepts noncredentialed `skill://` URIs within
the skill root. File size, digest and parsed frontmatter must agree before
captured text is projected into the existing static detectors. Invalid, dynamic,
opaque or incomplete captures retain inspection limits. Unknown binary behavior
does not receive a text-scan pass. No URL is fetched and no captured code runs.

The complete projection budget is 200 resources and 1 MiB of decoded bytes per
scan. Parser and document-count limits are reported separately. Resource origin
identities in projected file reports are hashes; integrity never proves trust.
See `tests/test_standards_refresh_integration.py` for synthetic capture examples.

## Framework authority

Agent Plugins is a versioned format specification. Vendor documentation governs
only its named product and surface. OWASP risk lists and MITRE ATLAS are threat
taxonomies rather than safety certificates. Public-review/beta guidance remains
labeled accordingly. CIS 1.0.1 publication evidence is distinct from a complete
clause review. ETSI provision mappings report supported evidence and missing
responsibilities; uploaded package contents cannot certify an entire deployment.
Supplied CycloneDX, SPDX and SLSA documents are untrusted declarations unless
independently authenticated. No dependency resolver or issuer trust is invented.

## Primary references

The 0.20.1 rollout also repairs observed research-catalog lock failures. Its
production WAL opt-in uses the patched SQLite runtime on the local named volume.
Rollback holds the existing deployment lock, stops catalog users, and checkpoints
the catalog back to DELETE before starting any older image. Conversion failure
blocks that older startup for operator recovery. Install the reviewed
`deploy/pi/injecticide-deploy` wrapper before approving this rollout; an external
polling observer cannot enforce the required ordering.

- [Agent Plugins specification](https://agent-plugins.org/specification)
- [OpenAI plugin development](https://developers.openai.com/plugins/build/plugins)
- [OpenAI MCP extensions](https://github.com/openai/mcp-extensions/blob/main/docs/spec.md)
- [MCP Skills extension](https://modelcontextprotocol.io/extensions/skills/overview)
- [MCP Apps extension](https://modelcontextprotocol.io/extensions/apps/overview)
- [Claude Code skills](https://code.claude.com/docs/en/skills)
- [Claude Code plugin manifest](https://code.claude.com/docs/en/plugins/manifest-reference)
- [CIS December 2026 publication announcement](https://www.cisecurity.org/insights/blog/cis-benchmarks-december-2026-update)
- [ETSI TS 104 216 assessment specification](https://www.etsi.org/deliver/etsi_ts/104200_104299/104216/01.01.01_60/ts_104216v010101p.pdf)
- [MITRE ATLAS data manifest](https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/manifest.yaml)
- [SLSA 1.2](https://slsa.dev/spec/v1.2/)
- [SPDX 3.0.1 AI model](https://spdx.github.io/spdx-spec/v3.0.1/model/AI/AI/)
- [CycloneDX ML-BOM scope](https://cyclonedx.org/capabilities/mlbom/)
