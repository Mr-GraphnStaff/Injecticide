# Reviewing a plugin submission

Injecticide reports evidence from the uploaded package. A submission decision
should distinguish these conclusions:

| Result | Meaning | Author or reviewer action |
| --- | --- | --- |
| Security finding | A detector matched content, with its location and context. | Review the cited behavior and correct an actual defect. Quoted examples and installation notes must retain their descriptive context. |
| Organization approval required | The package declares or contains a capability controlled by the supplied organization policy. | Obtain the named approval or change the capability. Network access, scripts and file writes do not by themselves establish malicious behavior. |
| Inspection incomplete | A particular file, content unit or detector pass was not inspected completely. | Read the reported limit and inspect the remaining content before accepting that scope. This is separate from a detected attack. |
| No matching finding | The completed checks did not match their detector conditions. | Consider the stated coverage and applicable policy; this is not a guarantee about every runtime behavior. |

The organization policy's structured `when` condition determines its automated
scope. Requirement prose, rationale and verification notes explain the policy;
they do not implement additional detectors. For example, a rule selecting runtime
dependency installation does not also verify every dependency's exact version
pin. A `finding` selector excludes informational observations unless the policy
explicitly includes them. Review the normalized condition, evaluation status,
matched evidence and effective effect in the exported rule record.

Use the detailed report to review every file's assessment, byte count, inspection
coverage and findings. It also retains package-level policy and decision records.
The full JSON export is the machine-readable scan record. Both exports contain
potentially sensitive evidence and should receive the same access controls as the
submitted package and organization policy.

Static package inspection cannot authenticate a publisher or prove permissions
actually granted by a host. Supply independent evidence for those checks when
they apply. An unverified host fact must not be presented as an observed attack,
and an approval requirement must not be presented as proof that the package is
malicious.

Before using a scanner release for submission decisions, exercise paired benign
and active-instruction fixtures, test the exact organization policy, and retain
the artifact hash, policy hash, scanner version and completed coverage. Investigate
false positives and missed detections against the actual cited source; do not
make a package pass by suppressing an entire reference folder or silently
changing the organization's rules.
## Reading MCP connector findings (0.20.5)

Review the declared connector inventory and its source line/JSON pointer. A
changelog link is a reference; a manifest/default configuration is a declaration;
a live connection is a separate fact. Being outside the scanner's small built-in
provider list is not evidence that a connector is malicious. The supplied
organization policy can record an exact endpoint approval with its rationale
and approver. That approval is shown separately from the retained technical
provider-list check and the package's other policy requirements.
