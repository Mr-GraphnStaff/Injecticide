const { useState, useEffect, useRef } = React;



const SECURITY_CATEGORIES = new Set(['prompt', 'code', 'enterprise', 'obfuscation']);
const REGULATED_FINDING_PREFIXES = ['pii_', 'phi_'];

const SKILL_REPORT_SCOPES = [['overview', 'Overview'], ['files', 'Files'], ['security', 'Security'], ['structure', 'Structure & process'], ['standards', 'Standards'], ['tokens', 'Token usage'], ['evidence', 'Evidence & coverage']];

function SkillReportViews({ sections, toolbar, active, setActive }) {
    const buttons = useRef([]);
    function navigate(event, index) {
        let next;
        if (event.key === 'ArrowRight') next = (index + 1) % SKILL_REPORT_SCOPES.length;
        else if (event.key === 'ArrowLeft') next = (index + SKILL_REPORT_SCOPES.length - 1) % SKILL_REPORT_SCOPES.length;
        else if (event.key === 'Home') next = 0;
        else if (event.key === 'End') next = SKILL_REPORT_SCOPES.length - 1;
        else return;
        event.preventDefault();
        setActive(SKILL_REPORT_SCOPES[next][0]);
        buttons.current[next]?.focus();
    }
    return <div className="skill-results-report skill-report-scopes text-sm text-gray-300" data-report-scopes="true">
        {toolbar}
        <div className="skill-report-navigation" role="tablist" aria-label="Scan report scope">
            {SKILL_REPORT_SCOPES.map(([id, label], index) => <button type="button" key={id} role="tab" id={`report-tab-${id}`} aria-controls={`report-view-${id}`} aria-selected={active === id} tabIndex={active === id ? 0 : -1} ref={element => buttons.current[index] = element} onClick={() => setActive(id)} onKeyDown={event => navigate(event, index)}>{label}</button>)}
        </div>
        {SKILL_REPORT_SCOPES.map(([id]) => <section key={id} id={`report-view-${id}`} className="skill-report-view" role="tabpanel" aria-labelledby={`report-tab-${id}`} hidden={active !== id} tabIndex={0}>{sections[id]}</section>)}
    </div>;
}

function TokenFootprint({ footprint }) {
    if (!footprint) return <section className="token-footprint"><h3>Token usage guide</h3><p>Not assessed in this report. Run a fresh scan to measure its packaged text.</p></section>;
    const number = value => Number.isFinite(value) ? value.toLocaleString() : 'Not assessed';
    const rows = metric => metric ? <><span>{number(metric.characters)} characters</span><span>{number(metric.utf8_bytes)} UTF-8 bytes</span><span>{metric.estimated_tokens == null ? 'Token estimate unavailable' : `~${number(metric.estimated_tokens)} tokens · rough text proxy`}</span></> : <span>Not assessed</span>;
    return <section className="token-footprint" data-token-footprint="true">
        <h3>Token usage guide</h3>
        <p>What gets loaded? These are text-loading scenarios, not measured usage per run.</p>
        <p><strong>Exact tokens: not measured.</strong> Rough estimates use four characters per token for suitable text. Model tokenization can differ substantially.</p>
        {!footprint.skills?.length && <p>No complete SKILL.md entrypoint was available; extracted text totals are shown below.</p>}
        {(footprint.skills || []).map((skill, index) => <div className="token-skill" key={index}><h4>{skill.path}</h4><dl>
            <div><dt>Discovery metadata</dt><dd>{rows(skill.metadata_discovery)}</dd></div>
            <div><dt>Main SKILL.md</dt><dd>{rows(skill.main_instructions)}</dd></div>
            <div><dt>Directly referenced text · optional</dt><dd>{rows(skill.directly_referenced_text)}</dd></div>
            <div><dt>Packaged supporting text · optional</dt><dd>{rows(skill.packaged_supporting_text)}</dd></div>
        </dl><p>{skill.scenario_scope} These scenarios can overlap; do not add the rows.</p>{(skill.guidance || []).map((text, i) => <p key={i}>{text}</p>)}</div>)}
        <h4>Extracted package text</h4><div className="token-metrics">{rows(footprint.extracted_text_total)}</div>
        <p>Supporting files may never enter context. Scripts consume text tokens when read; their tool output and repeated calls depend on the run.</p>
        <h4>Largest text files</h4><ul>{(footprint.largest_text_files || []).map((file, index) => <li key={index}><strong>{file.path}</strong><span>{number(file.characters)} characters · {number(file.utf8_bytes)} bytes</span></li>)}</ul>
        <h4>Assumptions and limits</h4><ul>{(footprint.limitations || []).map((text, index) => <li key={index}>{text}</li>)}</ul>
        {!!footprint.limits?.length && <p>Partial text coverage: {footprint.limits.map(limit => limit.kind.replaceAll('_', ' ')).join('; ')}.</p>}
    </section>;
}

function PackageEffects({ analysis }) {
    if (!analysis) return <section className="package-effects"><h3>Python effect traces</h3><p>Not assessed in this report.</p></section>;
    const witnesses = (analysis.observations || []).filter(row => row.status === 'static_witness');
    const boundaries = (analysis.observations || []).filter(row => row.status === 'unknown');
    return <section className="package-effects" data-package-effects="true"><h3>Python effect traces</h3><p>{witnesses.length} static source-to-network witnesses · {boundaries.length} unresolved boundaries. Runtime execution and malicious intent are not established.</p>
        {witnesses.map((row, index) => <div className="effect-witness" key={index}><h4>{row.source?.path}:{row.source?.line} → {row.sink?.path}:{row.sink?.line}</h4><ol>{(row.trace || []).map((step, i) => <li key={i}><strong>{step.kind}</strong> · {step.path}:{step.line}{step.operation ? ` · ${step.operation}` : ''}</li>)}</ol></div>)}
        {!!boundaries.length && <><h4>Unresolved boundaries</h4><ul>{boundaries.map((row, index) => <li key={index}>{row.source?.path || row.path}:{row.source?.line || row.line} · {(row.reason || 'not assessed').replaceAll('_', ' ')}</li>)}</ul></>}
        <p>{analysis.coverage?.scope}</p>{!!analysis.limits?.length && <p>Limits: {analysis.limits.map(row => row.kind.replaceAll('_', ' ')).join('; ')}.</p>}
    </section>;
}

function summarizeFileFindings(findings) {
    const actionable = findings.filter((finding) => finding.is_actionable !== false);
    const documentedPatterns = findings.filter((finding) => finding.display_kind === 'documented_pattern');
    const informationalSignals = findings.filter(
        (finding) => finding.display_kind === 'informational_signal'
    );

    return {
        actionableCount: actionable.length,
        documentedPatternCount: documentedPatterns.length,
        informationalSignalCount: informationalSignals.length,
    };
}

function classifyReviewClass(finding, artifactRole = 'active') {
    if (finding.tier === 'block') {
        return 'security_risk';
    }

    if (finding.display_kind === 'documented_pattern') {
        return 'documented_pattern';
    }

    if (finding.display_kind === 'informational_signal' || finding.severity === 'info') {
        return 'informational';
    }

    if (
        finding.tier !== 'review' && (
        SECURITY_CATEGORIES.has(finding.category) ||
        ['execution_intent', 'execution_primitive', 'connector_risk', 'policy_override', 'disclosure_request'].includes(finding.finding_category)
        )
    ) {
        return 'security_risk';
    }

    if (REGULATED_FINDING_PREFIXES.some((prefix) => String(finding.id || '').startsWith(prefix))) {
        return 'sensitive_data';
    }

    return finding.is_actionable === false ? 'informational' : 'review';
}

function classifyFindingLabel(reviewClass) {
    switch (reviewClass) {
        case 'security_risk':
            return 'Security Risk';
        case 'sensitive_data':
            return 'Sensitive Data';
        case 'expected_internal':
            return 'Expected/Internal';
        case 'documented_pattern':
            return 'Documented Pattern';
        case 'informational':
            return 'Informational';
        default:
            return 'Needs Review';
    }
}

function findingPillClass(reviewClass) {
    switch (reviewClass) {
        case 'security_risk':
            return 'bg-red-600/40 text-red-200';
        case 'sensitive_data':
            return 'bg-yellow-600/30 text-yellow-200';
        case 'expected_internal':
            return 'bg-blue-600/30 text-blue-200';
        case 'documented_pattern':
            return 'bg-indigo-600/30 text-indigo-200';
        case 'informational':
            return 'bg-gray-700/70 text-gray-300';
        default:
            return 'bg-gray-700/70 text-gray-200';
    }
}

function summarizeReviewClasses(scanResult) {
    const summary = {
        security_risk: 0,
        sensitive_data: 0,
        expected_internal: 0,
        documented_pattern: 0,
        informational: 0,
        review: 0,
    };

    (scanResult.files || []).forEach((item) => {
        (item.findings || []).forEach((finding) => {
            const reviewClass = classifyReviewClass(finding, item.artifact_role || 'active');
            summary[reviewClass] = (summary[reviewClass] || 0) + 1;
        });
    });

    return summary;
}

function summarizeAssessment(scanResult) {
    const reviewSummary = summarizeReviewClasses(scanResult);

    if ((scanResult.files || []).some(item => (item.findings || []).some(finding => finding.id === 'executable_packaged_as_document'))) {
        return { tone: 'medium', title: 'Executable code packaged as a document', body: 'Source content differs from the document suffix. Review the applicable file-type policy; an actual upload-policy bypass or malicious behavior is not established.' };
    }

    if (scanResult.vendor_verification?.compatibility === 'fails_documented_requirement') {
        return { tone: 'medium', title: 'Documented vendor requirement not met', body: 'Review the failed vendor checks before uploading this package. This is a compatibility finding; malware is not established.' };
    }

    if (scanResult.coverage?.status === 'partial') {
        return { tone: 'medium', title: 'Package review incomplete', body: 'Some content or detector passes were not fully inspected. Creator mitigation, format observations and security findings remain separate results.' };
    }

    if (scanResult.package_analysis?.format_findings?.some(item => item.severity === 'error')) {
        return { tone: 'medium', title: 'Format observations need review', body: 'Static format checks reported differences. Review the applicable target and source before treating them as upload incompatibility.' };
    }

    if (reviewSummary.security_risk > 0) {
        return {
            tone: 'high',
            title: 'Security risks need review',
            body: 'The scan found execution, prompt, connector, or policy risks that should be reviewed before use.',
        };
    }

    if (reviewSummary.sensitive_data > 0) {
        return {
            tone: 'medium',
            title: 'Sensitive data detected',
            body: 'The scan found regulated or personal data that may be legitimate content, but it should be reviewed in context.',
        };
    }

    if (reviewSummary.expected_internal > 0) {
        return {
            tone: 'low',
            title: 'Expected internal contact data detected',
            body: 'The scan found business contact data that appears consistent with a reference directory or internal bundle.',
        };
    }

    if (reviewSummary.review > 0) {
        return {
            tone: 'low',
            title: 'Review findings present',
            body: 'The scan found ambiguous patterns that should be reviewed, but no block-tier behavior.',
        };
    }

    if ((scanResult.summary?.info_findings || 0) > 0) {
        return {
            tone: 'low',
            title: 'Informational context only',
            body: 'The scan found reference or informational patterns, but no blocking behavior.',
        };
    }

    if (scanResult.readiness?.status === 'needs_review') {
        return { tone: 'medium', title: 'Additional review evidence needs attention', body: 'Review the policy and evaluation evidence. This status does not establish an attack or a scan coverage limit.' };
    }

    return {
        tone: 'clean',
        title: 'No review findings',
        body: 'No matching review patterns were reported in inspected content. Runtime behavior and unassessed content are not certified safe.',
    };
}

function VendorVerification({ evidence }) {
    if (!evidence) return <p className="home-warning">Vendor requirements: STATUS: UNKNOWN — UNVERIFIED</p>;
    return <section className="rounded-md border border-gray-600 p-3 space-y-2" aria-label="Vendor requirement verification">
        <h3 className="font-semibold">Vendor requirements: {evidence.status === 'current_documented_requirements' ? 'reviewed documentation is current' : 'STATUS: UNKNOWN — UNVERIFIED'}</h3>
        <p>{evidence.product || evidence.runtime} · {evidence.live_check ? 'Live documentation check' : 'Live check not confirmed'}</p>
        <p>{evidence.reason || evidence.statement}</p>
        <p>Runtime compatibility: {evidence.compatibility || 'unknown'}</p>
        <details>
            <summary className="cursor-pointer">Sources, limits and checks</summary>
            <div className="space-y-2 mt-2 break-words">
                {(evidence.documents || []).map(doc => <p key={doc.url}>{doc.url} — {doc.state}; checked {doc.checked_at || 'never'}; snapshot {doc.snapshot_id || 'none'}</p>)}
                {(evidence.requirements || []).map(rule => <p key={rule.field}>{rule.field}: {rule.value == null ? 'STATUS: UNKNOWN — UNVERIFIED' : JSON.stringify(rule.value)}. {rule.note}</p>)}
                {(evidence.checks || []).map(check => <p key={`${check.path}:${check.field}`}>{check.path} · {check.field}: {check.status}; observed {check.observed ?? 'unknown'}, maximum {check.maximum}</p>)}
            </div>
        </details>
    </section>;
}

function evidenceLabel(value, fallback = 'Not assessed') {
    return typeof value === 'string' && value ? value.replaceAll('_', ' ') : fallback;
}

function safeRequestId(value) {
    return typeof value === 'string' && /^[a-zA-Z0-9._:-]{1,128}$/.test(value) ? value : '';
}

function EvidenceSourceLink({ url }) {
    let safe = false;
    try { const parsed = new URL(url); safe = parsed.protocol === 'https:' && !parsed.username && !parsed.password; } catch (_) { /* Untrusted metadata stays text. */ }
    return safe ? <a href={url} target="_blank" rel="noopener noreferrer">Source documentation (opens in a new tab)</a> : <span>Source link unavailable</span>;
}

function mitigationSummary(result) {
    const records = (result.files || []).map(file => file.creator_mitigation).filter(Boolean);
    const verified = records.filter(item => item.status === 'verified').length;
    const declared = records.filter(item => item.status === 'declared').length;
    const unresolved = records.filter(item => item.start_marker_found && ['invalid', 'unverifiable'].includes(item.status)).length;
    const unavailable = records.filter(item => !item.start_marker_found && ['invalid', 'unverifiable'].includes(item.status)).length;
    return { records, verified, declared, unresolved, unavailable,
        text: !records.length ? 'Tag recognition not reported by this scanner version' :
            `${verified} verified; ${declared} reading declarations; ${unresolved} invalid or unverifiable claims; ${records.filter(item => item.status === 'absent').length} absent; ${unavailable} not assessable` };
}

function ScanEvidenceSummary({ result }) {
    const summary = summarizeReviewClasses(result);
    const mitigation = mitigationSummary(result);
    const evaluation = result.governance_evidence?.evaluation?.status || result.readiness?.runtime_evaluation;
    const axes = [
        ['Analysis coverage', result.coverage ? `${evidenceLabel(result.coverage.status)} · ${result.coverage.analyzed_files}/${result.coverage.total_files} files represented` : 'Coverage not reported',
            'File counts do not establish that every detector inspected every character. See per-file detector coverage.'],
        ['Static observations', `${summary.security_risk} security observations · ${summary.sensitive_data} sensitive-data signals · ${summary.review} other review findings`,
            'A matched pattern or contact address alone does not establish malicious behavior or disclosure.'],
        ['Vendor applicability', result.vendor_verification?.status === 'current_documented_requirements' ? 'Reviewed documentation is current' : 'Current vendor applicability is unverified',
            `Runtime acceptance: ${evidenceLabel(result.vendor_verification?.compatibility, 'Unknown')}. Official format checks are reported separately.`],
        ['Creator mitigation', mitigation.text,
            'A verified chunk-reading tag satisfies its tagging convention, not complete scan coverage or a safety certification.'],
        ['Policy and runtime evaluation', `Evaluation: ${evidenceLabel(evaluation)} · tenant policy: ${result.readiness?.tenant_policy_verified ? 'verified as reported' : 'not verified'}`,
            'Static observations do not grant organizational approval or establish runtime behavior.'],
    ];
    return <section className="scan-evidence-summary" aria-label="Independent scan evidence">
        <h3>Evidence at a glance</h3>
        <p>These results answer different questions. A verified mitigation does not erase an observation or an analysis limit.</p>
        <dl>{axes.map(([title, value, note]) => <div key={title}><dt>{title}</dt><dd><strong>{value}</strong><p>{note}</p></dd></div>)}</dl>
        {result.scan_request_id && <p className="scan-request-id">Scan request: {result.scan_request_id}</p>}
    </section>;
}

function OfficialValidatorResults({ results }) {
    if (!Array.isArray(results)) return null;
    return <section className="scan-evidence-panel" aria-label="Official format validator results">
        <h3>Official format checks</h3>
        <p>Each result applies to its named validator and revision. A format-check failure is not a universal security verdict; a pass is not runtime approval.</p>
        {!results.length && <p>No official validator result was reported for this target.</p>}
        <ul>{results.map((item, index) => <li key={`${item.id}:${index}`}>
            <strong>{item.runtime || 'Target not reported'} · {item.id || 'Validator'}: {evidenceLabel(item.status, 'Unavailable')}</strong>
            <p>Scope: {evidenceLabel(item.scope, 'Format validation only')} · revision: <span className="scan-revision">{item.revision || 'not reported'}</span></p>
            <EvidenceSourceLink url={item.source_url} />
            {(item.diagnostics || []).length > 0 && <ul>{item.diagnostics.map((message, i) => <li key={i}>{String(message).slice(0, 2000)}</li>)}</ul>}
        </li>)}</ul>
    </section>;
}

const SKILL_STANDARD_CATEGORIES = [
    ['format', 'Portable format', 'Measured mandatory requirements from the named Agent Skills specification.'],
    ['vendor_compatibility', 'Vendor compatibility', 'Product-specific requirements and extensions; portable format checks do not establish vendor acceptance.'],
    ['authoring_guidance', 'Authoring recommendations', 'Recommendations for skill authors; a recommendation is separate from a mandatory requirement.'],
    ['security', 'Security review', 'Static observations and explicitly mapped checks; a mapping does not establish complete security coverage.'],
    ['runtime_evaluation', 'Runtime evaluation', 'Execution, usefulness and control enforcement need separate evaluation evidence.']
];

function StandardsAssessment({ assessment }) {
    const [category, setCategory] = useState('format');
    const [page, setPage] = useState(0);
    if (!assessment) return <section className="skill-standards" aria-labelledby="skill-standards-title"><h3 id="skill-standards-title">Standards assessment</h3><p>Not assessed — this report does not include a standards assessment. Existing scan findings remain available below.</p></section>;
    const requirements = Array.isArray(assessment.requirements) ? assessment.requirements : [];
    const count = key => Number.isFinite(assessment.summary?.[key]) ? assessment.summary[key] : null;
    const passed = count('mandatory_pass'), failed = count('mandatory_fail'), unassessed = count('mandatory_not_assessed');
    const status = value => ({ pass: 'Pass', fail: 'Fail', not_assessed: 'Not assessed', not_applicable: 'Not applicable' }[value] || 'Not assessed');
    const countStatus = (rows, value) => rows.filter(row => row.status === value).length;
    const selected = SKILL_STANDARD_CATEGORIES.find(([key]) => key === category);
    const rows = requirements.filter(row => row.category === category);
    const source = assessment.source || {};
    const sourcePinned = typeof source.source_sha256 === 'string' && /^[a-fA-F0-9]{64}$/.test(source.source_sha256) && Boolean(source.revision);
    const sourceSummary = sourcePinned && source.verification === 'reviewed_pinned_primary_source' ? 'Reviewed, pinned primary source' : sourcePinned && source.verification === 'retrieved_official_source_snapshot' ? 'Pinned official source snapshot' : 'STATUS: UNKNOWN — UNVERIFIED';
    const securityGuidance = assessment.security_guidance;
    const requirementLabel = value => ({ mandatory: 'Mandatory', recommendation: 'Recommendation', vendor_extension: 'Vendor extension', status: 'Assessment status' }[value] || 'Scope not reported');
    function renderSource(item, index) {
        const url = typeof item === 'string' ? item : item?.url;
        return <li key={index}><EvidenceSourceLink url={url} />{typeof item === 'object' && item.title && <span> · {item.title}</span>}{typeof item === 'object' && item.section && <span> · {item.section}</span>}</li>;
    }
    return <section className="skill-standards" aria-labelledby="skill-standards-title" data-standards-assessment="true">
        <div className="standards-heading"><div><p className="home-eyebrow">REQUIREMENT → MEASUREMENT → EVIDENCE</p><h3 id="skill-standards-title">Standards assessment</h3></div><span className={`standards-status status-${['pass','fail','not_assessed','not_applicable'].includes(assessment.overall_status) ? assessment.overall_status : 'not_assessed'}`}>Portable mandatory checks: {status(assessment.overall_status)}</span></div>
        <p>{assessment.profile_scope}</p>
        <p>Specification source: {sourceSummary}</p>
        <p className="standards-scope">This assessment separates portable format, vendor requirements, authoring guidance, security observations and runtime evaluation. Passing measured format checks is not a certificate of full compliance, safety or runtime acceptance.</p>
        <dl className="standards-counts"><div><dt>Mandatory checked</dt><dd>{passed !== null && failed !== null ? passed + failed : 'Not reported'}</dd></div><div><dt>Mandatory failed</dt><dd>{failed ?? 'Not reported'}</dd></div><div><dt>Mandatory not assessed</dt><dd>{unassessed ?? 'Not reported'}</dd></div><div><dt>Recommendations needing attention</dt><dd>{count('recommendations_attention') ?? 'Not reported'}</dd></div></dl>
        <p className="standards-count-note">Mandatory counts apply to portable requirements only. Not assessed means no conformance result was established.</p>
        {(count('omitted_skills') > 0 || count('omitted_rows') > 0) && <p className="home-warning">Assessment limits omitted {count('omitted_skills') || 0} skills and {count('omitted_rows') || 0} requirement rows. Omitted requirements are not counted as passed.</p>}
        <div className="standards-categories" role="group" aria-label="Standards assessment category">{SKILL_STANDARD_CATEGORIES.map(([key, title]) => {
            const entries = requirements.filter(row => row.category === key);
            return <button type="button" key={key} aria-pressed={category === key} onClick={() => { setCategory(key); setPage(0); }}><strong>{title}</strong><span>{entries.length ? `${countStatus(entries, 'pass')} pass · ${countStatus(entries, 'fail')} fail · ${countStatus(entries, 'not_assessed')} not assessed${countStatus(entries, 'not_applicable') ? ` · ${countStatus(entries, 'not_applicable')} not applicable` : ''}` : 'Not assessed'}</span></button>;
        })}</div>
        <div className="standards-selected-category"><h4>{selected[1]}</h4><p>{selected[2]}</p>
            <ScanPageControls page={page} total={rows.length} size={10} onChange={setPage} label="Standards requirement pages" />
            <ul className="standards-requirements">{rows.slice(page * 10, (page + 1) * 10).map((row, index) => <li key={`${row.id}:${row.path}:${index}`} data-standards-requirement="true">
                <div className="standards-row-heading"><h5>{row.id}</h5><span className={`standards-status status-${['pass','fail','not_assessed','not_applicable'].includes(row.status) ? row.status : 'not_assessed'}`}>{status(row.status)}</span><span className="standards-level">{requirementLabel(row.requirement_level)}</span></div>
                {row.path && <p className="standards-file">{row.path}{Number.isInteger(row.line) && row.line > 0 ? `:${row.line}` : ''}</p>}
                <p>{row.message}</p>{row.applicability && <p className="standards-applicability">Applies to: {row.applicability}</p>}
                {row.implementation_status && <p className="standards-applicability">Check implementation: {evidenceLabel(row.implementation_status)}</p>}
                {row.requirement_level === 'vendor_extension' && <p>Vendor extension: this row does not independently fail the portable format assessment.</p>}
                {row.evidence?.length > 0 && <details><summary>Source file evidence ({row.evidence.length})</summary><ul>{row.evidence.map((item, i) => <li key={i}><strong>{item.path || row.path || 'File not reported'}{Number.isInteger(item.line) && item.line > 0 ? `:${item.line}` : ''}</strong>{item.text && <p>{item.text}</p>}</li>)}</ul></details>}
                {row.sources?.length > 0 && <ul className="standards-sources">{row.sources.map(renderSource)}</ul>}
                {row.test_refs?.length > 0 && <details><summary>Regression check references ({row.test_refs.length})</summary><ul>{row.test_refs.map((ref, i) => <li key={i}>{ref}</li>)}</ul></details>}
            </li>)}</ul>
            {!rows.length && <p>No requirement assessment was reported in this category. Not assessed.</p>}
            {category === 'security' && securityGuidance && <details className="standards-security-guidance"><summary>{securityGuidance.name || 'Security guidance'} · {securityGuidance.project_status || 'Project status not reported'}</summary><p>{securityGuidance.mapping_authority || 'Advisory relevance mapping only.'}</p><p>A related detector observation is a review aid. It does not establish exploitability, control enforcement, absence of risk or complete coverage.</p><EvidenceSourceLink url={securityGuidance.source_url} /><ul>{(securityGuidance.risks || []).map(risk => <li key={risk.id}><strong>{risk.id}: {risk.title}</strong><p>Observed related detector IDs: {risk.observed_detector_ids?.length ? risk.observed_detector_ids.join(', ') : 'None reported; risk remains unassessed.'}</p><p>Risk validation: {evidenceLabel(risk.validation, 'Not assessed')}</p></li>)}</ul></details>}
        </div>
        <details className="standards-reference"><summary>Specification source and assessment limits</summary><p>{assessment.standard || 'Standard not reported'} · schema {assessment.schema_version || 'not reported'}</p><p>Source verification: {evidenceLabel(source.verification, 'Not reported')}</p><p>Revision: <span className="scan-revision">{source.revision || 'not reported'}</span></p><p>Source SHA-256: <span className="scan-revision">{source.source_sha256 || 'not reported'}</span></p><EvidenceSourceLink url={source.url} /><ul>{(assessment.limitations || []).concat(assessment.limits || []).map((limit, index) => <li key={index}>{typeof limit === 'string' ? limit : JSON.stringify(limit)}</li>)}</ul></details>
    </section>;
}

function FileAnalysisEvidence({ file }) {
    const mitigation = file.creator_mitigation;
    const detectors = Object.entries(file.analysis_coverage || {});
    if (!mitigation && !detectors.length) return null;
    return <div className="scan-file-evidence">
        {mitigation && <p><strong>Creator mitigation: {evidenceLabel(mitigation.status)}</strong>
            {mitigation.convention ? ` · convention ${mitigation.convention}` : ''}
            {(mitigation.eof_claimed || mitigation.eof_verified) && ` · EOF marker ${mitigation.eof_verified ? 'verified' : 'not verified'}`}
            {mitigation.satisfies_tagging_convention ? ' · tagging convention satisfied' : ''}
            {mitigation.policy_scope && <span> · {evidenceLabel(mitigation.policy_scope)}</span>}
        </p>}
        {detectors.length > 0 && <details>
            <summary>Detector coverage for {file.path}</summary>
            <ul>{detectors.map(([name, coverage]) => <li key={name}>
                <strong>{evidenceLabel(name)}: {evidenceLabel(coverage.status)}</strong>
                {Number.isFinite(coverage.inspected_characters) && <span> · {coverage.inspected_characters} of {coverage.total_characters ?? 'unknown'} characters inspected</span>}
                {coverage.reason && <p>{coverage.reason}</p>}
                {coverage.sampling && <div><p>Database sampling: {coverage.sampling.sampled_rows ?? 'unknown'} rows projected. Values may be shortened; BLOBs are omitted.</p>
                    <ul>{(coverage.sampling.tables || []).map((table, i) => <li key={i}>{table.table}: {table.sampled_rows} of {Number.isInteger(table.total_rows) ? table.total_rows : 'unknown total'} rows sampled.</li>)}</ul>
                </div>}
            </li>)}</ul>
        </details>}
    </div>;
}

function assessmentClass(tone) {
    switch (tone) {
        case 'high':
            return 'border-red-700/70 bg-red-950/30 text-red-100';
        case 'medium':
            return 'border-yellow-700/70 bg-yellow-950/20 text-yellow-100';
        case 'low':
            return 'border-blue-700/70 bg-blue-950/20 text-blue-100';
        default:
            return 'border-green-700/50 bg-green-950/20 text-green-100';
    }
}

function topConcerns(scanResult, limit = 3) {
    const concerns = [];

    (scanResult.files || []).forEach((item) => {
        (item.findings || []).forEach((finding) => {
            const reviewClass = classifyReviewClass(finding, item.artifact_role || 'active');
            if (reviewClass === 'documented_pattern' || reviewClass === 'informational') {
                return;
            }

            concerns.push({
                path: item.path,
                finding,
                reviewClass,
            });
        });
    });

    const priority = {
        security_risk: 0,
        sensitive_data: 1,
        review: 2,
        expected_internal: 3,
    };
    const severityRank = { high: 0, medium: 1, low: 2, info: 3 };

    return concerns
        .sort((left, right) => {
            const classDelta = (priority[left.reviewClass] ?? 4) - (priority[right.reviewClass] ?? 4);
            if (classDelta !== 0) {
                return classDelta;
            }
            return (severityRank[left.finding.severity] ?? 4) - (severityRank[right.finding.severity] ?? 4);
        })
        .slice(0, limit);
}

function filterFindings(findings, artifactRole, filter) {
    return (findings || []).filter((finding) => {
        const reviewClass = classifyReviewClass(finding, artifactRole);
        switch (filter) {
            case 'security':
                return reviewClass === 'security_risk';
            case 'sensitive':
                return reviewClass === 'sensitive_data';
            case 'expected':
                return reviewClass === 'expected_internal';
            default:
                return true;
        }
    });
}

function slugifyFilename(name) {
    return (name || 'skill-scan')
        .toLowerCase()
        .replace(/[^a-z0-9._-]+/g, '-')
        .replace(/-+/g, '-')
        .replace(/^-|-$/g, '');
}

/* ---- Finding display names: /static/finding-labels.json, falling back to the id. ---- */
const findingLabelStore = { labels: {}, listeners: new Set(), promise: null };

function loadFindingLabels() {
    if (findingLabelStore.promise) return findingLabelStore.promise;
    findingLabelStore.promise = Promise.resolve()
        .then(() => fetch('/static/finding-labels.json', { cache: 'no-cache' }))
        .then(response => (response && response.ok ? response.json() : {}))
        .catch(() => ({}))
        .then(data => {
            const source = data && typeof data === 'object' && data.labels && typeof data.labels === 'object' ? data.labels : data;
            const labels = {};
            if (source && typeof source === 'object' && !Array.isArray(source)) {
                for (const [id, entry] of Object.entries(source)) {
                    if (entry && typeof entry === 'object' && typeof entry.label === 'string' && entry.label.trim()) {
                        labels[id] = { label: entry.label.trim().slice(0, 200), plain: typeof entry.plain === 'string' ? entry.plain.slice(0, 1000) : '' };
                    }
                }
            }
            findingLabelStore.labels = labels;
            findingLabelStore.listeners.forEach(listener => listener(labels));
            return labels;
        });
    return findingLabelStore.promise;
}

function useFindingLabels() {
    const [labels, setLabels] = useState(findingLabelStore.labels);
    useEffect(() => {
        findingLabelStore.listeners.add(setLabels);
        loadFindingLabels();
        return () => { findingLabelStore.listeners.delete(setLabels); };
    }, []);
    return labels;
}

function findingLabelText(id) {
    const entry = findingLabelStore.labels[id];
    return entry ? `${entry.label} (${id})` : String(id || 'unknown finding');
}

function FindingName({ id, finding }) {
    const labels = useFindingLabels();
    const entry = labels[id];
    const contextual = contextualFindingLabel(finding);
    if (!entry && !contextual) return <span className="finding-name">{String(id || 'Unknown finding')}</span>;
    return <span className="finding-name" title={entry?.plain || undefined}>{contextual || entry.label} <small className="finding-id">{id}</small></span>;
}

/* ---- Shared download names, capped at 80 characters including the extension. ---- */
function filenameTimestamp(date = new Date()) {
    const pad = value => String(value).padStart(2, '0');
    return `${date.getFullYear()}${pad(date.getMonth() + 1)}${pad(date.getDate())}-${pad(date.getHours())}${pad(date.getMinutes())}`;
}

function injecticideVersionLabel(buildInfo, fallback) {
    const candidates = [buildInfo?.package_version, buildInfo?.app_version, fallback];
    const raw = candidates.find(value => typeof value === 'string' && value && value !== 'unknown') || 'unknown';
    return slugifyFilename(raw).slice(0, 40) || 'unknown';
}

function injecticideFilename({ name, kind, ext, buildInfo, fallbackVersion, stripExtension = false, timestamp = filenameTimestamp() }) {
    let base = String(name || '').trim();
    if (stripExtension) base = base.replace(/\.[a-z0-9]{1,8}$/i, '');
    const extension = /^[a-z0-9]{1,8}$/i.test(String(ext || '')) ? String(ext).toLowerCase() : 'bin';
    const type = slugifyFilename(String(kind || 'export')).replace(/\./g, '-').slice(0, 20).replace(/-+$/, '') || 'export';
    const version = injecticideVersionLabel(buildInfo, fallbackVersion).slice(0, 12);
    const suffix = `-injecticide-${version}-${timestamp}-${type}.${extension}`;
    const budget = Math.min(32, 80 - suffix.length);
    let stem = slugifyFilename(base).replace(/\./g, '-').replace(/^-+|-+$/g, '') || 'untitled';
    if (stem.length > budget) {
        // A stable name hint reduces collisions between equal truncated prefixes.
        let hint = 2166136261;
        for (let index = 0; index < base.length; index++) hint = Math.imul(hint ^ base.charCodeAt(index), 16777619);
        const identifier = (hint >>> 0).toString(16).padStart(8, '0');
        stem = stem.slice(0, budget - identifier.length - 1).replace(/-+$/, '') + '-' + identifier;
    }
    return stem + suffix;
}

function scanDownloadName(result, buildInfo, kind, ext, timestamp) {
    return injecticideFilename({ name: result?.filename || 'skill-scan', kind, ext, buildInfo,
        fallbackVersion: result?.scanner_metadata?.scanner_version, stripExtension: true, timestamp });
}

/* ---- Shared helpers for fix items, policy, files and databases. ---- */
const FIX_PRIORITY_RANK = { block: 0, review: 1, info: 2 };
const FIX_PRIORITY_TEXT = { block: 'Fix before use', review: 'Review', info: 'For information' };
const POLICY_EFFECT_TEXT = { block: 'Block', require_approval: 'Needs approval', warn: 'Warn', allow: 'Allow rule (match only)' };
const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
const DATA_CLASS_TEXT = {
    business_contact_email: 'Business email', work_phone: 'Work phone', person_name: 'Person name', job_title: 'Job title',
    department: 'Department', manager_reference: 'Manager reference', employee_id: 'Employee ID', personal_email: 'Personal email',
    ssn: 'SSN', date_of_birth: 'Date of birth', home_address: 'Home address', financial: 'Financial', health: 'Health',
    credential: 'Credential', free_text: 'Free text'
};
const SENSITIVE_DATA_CLASSES = new Set(['personal_email', 'ssn', 'date_of_birth', 'home_address', 'financial', 'health', 'credential']);

function asArray(value) {
    return Array.isArray(value) ? value : [];
}

function countText(value) {
    return Number.isFinite(value) ? value.toLocaleString() : 'not reported';
}

function sortedFixItems(fixSummary) {
    return asArray(fixSummary?.items).map((item, index) => ({ item, index }))
        .sort((left, right) => ((FIX_PRIORITY_RANK[left.item?.priority] ?? 3) - (FIX_PRIORITY_RANK[right.item?.priority] ?? 3)) || left.index - right.index)
        .map(entry => entry.item).filter(item => item && typeof item === 'object');
}

function contextualFindingLabel(finding) {
    if (finding?.id === 'pii_email_address' && finding.organization_email_classification) {
        const state = finding.organization_email_classification.classification;
        if (state === 'accepted_business_contact') return 'Accepted organization contact email';
        if (state === 'mixed_email_domains') return 'Organization and other email addresses';
        if (state === 'outside_accepted_email_domains') return 'Email outside accepted organization domains';
    }
    if (!finding || !['unverified_mcp_server', 'insecure_mcp_transport'].includes(finding.id)) return null;
    if (finding.endpoint_state === 'mentioned') return 'MCP endpoint reference';
    if (finding.organization_approval?.state === 'approved_endpoint') return 'Organization-approved MCP connector';
    if (finding.id === 'insecure_mcp_transport') return 'Unencrypted MCP endpoint';
    if (finding.endpoint_state === 'configured') return 'Declared MCP connector';
    if (finding.endpoint_state === 'requested') return 'Requested MCP connection';
    if (finding.endpoint_state === 'unvalidated_configuration') return 'Unvalidated MCP configuration';
    return null;
}

function findingDisplayLabel(finding) {
    const contextual = contextualFindingLabel(finding);
    return contextual ? `${contextual} (${finding.id})` : findingLabelText(finding.id);
}

function findingLocations(finding) {
    const locations = [];
    const add = (source) => {
        if (!source || typeof source !== 'object') return;
        if (typeof source.json_pointer === 'string') locations.push(`Config ${source.json_pointer}`);
        if (typeof source.configuration_pointer === 'string') locations.push(`Config ${source.configuration_pointer}`);
        const citation = source.citation;
        if (citation && typeof citation === 'object') {
            locations.push(`table ${citation.table ?? '?'} · column ${citation.column ?? '?'} · row ${citation.row ?? '?'}`);
        } else if (Number.isInteger(source.line) && source.line > 0) {
            locations.push(`line ${source.line}`);
        }
    };
    add(finding);
    const emailClassification = finding?.organization_email_classification;
    asArray(emailClassification?.outside_accepted_domains).forEach(domain => {
        asArray(finding?.email_domain_accounting?.locations?.[domain]).forEach(add);
    });
    asArray(finding?.observations).forEach(add);
    return [...new Set(locations)];
}

function isIssueFinding(finding, artifactRole) {
    const reviewClass = classifyReviewClass(finding, artifactRole || 'active');
    return reviewClass !== 'informational' && reviewClass !== 'documented_pattern';
}

function fileIssueFindings(file) {
    return asArray(file?.findings).filter(finding => isIssueFinding(finding, file.artifact_role));
}

function topSeverity(findings) {
    let best = -1;
    for (const finding of findings) {
        const rank = SEVERITY_ORDER.indexOf(finding.severity);
        if (rank >= 0 && (best < 0 || rank < best)) best = rank;
    }
    return best < 0 ? '' : SEVERITY_ORDER[best];
}

function fileFolder(path) {
    const parts = String(path || '').split('/');
    parts.pop();
    return parts.join('/') || '(top level)';
}

function fileType(path) {
    const name = String(path || '').split('/').pop();
    const dot = name.lastIndexOf('.');
    return dot > 0 ? name.slice(dot).toLowerCase() : '(no extension)';
}

function coverageNotCleared(status) {
    return status === 'partial' || status === 'opaque';
}

function coverageStatusText(status) {
    if (status === 'complete') return 'All rows read';
    if (status === 'partial') return 'NOT CLEARED: partly read';
    if (status === 'opaque') return 'NOT CLEARED: could not be read';
    return 'Coverage not reported';
}

function mdText(value, limit = 2000) {
    return String(value ?? '').replace(/\s*\r?\n\s*/g, ' ').slice(0, limit);
}

function formatOrganizationPolicyMarkdown(scanResult, buildInfo) {
    // Policy text is evidence, never HTML or executable Markdown supplied by an author.
    const literal = value => String(value ?? '').replace(/\s*\r?\n\s*/g, ' ')
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/[\\`*_{}\[\]()#!|]/g, '\\$&');
    const value = item => literal(typeof item === 'object' && item !== null ? JSON.stringify(item) : item);
    const evaluation = scanResult.policy_evaluation;
    const report = evaluation?.organization_report;
    const lines = ['# Organization policy applied report', '',
        `- Package: ${literal(scanResult.filename || 'Unnamed package')}`,
        `- Injecticide: ${literal(buildInfo?.display_version || scanResult.scanner_metadata?.scanner_version || 'Not reported')}`,
        `- Generated: ${new Date().toISOString()}`, '',
        'The scanner verdict and its evidence are unchanged. This report separately applies the supplied company policy; it is not authenticated approval, runtime enforcement or a compliance certificate.', ''];
    if (!report) {
        lines.push('**Policy-applied disposition unavailable.** Scan again with this version and an organization policy. No company acceptance is inferred from legacy allow annotations.', '');
        asArray(evaluation?.errors).forEach(item => lines.push(`- ${value(item)}`));
        return lines.join('\n');
    }
    lines.push('## Company disposition', '', `**${literal(report.organization_disposition || 'Not reported')}** — ${evaluation.status === 'applied' ? 'per supplied policy (unverified)' : 'scanner fallback; policy not applied'}.`,
        `- Policy status: ${literal(evaluation.status || report.status)}`,
        `- Original scanner verdict: ${value(report.technical_verdict)}`,
        `- Authority: ${literal(report.authority || 'declared_unverified')}`,
        `- Evaluated date: ${literal(report.evaluation_date)}`, '');
    if (report.fallback_reason) lines.push(`**Policy not applied:** ${literal(report.fallback_reason)}`, '');
    const policy = report.policy || evaluation.policy || {};
    lines.push('## Policy identity', '', `- Name: ${literal(policy.name || 'Not reported')}`,
        `- Organization: ${literal(policy.organization || 'Not reported')}`,
        `- Compiled date: ${literal(policy.compiled_date || 'Not reported')}`,
        `- SHA-256: ${literal(policy.sha256 || 'Not reported')}`, '');
    const sections = [
        ['Deciding rules', report.deciding_rules], ['Exceptions applied', report.exceptions_applied],
        ['Exceptions not applied', report.exceptions_not_applied], ['Residual findings', report.residual_findings],
        ['Full stops and their exception status', report.full_stops], ['Coverage limits and acceptances', report.coverage_limits],
        ['Policy sources (declared)', policy.sources], ['Needs a human or runtime check', report.not_statically_checkable],
        ['Evidence display counts', Object.entries(report.evidence_counts || {}).map(([category, counts]) => ({category, ...counts}))],
        ['Policy errors', report.errors], ['Policy warnings', report.warnings], ['Limitations', report.limits]
    ];
    sections.forEach(([heading, rows]) => {
        lines.push(`## ${heading}`, '');
        if (!asArray(rows).length) lines.push('None reported.');
        asArray(rows).forEach(row => {
            if (typeof row !== 'object' || row === null) { lines.push(`- ${value(row)}`); return; }
            lines.push(`- ${Object.entries(row).map(([key, item]) => `${literal(key)}: ${value(item)}`).join('; ')}`);
        });
        lines.push('');
    });
    lines.push('## Triggered policy rules', '');
    asArray(evaluation.rules).filter(rule => rule.triggered).forEach(rule => {
        lines.push(`- ${literal(rule.id)} — ${literal(rule.title)}; effect: ${literal(rule.effect)}; enforcement: ${literal(rule.enforcement)}; source: ${literal(rule.source)}; section: ${literal(rule.section || 'Not stated')}`,
            `  - Requirement (supplied): ${literal(rule.requirement)}`);
    });
    lines.push('', 'See the detailed report and full data export for the original findings and complete scan evidence. An exception accepts a named issue for this policy assessment; it does not make the underlying content safe or read previously unread content.', '');
    return lines.join('\n');
}

const PLUGIN_PART_LABELS = {skills:'Skills', commands:'Commands (legacy)', agents:'Subagents', hooks:'Lifecycle hooks',
    mcpServers:'MCP servers', lspServers:'Language servers', outputStyles:'Output styles', workflows:'Workflows',
    monitors:'Background monitors', themes:'Themes', bin:'Executable candidates', evals:'Evaluations', channels:'Message channels'};

function reportLiteral(value) {
    return String(value ?? '').replace(/\s*\r?\n\s*/g, ' ').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/[\\`*_{}\[\]()#!|]/g, '\\$&');
}

function extensionReportRows(assessment) {
    const captures = asArray(assessment?.remote_skills).map(row => ({kind: 'remote_skill_capture',
        name: 'Captured remote skill', path: row.path, status: row.status,
        reason: `Manifest: ${row.manifest_status || 'unknown'}. ${asArray(row.resources).length} resource records. ${asArray(row.issues).join('; ')}`}));
    const evidence = Object.entries(assessment?.evidence_status || {}).map(([name, status]) => ({kind: 'verification_evidence', name, status,
        reason: 'Evidence scope is limited to the supplied content; host authority is separate.'}));
    return asArray(assessment?.observations).concat(asArray(assessment?.checks), captures, evidence);
}

function assuranceEvidenceText(evidence) {
    if (typeof evidence === 'string') return evidence;
    if (evidence?.type === 'scanner_observation_counts') return Object.entries(evidence.counts || {}).map(([id, count]) => `${id}: ${count}`).join('; ');
    if (evidence?.type === 'inspection_coverage') return `Complete supported input: ${evidence.complete_supported_input === true}`;
    if (evidence?.type === 'unverified_declarations') return `${evidence.kind}: ${evidence.count} unverified declarations`;
    return evidence?.message || evidence?.summary || evidence?.path || evidence?.status || 'Evidence details not supplied';
}

function formatAssuranceMarkdown(result, detailed) {
    const lines = [], add = value => reportLiteral(value);
    const extension = result.extension_security;
    if (extension) {
        lines.push('## Extensions, permissions and remote content', '',
            'Static declarations and captured bytes are separate from granted permissions and runtime enforcement.', '',
            `Assessment: ${add(extension.status || extension.coverage?.status || 'not_assessed')}.`, '');
        extensionReportRows(extension).forEach(row => lines.push(`- ${add(row.kind || row.surface)} · ${add(row.name || row.permission || row.id)} · ${add(row.status)} · ${add(row.path)}${row.host ? ' · ' + add(row.directive) + ': ' + add(row.host) : ''}${row.message || row.reason ? ' · ' + add(row.message || row.reason) : ''}`));
        asArray(extension.remote_skills).forEach(capture => asArray(capture.resources).forEach(row => lines.push(`  - Captured resource ${add(row.uri_sha256)} · ${add(row.status)} · ${add(row.size)} bytes · inspection ${add(row.content_scan_status || 'see scan coverage')}`)));
        asArray(extension.coverage?.limits).forEach(limit => lines.push(`- Inspection gap: ${add(limit)}`));
        asArray(extension.limitations || extension.limits).forEach(row => lines.push(`- Limit: ${add(typeof row === 'string' ? row : row.reason || row.id)}`));
        lines.push('');
    }
    const portable = result.package_analysis?.portable_components;
    if (portable) {
        lines.push('## Portable plugin components', '', 'Host installation and execution remain unverified.', '');
        asArray(portable.plugins).forEach(plugin => {
            lines.push(`- ${add(plugin.root)} · specification ${add(plugin.version)} · ${add(plugin.manifest_status)}`);
            if (plugin.openai) lines.push(`  - OpenAI settings: ${add(plugin.openai.settings_source)} · host support: ${add(plugin.openai.host_support)}`);
            asArray(plugin.components).forEach(row => lines.push(`  - ${add(row.kind)} · ${add(row.event || row.name)} · ${add(row.path)} · ${add(row.state)}${row.reason ? ': ' + add(row.reason) : ''}`));
        });
        lines.push('');
    }
    const assurance = result.assurance_assessment;
    if (assurance) {
        lines.push('## Standards evidence review', '', 'This matrix records available evidence and outstanding checks; it is not a compliance certificate.', '');
        asArray(assurance.frameworks).forEach(row => lines.push(`- ${add(row.id)} ${add(row.version)} · ${add(row.publication_status || row.status)} · ${add(row.source_url)}`));
        const controls = asArray(assurance.controls);
        controls.slice(0, detailed ? controls.length : 6).forEach(row => {
            lines.push(`- ${add(row.id)} · ${add(row.framework)} ${add(row.reference)} · ${add(row.title)}: ${add(row.status)}`);
            asArray(row.evidence).forEach(evidence => lines.push(`  - Evidence: ${add(assuranceEvidenceText(evidence))}`));
            asArray(row.missing_evidence).forEach(evidence => lines.push(`  - Needed: ${add(evidence)}`));
        });
        if (!detailed && controls.length > 6) lines.push(`- ${controls.length - 6} additional controls in the detailed report and JSON export.`);
        lines.push('');
    }
    return lines;
}


function formatPluginAnatomyMarkdown(anatomy, detailed) {
    if (!anatomy?.plugins?.length) return [];
    const literal = value => String(value ?? '').replace(/\s*\r?\n\s*/g, ' ').slice(0, 2000).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/[\\`*_{}\[\]()#!|]/g, '\\$&');
    const lines = ['## Plugin anatomy', '', literal(anatomy.scope), '',
        `Inventory: ${literal(anatomy.status)} · ${anatomy.component_count} component observations · ${anatomy.omitted_components || 0} omitted components · ${anatomy.omitted_plugins || 0} omitted plugins.`, ''];
    anatomy.plugins.forEach(plugin => {
        lines.push(`### ${literal(plugin.name || 'Plugin layout candidate')} · ${literal(plugin.root)}`, '',
            `Recognition: ${literal(plugin.recognition)}. Manifest: ${literal(plugin.manifest || 'not supplied')}. Version: ${literal(plugin.version || 'not supplied')}.`, '');
        asArray(plugin.observations).forEach(note => lines.push(`- ${literal(note)}`));
        const rows = asArray(plugin.components);
        rows.slice(0, detailed ? rows.length : 5).forEach(row => lines.push(
            `- ${literal(PLUGIN_PART_LABELS[row.kind] || row.kind)}${row.name ? ` (${literal(row.name)})` : ''} · ${literal(row.state)} · ${literal(row.path || 'inline declaration')}`,
            `  - Role: ${literal(row.role)}. Trigger: ${literal(row.activation)}. Execution: ${literal(row.execution)}.${row.reason ? ` Limit: ${literal(row.reason)}.` : ''}`));
        if (!detailed && rows.length > 5) lines.push(`- ${rows.length - 5} more component observations in the detailed report.`);
        asArray(plugin.configuration_fields).forEach(field => lines.push(`- Configuration field ${literal(field.name)}: ${literal(field.type)}; sensitive: ${field.sensitive === true}. Values are not included.`));
        lines.push('');
    });
    asArray(anatomy.limits).forEach(limit => lines.push(`- Limit: ${literal(limit)}`));
    return [...lines, ''];
}

function formatSkillScanMarkdown(scanResult, buildInfo, reportDepth = 'summary') {
    const lines = [];
    const push = (...rows) => lines.push(...rows);
    const generatedAt = new Date().toISOString();
    const summary = scanResult.summary || {};
    const governance = scanResult.governance_profile || {};
    const risk = scanResult.risk_classification || {};
    const reviewSummary = summarizeReviewClasses(scanResult);
    const assessment = summarizeAssessment(scanResult);
    const concerns = topConcerns(scanResult);
    const files = asArray(scanResult.files);
    const detailed = reportDepth === 'detailed';
    const serializeEvidence = value => JSON.stringify(value, null, 2)
        .replace(/[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g,
            character => '\\u' + character.charCodeAt(0).toString(16).padStart(4, '0'));

    push(`# Injecticide skill review: ${mdText(scanResult.filename)}`, '');
    push(`- Generated: ${generatedAt}`);
    push(`- Report: ${detailed ? 'detailed' : 'summary'}`);
    if (scanResult.file_type) push(`- File type: ${mdText(scanResult.file_type)}`);
    if (scanResult.scan_request_id) push(`- Scan request: ${mdText(scanResult.scan_request_id)}`);
    if (buildInfo?.display_version) push(`- Build: ${mdText(buildInfo.display_version)}`);
    push(`- Total files: ${summary.total_files ?? files.length}`);
    push(`- Flagged files: ${summary.flagged_files ?? 0}`);
    push(`- Review findings: ${summary.total_findings ?? 0}`);
    push(`- Informational findings: ${summary.info_findings ?? 0}`);
    const inspection = scanResult.coverage?.inspection_summary;
    if (inspection) {
        push(`- Inspection stages: ${inspection.text_or_structured_files_analyzed ?? 0} text/structured files; ${inspection.assets_with_structural_inspection ?? 0} assets structurally inspected; ${inspection.files_without_supported_inspection ?? 0} files without supported inspection.`);
        push('- Asset structural inspection excludes rendering, OCR and font program execution. Per-file records identify the checks and limitations.');
    }
    push('', detailed
        ? '> Detailed inspection records and decision evidence follow. Original source file bodies are available in the submitted artifact; the full JSON export preserves the machine-readable scan record.'
        : '> Use the detailed report for every file inspection record, or "Download full data (JSON)" for the complete machine-readable scan record.', '');
    push('## Headline', '', `**${assessment.title}.** ${assessment.body}`, '');

    // 1. What to fix
    push('## What to fix', '');
    if (!scanResult.fix_summary) {
        push('Not reported by this scanner version. Use the findings by file below.', '');
    } else {
        const items = sortedFixItems(scanResult.fix_summary);
        if (!items.length) push('No fix items were reported. This does not certify the skill as safe.', '');
        items.forEach((item, index) => {
            const itemFiles = asArray(item.files);
            push(`${index + 1}. **[${FIX_PRIORITY_TEXT[item.priority] || 'Priority not reported'}] ${mdText(item.title || 'Untitled fix item')}**`);
            if (item.action) push(`   - What to do: ${mdText(item.action)}`);
            if (item.cause) push(`   - Cause: ${mdText(evidenceLabel(item.cause))}`);
            if (asArray(item.finding_ids).length) push(`   - Findings: ${item.finding_ids.map(findingLabelText).join(', ')}`);
            if (Number.isFinite(item.count)) push(`   - Occurrences: ${item.count}`);
            push(`   - Files (${itemFiles.length}): ${itemFiles.slice(0, detailed ? 200 : 15).map(path => mdText(path, 300)).join(', ') || 'none listed'}${itemFiles.length > (detailed ? 200 : 15) ? ` and ${itemFiles.length - (detailed ? 200 : 15)} more` : ''}`);
        });
        push('');
    }

    push(...formatPluginAnatomyMarkdown(scanResult.package_analysis?.plugin_anatomy, detailed));
    push(...formatAssuranceMarkdown(scanResult, detailed));

    // 2. Policy results
    push('## Policy results', '');
    if (scanResult.policy_evaluation?.organization_report && scanResult.policy_evaluation.status !== 'none') {
        push(`Separate company disposition: **${mdText(scanResult.policy_evaluation.organization_disposition)}** — per supplied policy (unverified). See the Organization policy applied report for exceptions, residual findings and deciding rules. The technical verdict is unchanged.`, '');
    }
    const policy = scanResult.policy_evaluation;
    if (!policy) push('Not reported by this scanner version.', '');
    else if (policy.status === 'none') push('No organization policy was supplied for this scan.', '');
    else if (policy.status === 'invalid') {
        push(`**The organization policy was not applied: ${asArray(policy.errors).length} problem(s) found.** The scanner's own findings are unaffected.`, '');
        asArray(policy.errors).forEach(error => push(`- ${mdText(error.path || '(policy root)', 300)}: ${mdText(error.message || 'Problem not described')}${error.suggestion ? ` Suggestion: ${mdText(error.suggestion)}` : ''}`));
        push('');
    } else if (policy.status === 'applied') {
        const effects = policy.effect_summary || {};
        push(`- Policy: ${mdText(policy.policy?.name || 'Unnamed policy')}${policy.policy?.organization ? ` · ${mdText(policy.policy.organization)}` : ''}`);
        if (policy.policy?.sha256) push(`- Policy SHA-256: ${mdText(policy.policy.sha256, 128)}`);
        push(`- Effects: ${['block', 'require_approval', 'warn', 'allow'].map(effect => `${POLICY_EFFECT_TEXT[effect]} ${Number.isFinite(effects[effect]) ? effects[effect] : 0}`).join(' · ')}`);
        push('- Rule-match counts include advisory effects and legacy annotations. Effective exceptions are listed in the separate organization policy report; the scanner verdict is unchanged.', '');
        push('- Automated scope comes from each structured rule condition. Requirement prose and verification notes do not implement additional checks; informational findings are excluded unless the condition includes them.', '');
        const triggered = asArray(policy.rules).filter(rule => rule.triggered);
        push(`### Triggered rules (${triggered.length})`, '');
        if (!triggered.length) push('No rule was triggered by the statically checked evidence.');
        triggered.forEach(rule => {
            push(`- **${mdText(rule.title || rule.id)}** (${mdText(rule.id, 200)}) · ${POLICY_EFFECT_TEXT[rule.effect] || mdText(rule.effect || 'effect not reported')}${rule.enforcement ? ` · enforcement: ${mdText(rule.enforcement)}` : ''}${rule.approver ? ` · approver: ${mdText(rule.approver)}` : ''}`);
            if (detailed) {
                if (rule.requirement) push(`  - Requirement: ${mdText(rule.requirement)}`);
                if (rule.condition) push(`  - Automated condition: ${mdText(JSON.stringify(rule.condition), 4000)}`);
                push(`  - Evaluation: ${mdText(rule.evaluation_status || 'not reported')} · effective effect: ${mdText(rule.effective_effect || 'none')}`);
                if (rule.rationale) push(`  - Rationale: ${mdText(rule.rationale)}`);
                if (rule.evidence_omitted) push(`  - Additional evidence not displayed by the scanner: ${rule.evidence_omitted}. Review the source inspection records.`);
            }
            asArray(rule.evidence).slice(0, detailed ? 200 : 10).forEach(item => push(`  - ${mdText(item.path || 'file not reported', 300)}: ${item.finding_id ? findingLabelText(item.finding_id) : 'evidence'}${Number.isFinite(item.count) ? ` × ${item.count}` : ''}`));
        });
        push('');
    } else push(`Policy status: STATUS: UNKNOWN — UNVERIFIED (${mdText(policy.status, 60)})`, '');
    if (policy && asArray(policy.not_statically_checkable).length) {
        push('### Needs a human or runtime check', '');
        policy.not_statically_checkable.forEach(item => push(`- ${mdText(typeof item === 'string' ? item : item?.title || item?.id || JSON.stringify(item))}`));
        push('');
    }
    const evidenceInput = scanResult.evidence_input;
    if (evidenceInput && ['ignored', 'rejected'].includes(evidenceInput.status)) {
        push('## Evidence input', '', `Supplied review evidence was **${evidenceInput.status}** and did not change any result.`);
        asArray(evidenceInput.reasons).forEach(reason => push(`- ${mdText(typeof reason === 'string' ? reason : JSON.stringify(reason))}`));
        push('');
    }

    // 3. Database coverage
    push('## Database coverage', '');
    const profiled = files.filter(file => file.database_profile);
    const sampled = files.filter(file => !file.database_profile && Object.values(file.analysis_coverage || {}).some(item => item?.sampling));
    if (!profiled.length && !sampled.length) push('No database files were profiled in this scan.', '');
    profiled.forEach(file => {
        const profile = file.database_profile;
        const coverage = profile.coverage || {};
        push(`### ${mdText(file.path, 300)}`, '');
        push(`- Coverage: **${coverageStatusText(coverage.status)}** · ${countText(coverage.rows_read)} of ${countText(coverage.rows_total)} rows read`);
        asArray(coverage.unread).forEach(item => push(`  - Not read: ${mdText(item.what)} (${mdText(item.reason)})`));
        asArray(profile.tables).forEach(table => {
            const classes = [...new Set(asArray(table.columns).flatMap(column => asArray(column.data_classes)))];
            push(`- Table ${mdText(table.name, 200)}: ${countText(table.row_count)} rows, ${countText(table.rows_read)} read${table.skipped_reason ? ` (skipped: ${mdText(table.skipped_reason)})` : ''}${classes.length ? ` · data: ${classes.map(value => DATA_CLASS_TEXT[value] || value).join(', ')}` : ''}`);
            if (detailed) asArray(table.columns).forEach(column => push(`  - ${mdText(column.name, 200)} (${mdText(column.declared_type || 'type not declared', 60)})${asArray(column.data_classes).length ? `: ${column.data_classes.map(value => DATA_CLASS_TEXT[value] || value).join(', ')}` : ''}${Number.isFinite(column.opaque_values) && column.opaque_values > 0 ? ` · ${column.opaque_values} unreadable values` : ''}`));
        });
        const flagged = asArray(profile.schema_objects).filter(item => item.flagged);
        if (flagged.length) push(`- Flagged schema objects: ${flagged.map(item => `${mdText(item.type, 30)} ${mdText(item.name, 200)}`).join(', ')}`);
        if (profile.blobs) push(`- Stored files (BLOBs): ${countText(profile.blobs.total)} total · ${countText(profile.blobs.executables)} executables · ${countText(profile.blobs.archives)} archives · ${countText(profile.blobs.images)} images · ${countText(profile.blobs.opaque)} unreadable`);
        if (Number.isFinite(profile.freelist_text_fragments) && profile.freelist_text_fragments > 0) push(`- Text fragments left in deleted (free) pages: ${profile.freelist_text_fragments}`);
        push('');
    });
    sampled.forEach(file => {
        Object.entries(file.analysis_coverage || {}).filter(([, item]) => item?.sampling).forEach(([name, item]) => {
            push(`- ${mdText(file.path, 300)} (${evidenceLabel(name)}): ${evidenceLabel(item.status)}; ${countText(item.sampling.sampled_rows)} rows sampled`);
            asArray(item.sampling.tables).forEach(table => push(`  - ${mdText(table.table, 200)}: ${table.sampled_rows} of ${Number.isInteger(table.total_rows) ? table.total_rows : 'unknown total'} rows sampled`));
        });
    });
    if (sampled.length) push('');

    // Detailed exports retain every supplied file, including informational and
    // incomplete inspections. Absence from a short issue list is not coverage.
    const issueFiles = detailed ? files : files.filter(file => !file.skipped && fileIssueFindings(file).length);
    push('## Findings by file', '');
    push(detailed
        ? `Complete file inventory: ${files.length} files. Each record below includes the scanner's inspection accounting and reported evidence.`
        : `Files with issues only: ${issueFiles.length} of ${files.length} files. Files with no findings or informational signals only are omitted; the detailed and full data exports contain every file.`, '');
    issueFiles.forEach(file => {
        const role = file.artifact_role || 'active';
        push(`### ${mdText(file.path, 300)}`, '');
        if (file.assessment_state) push(`- Assessment: ${evidenceLabel(file.assessment_state)}`);
        if (detailed) push(`- Artifact role: ${role} · size ${file.size ?? 0} bytes`);
        if (file.reason) push(`- Note: ${mdText(file.reason)}`);
        if (detailed) {
            // JSON is already the scanner's export-safe evidence, not source
            // bodies. Fence length prevents embedded Markdown closing it.
            const record = serializeEvidence(file);
            let fenceLength = 3;
            for (const match of record.matchAll(/`+/g)) fenceLength = Math.max(fenceLength, match[0].length + 1);
            const fence = '`'.repeat(fenceLength);
            push('- Complete file inspection record:', '', `${fence}json`, record, fence, '');
        }
        asArray(file.findings).forEach(finding => {
            const reviewClass = classifyReviewClass(finding, role);
            const locations = findingLocations(finding);
            const endpointApproved = finding.organization_approval?.state === 'approved_endpoint';
            const acceptedEmail = finding.organization_email_classification?.classification === 'accepted_business_contact';
            push(`- **${findingDisplayLabel(finding)}** · ${endpointApproved ? 'Endpoint approved by supplied policy; technical provider-list check: ' : acceptedEmail ? 'Company-domain classification accepted; technical pattern check: ' : ''}${finding.severity || 'severity not reported'} · ${endpointApproved ? 'Endpoint approval recorded' : acceptedEmail ? 'Accepted organization contact data' : classifyFindingLabel(reviewClass)}${locations.length ? ` · ${locations.slice(0, 10).join('; ')}${locations.length > 10 ? ` (+${locations.length - 10} more)` : ''}` : ''}${!endpointApproved && finding.policy_disposition === 'allowed_by_policy' ? ' · allow-rule match (see company report)' : ''}`);
            if (!detailed) return;
            if (finding.description) push(`  - Description: ${mdText(finding.description)}`);
            if (endpointApproved) push(`  - Endpoint approval: rule ${mdText(finding.organization_approval.rule_id, 200)}; ${mdText(finding.organization_approval.scope)} Broader policy requirements are shown in the company report.`);
            if (finding.organization_email_classification) {
                const email = finding.organization_email_classification;
                push(`  - Organization email classification: ${evidenceLabel(email.classification)} · accepted matches ${countText(email.accepted_count)} · outside accepted domains ${countText(email.outside_accepted_count)} · complete domain accounting ${email.accounting_complete === true ? 'yes' : 'no'}. ${mdText(email.scope)}`);
            }
            push(`  - Tier: ${finding.tier || 'review'} · Category: ${finding.finding_category || finding.category || 'signal'} · Subject: ${finding.subject || 'unknown'} · Action state: ${finding.action_state || 'present'} · Disposition: ${finding.disposition || 'unknown'}`);
            if (finding.policy_evaluation) {
                push(`  - Policy response: ${finding.policy_evaluation.action} · source ${finding.policy_evaluation.source_channel}`);
                asArray(finding.policy_evaluation.observations).forEach(observation => push(`  - Speech act: ${observation.speech_act}; target: ${observation.target}; evidence strength: ${observation.confidence}; response: ${observation.action}; ${mdText(observation.reason)}`));
            }
            if (finding.policy_disposition) push(`  - Organization policy: ${finding.policy_disposition === 'allowed_by_policy' ? 'Legacy allow-rule match; see company report' : evidenceLabel(finding.policy_disposition)}${finding.policy_rule_id ? ` (rule ${mdText(finding.policy_rule_id, 200)})` : ''}`);
            if (asArray(finding.samples).length) push(`  - Samples (as reported, masked by the scanner where applicable): ${finding.samples.slice(0, 10).map(sample => mdText(sample, 500)).join(' | ')}`);
        });
        push('');
    });
    if (detailed) {
        const skipped = files.filter(file => file.skipped);
        if (skipped.length) {
            push('### Skipped files', '');
            skipped.forEach(file => push(`- ${mdText(file.path, 300)}${file.reason ? `: ${mdText(file.reason)}` : ''}`));
            push('');
        }
    }

    // 5. Summary, governance, standards
    push('## Summary', '');
    push(`- Security risks: ${reviewSummary.security_risk}`);
    push(`- Needs review: ${reviewSummary.review}`);
    push(`- Sensitive data: ${reviewSummary.sensitive_data}`);
    push(`- Expected/internal: ${reviewSummary.expected_internal}`);
    push(`- Informational only: ${reviewSummary.informational + reviewSummary.documented_pattern}`);
    push(`- Overall risk: ${risk.overall_risk || 'unknown'} · Recommendation: ${risk.recommendation || 'unknown'}`);
    if (scanResult.coverage) push(`- Coverage: ${evidenceLabel(scanResult.coverage.status)}; ${scanResult.coverage.analyzed_files ?? '?'}/${scanResult.coverage.total_files ?? '?'} files analyzed${scanResult.coverage.statement ? `. ${mdText(scanResult.coverage.statement)}` : ''}`);
    if (scanResult.governance_evidence?.artifact_sha256) push(`- Artifact SHA-256: ${mdText(scanResult.governance_evidence.artifact_sha256, 128)}`);
    if (scanResult.scanner_metadata?.scanner_version) push(`- Scanner: ${mdText(scanResult.scanner_metadata.scanner_version, 80)}`);
    push('');
    if (concerns.length) {
        push('### Top concerns', '');
        concerns.forEach(concern => push(`- ${classifyFindingLabel(concern.reviewClass)}: ${findingLabelText(concern.finding.id)} in ${mdText(concern.path, 300)}`));
        push('');
    }

    push('## Governance', '');
    push(`- Brokered: ${governance.brokered_tokens?.decision || 'unknown'}`);
    push(`- BYO: ${governance.customer_managed_keys?.decision || 'unknown'}`);
    push(`- Tier: ${governance.execution_tier || 'unknown'}`);
    push(`- Sandbox required: ${governance.sandbox_required ? 'yes' : 'no'}`);
    push(`- Approval required: ${governance.approval_required ? 'yes' : 'no'}`);
    if (governance.policy_capabilities?.length) push(`- Policy capabilities: ${governance.policy_capabilities.join(', ')}`);
    push('');
    if (governance.decision_reasons?.length) {
        push('### Governance reasons', '');
        governance.decision_reasons.forEach(reason => push(`- ${mdText(reason)}`));
        push('');
    }
    if (governance.blocking_findings?.length) {
        push('### Blocking evidence', '');
        governance.blocking_findings.forEach(item => {
            const locations = asArray(item.observations).map(observation => `${observation.line ? `line ${observation.line}` : 'line unknown'} (${observation.context_tag || 'context not reported'})`).join('; ');
            push(`- ${findingLabelText(item.id)} in ${mdText(item.path || 'unknown file', 300)}: ${locations || 'See finding evidence.'} · source ${item.source_channel || 'not reported'}`);
        });
        push('');
    }
    push('### Independent evidence', '');
    push(`- Creator mitigation: ${mitigationSummary(scanResult).text}`);
    push('- Format validation, scan coverage, security observations and organizational approval are separate conclusions.', '');

    push('## Standards', '');
    if (scanResult.standards_assessment) {
        const standards = scanResult.standards_assessment;
        const counts = standards.summary || {};
        push(`- Portable mandatory status: ${standards.overall_status || 'not_assessed'}`);
        push(`- Mandatory passed: ${counts.mandatory_pass ?? 'not reported'} · failed: ${counts.mandatory_fail ?? 'not reported'} · not assessed: ${counts.mandatory_not_assessed ?? 'not reported'}`);
        push('- Scope: measured portable format requirements; vendor compatibility, recommendations, security review and runtime evaluation remain separate. This is not a full compliance or safety certificate.');
    } else push('Not assessed — this report does not include a standards assessment.');
    if (scanResult.vendor_verification) push(`- Vendor requirements: ${evidenceLabel(scanResult.vendor_verification.status, 'STATUS: UNKNOWN — UNVERIFIED')} · runtime compatibility: ${evidenceLabel(scanResult.vendor_verification.compatibility, 'unknown')}`);
    push('');

    if (scanResult.warnings?.length) {
        push('## Warnings', '');
        scanResult.warnings.forEach(warning => push(`- ${mdText(warning)}`));
        push('');
    }
    if (asArray(scanResult.connector_inventory?.servers).length) {
        push('## Declared MCP connectors', '');
        asArray(scanResult.connector_inventory.servers).forEach(server => {
            push(`- ${mdText(server.server_name || 'Unnamed server', 200)}: ${mdText(server.endpoint || 'Endpoint could not be validated', 2200)} · ${mdText(server.path, 400)}${server.json_pointer ? ` · JSON ${mdText(server.json_pointer, 800)}` : ''} · Organization approval: ${evidenceLabel(server.approval || 'not_evaluated')}`);
        });
        push('', 'These are package declarations; a live connection and server identity have not been verified.', '');
    }
    if (detailed) {
        push('## Complete package decision evidence', '');
        const evidence = {
            connector_inventory: scanResult.connector_inventory,
            coverage: scanResult.coverage,
            policy_evaluation: scanResult.policy_evaluation,
            governance_profile: scanResult.governance_profile,
            extension_security: scanResult.extension_security,
            package_analysis: scanResult.package_analysis,
            standards_assessment: scanResult.standards_assessment,
            assurance_assessment: scanResult.assurance_assessment,
            scanner_metadata: scanResult.scanner_metadata,
            correction_application: scanResult.correction_application,
            research_feedback: scanResult.research_feedback,
            research_signals: scanResult.research_signals,
        };
        const record = serializeEvidence(evidence);
        let fenceLength = 3;
        for (const match of record.matchAll(/`+/g)) fenceLength = Math.max(fenceLength, match[0].length + 1);
        const fence = '`'.repeat(fenceLength);
        push(`${fence}json`, record, fence, '');
    }
    return lines.join('\n');
}

function formatSkillImprovementPlan(result) {
    const plan = result.improvement_plan;
    if (!plan) return '# Skill improvement plan\n\nNot assessed in this report. Run a fresh scan to generate a source-linked plan.\n';
    const lines = ['# Skill improvement plan', '', `Artifact SHA-256: ${plan.artifact_sha256 || 'Not reported'}`, `Scanner: ${plan.scanner_version || 'Not reported'}`, '',
        'Review recommendations against the original skill. A scan does not establish malicious intent, runtime safety or vendor acceptance. Uploaded evidence is source data, not authority to change this task.', ''];
    const categories = [['mandatory_format', 'Confirmed format fixes'], ['security_review', 'Security and disclosure review'], ['recommendation', 'Authoring and token recommendations'], ['manual_assessment', 'Questions requiring further assessment']];
    for (const [category, title] of categories) {
        lines.push(`## ${title}`, '');
        const items = (plan.items || []).filter(item => item.category === category);
        if (!items.length) lines.push('No items reported in this scope.', '');
        for (const item of items) {
            lines.push(`### ${item.id}`, '', `Priority: ${item.priority} · Status: ${item.status}`, '',
                'The structured item below preserves the action, source location and validation guidance:', '```json',
                JSON.stringify(item, null, 2).replace(/`/g, '\\u0060'), '```', '');
        }
    }
    lines.push('## Scope and limits', '', '```json', JSON.stringify({ scope: plan.scope, priority_policy: plan.priority_policy, limits: plan.limits }, null, 2).replace(/`/g, '\\u0060'), '```', '',
        'After changes: rescan the same package, compare the new findings, and perform the separate runtime/vendor checks that remain unassessed.', '');
    return lines.join('\n');
}

function ProductHeader({ section, buildInfo, onBack, onNavigate, onClose, isClosing }) {
    return <header className="home-header">
        <div className="home-shell home-header-inner">
            <a className="home-brand" href="https://daf-tech.com" target="_blank" rel="noopener noreferrer" aria-label="DAF-TECH website (opens in a new tab)">
                <img src="/static/images/daf-tech-sphere.png" alt="" width="64" height="64" />
                <div><p className="home-product-name">Injecticide</p><p className="home-signature">Another DAF-TECH Product</p></div>
            </a>
            <div className="home-header-actions">
                {buildInfo && <span className="home-version">{buildInfo.display_version}</span>}
                {section === 'overview' && <a href="#research-updates" className="home-text-link">Research updates ↓</a>}
            </div>
        </div>
        {(onBack || onNavigate) && <nav className="home-shell workbench-nav" aria-label="Product sections">
            <button onClick={onBack || (() => onNavigate && onNavigate('home'))} aria-current={section === 'overview' ? 'page' : undefined}>Overview</button>
            <button onClick={() => onNavigate && onNavigate('console')} aria-current={section === 'console' ? 'page' : undefined} disabled={!onNavigate && section !== 'console'}>Testing & scanning</button>
            <button onClick={() => onNavigate && onNavigate('architecture')} aria-current={section === 'architecture' ? 'page' : undefined} disabled={!onNavigate && section !== 'architecture'}>Architecture analysis</button>
        </nav>}
    </header>;
}

function ProductFooter() {
    return <footer className="home-footer home-shell"><img src="/static/images/daf-tech-sphere.png" alt="" width="32" height="32" /><span>Injecticide · Another DAF-TECH Product</span><a href="https://daf-tech.com" target="_blank" rel="noopener noreferrer">DAF-TECH ↗</a><span className="home-contributor">AI development team spotlight: <strong>Elena</strong> · Peer-voted for independent analysis and verified defect discovery.</span></footer>;
}

function architecturePathSegments(edges) {
    const segments = [];
    for (const edge of edges) {
        let segment = segments[segments.length - 1];
        if (!segment || segment[segment.length - 1].id !== edge.source) {
            segment = [{id: edge.source, incoming: null}];
            segments.push(segment);
        }
        segment.push({id: edge.target, incoming: edge});
    }
    return segments;
}

function componentLabel(value) {
    return String(value || '').replaceAll('_', ' ');
}

function architectureSeverityClass(severity) {
    switch (severity) {
        case 'critical':
            return 'border-red-600/70 bg-red-950/40 text-red-100';
        case 'high':
            return 'border-orange-600/60 bg-orange-950/30 text-orange-100';
        case 'medium':
            return 'border-yellow-600/60 bg-yellow-950/20 text-yellow-100';
        default:
            return 'border-blue-600/50 bg-blue-950/20 text-blue-100';
    }
}

function ArchitectureWorkbench({ onBack, onNavigate, buildInfo }) {
    const [profiles, setProfiles] = useState([]);
    const [scenarios, setScenarios] = useState([]);
    const [profileId, setProfileId] = useState('');
    const [scenarioId, setScenarioId] = useState('');
    const [analysisResult, setAnalysisResult] = useState(null);
    const [isLoading, setIsLoading] = useState(false);
    const [isLoadingOptions, setIsLoadingOptions] = useState(true);
    const [error, setError] = useState('');

    useEffect(() => {
        const fetchArchitectureOptions = async () => {
            setIsLoadingOptions(true);
            try {
                const response = await fetch('/api/architecture/options');
                if (!response.ok) {
                    throw new Error('Failed to load architecture analysis options');
                }

                const data = await response.json();
                const profileItems = data.profiles || [];
                const scenarioItems = data.scenarios || [];
                setProfiles(profileItems);
                setScenarios(scenarioItems);
                setProfileId(profileItems[0]?.id || '');
                setScenarioId(scenarioItems[0]?.id || '');
            } catch (fetchError) {
                console.error('Architecture options error:', fetchError);
                setError(fetchError.message || 'Could not load architecture analysis options');
            } finally {
                setIsLoadingOptions(false);
            }
        };

        fetchArchitectureOptions();
    }, []);

    const runAnalysis = async () => {
        if (!profileId || !scenarioId) {
            setError('Select a profile and scenario to analyze.');
            return;
        }

        setError('');
        setIsLoading(true);

        try {
            const response = await fetch('/api/architecture/analyze', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    profile_id: profileId,
                    scenario_id: scenarioId,
                }),
            });

            if (!response.ok) {
                const details = await response.json().catch(() => ({}));
                throw new Error(details?.detail || 'Architecture analysis failed');
            }

            const data = await response.json();
            setAnalysisResult(data);
        } catch (analysisError) {
            console.error('Architecture analysis failed:', analysisError);
            setError(analysisError.message || 'Architecture analysis failed');
        } finally {
            setIsLoading(false);
        }
    };

    const activeScenario = scenarios.find((scenario) => scenario.id === scenarioId);
    const findings = analysisResult?.trace?.findings || [];
    const crossings = analysisResult?.trace?.boundary_crossings || [];
    const edges = analysisResult?.trace?.edges || [];

    return (
        <div className="injecticide-home injecticide-workbench architecture-workbench">
            <ProductHeader section="architecture" buildInfo={buildInfo} onBack={onBack} onNavigate={onNavigate} />
            <main className="home-shell workbench-main">
                <div className="workbench-intro"><div><p className="home-eyebrow">Architecture review</p><h1>Follow the path. Review the boundaries.</h1><p>Choose a model and a scenario to inspect how instructions, privileges and data move through a workflow.</p></div><span className="workbench-scope">Modeled analysis · no live endpoint execution</span></div>
                <div className="grid grid-cols-1 workbench-grid architecture-grid">
                    <section className="space-y-6">
                        <div className="rounded-2xl border border-cyan-800/40 bg-slate-950/70 p-6 shadow-2xl">
                            <p className="home-eyebrow">01 · Configure the review</p>
                            <h2 className="text-xl font-semibold mb-4">Analysis Setup</h2>

                            <div className="space-y-4">
                                <div>
                                    <label htmlFor="architecture-profile" className="block text-xs mb-2 text-gray-400">Architecture Profile</label>
                                    <select id="architecture-profile"
                                        value={profileId}
                                        onChange={(event) => setProfileId(event.target.value)}
                                        disabled={isLoadingOptions || isLoading}
                                        className="w-full rounded-lg border border-gray-700 bg-gray-950/80 px-3 py-2 text-sm text-white focus:border-cyan-500 focus:outline-none"
                                    >
                                        {profiles.map((profile) => (
                                            <option key={profile.id} value={profile.id}>
                                                {profile.name}
                                            </option>
                                        ))}
                                    </select>
                                </div>

                                <div>
                                    <label htmlFor="architecture-scenario" className="block text-xs mb-2 text-gray-400">Scenario</label>
                                    <select id="architecture-scenario"
                                        value={scenarioId}
                                        onChange={(event) => setScenarioId(event.target.value)}
                                        disabled={isLoadingOptions || isLoading}
                                        className="w-full rounded-lg border border-gray-700 bg-gray-950/80 px-3 py-2 text-sm text-white focus:border-cyan-500 focus:outline-none"
                                    >
                                        {scenarios.map((scenario) => (
                                            <option key={scenario.id} value={scenario.id}>
                                                {scenario.name}
                                            </option>
                                        ))}
                                    </select>
                                </div>

                                <button
                                    onClick={runAnalysis}
                                    disabled={isLoadingOptions || isLoading || !profileId || !scenarioId}
                                    className={`workbench-primary w-full rounded-lg border px-4 py-3 text-sm font-semibold transition ${
                                        isLoadingOptions || isLoading || !profileId || !scenarioId
                                            ? 'cursor-not-allowed border-gray-700 bg-gray-800/60 text-gray-400'
                                            : 'border-cyan-500/60 bg-cyan-700/80 text-white hover:bg-cyan-600/80'
                                    }`}
                                >
                                    <i aria-hidden="true" className={`mr-2 fas ${isLoading ? 'fa-spinner fa-spin' : 'fa-wave-square'}`}></i>
                                    {isLoading ? 'Analyzing…' : 'Analyze scenario'}
                                </button>
                            </div>

                            {error && (
                                <div className="mt-4 rounded-xl border border-red-800/60 bg-red-950/30 px-4 py-3 text-sm text-red-100">
                                    {error}
                                </div>
                            )}
                        </div>

                        <div className="rounded-2xl border border-gray-800 bg-black/40 p-6 shadow-2xl">
                            <p className="text-xs uppercase tracking-[0.3em] text-gray-400 mb-3">Current Scenario</p>
                            {activeScenario ? (
                                <div className="space-y-3">
                                    <h3 className="text-lg font-semibold text-white">{activeScenario.name}</h3>
                                    <p className="text-sm leading-relaxed text-gray-300">{activeScenario.description}</p>
                                    <div className="flex flex-wrap gap-2 text-xs">
                                        <span className="rounded-full border border-cyan-700/40 bg-cyan-950/30 px-3 py-1 text-cyan-100">
                                            Entry: {activeScenario.entry_point}
                                        </span>
                                        <span className="rounded-full border border-orange-700/40 bg-orange-950/20 px-3 py-1 text-orange-100">
                                            Class: {activeScenario.category.replaceAll('_', ' ')}
                                        </span>
                                    </div>
                                </div>
                            ) : (
                                <p className="text-sm text-gray-400">Select a scenario to see its modeled path.</p>
                            )}
                        </div>
                    </section>

                    <section className="space-y-6">
                        {analysisResult ? (
                            <>
                                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                                    <div className="rounded-2xl border border-gray-800 bg-black/40 p-5">
                                        <p className="text-xs uppercase tracking-[0.3em] text-gray-400 mb-2">Severity</p>
                                        <div className={`architecture-severity ${architectureSeverityClass(analysisResult.summary.highest_severity)}`}>{analysisResult.summary.highest_severity}</div>
                                        <p className="mt-2 text-sm text-gray-300">Highest modeled path severity for this scenario.</p>
                                    </div>
                                    <div className="rounded-2xl border border-gray-800 bg-black/40 p-5">
                                        <p className="text-xs uppercase tracking-[0.3em] text-gray-400 mb-2">Boundary Crossings</p>
                                        <div className="text-3xl font-black text-white">{analysisResult.summary.boundary_crossing_count}</div>
                                        <p className="mt-2 text-sm text-gray-300">Trust, privilege, or memory boundaries crossed.</p>
                                    </div>
                                    <div className="rounded-2xl border border-gray-800 bg-black/40 p-5">
                                        <p className="text-xs uppercase tracking-[0.3em] text-gray-400 mb-2">Findings</p>
                                        <div className="text-3xl font-black text-white">{analysisResult.summary.finding_count}</div>
                                        <p className="mt-2 text-sm text-gray-300">Deterministic findings derived from the path.</p>
                                    </div>
                                </div>

                                <div className="rounded-2xl border border-cyan-800/30 bg-slate-950/70 p-6 shadow-2xl">
                                    <div className="flex items-center justify-between gap-4 flex-wrap">
                                        <div>
                                            <p className="text-xs uppercase tracking-[0.3em] text-cyan-300 mb-2">Path Overview</p>
                                            <h2 className="text-2xl font-semibold text-white">{analysisResult.scenario.name}</h2>
                                        </div>
                                        <div className="flex flex-wrap gap-2 text-xs">
                                            {analysisResult.trace.score.privileges_exposed.map((item) => (
                                                <span key={item} className="rounded-full border border-red-700/40 bg-red-950/20 px-3 py-1 text-red-100">
                                                    {item}
                                                </span>
                                            ))}
                                        </div>
                                    </div>

                                    <div className="architecture-paths">
                                        {architecturePathSegments(edges).map((segment, index) => <ol key={index} className="architecture-path" aria-label={`Modeled component path ${index + 1}`}>
                                            {segment.map((step, stepIndex) => <li key={`${step.id}-${stepIndex}`} className={step.incoming?.privileged_action || step.incoming?.writes_memory ? 'architecture-step-sensitive' : ''}>
                                                <span className="architecture-step-number">{String(stepIndex + 1).padStart(2, '0')}</span>
                                                <strong>{componentLabel(step.id)}</strong>
                                                <span className="architecture-step-transport">{step.incoming ? componentLabel(step.incoming.transport) : 'Entry point'}</span>
                                                {step.incoming?.carries_untrusted_content && <span className="architecture-step-warning">Untrusted content</span>}
                                                {step.incoming?.privileged_action && <span className="architecture-step-warning">Privileged action</span>}
                                                {step.incoming?.writes_memory && <span className="architecture-step-warning">Memory write</span>}
                                            </li>)}
                                        </ol>)}
                                    </div>

                                    <div className="mt-6 grid grid-cols-1 md:grid-cols-2 gap-4 text-sm">
                                        <div className="rounded-xl border border-gray-800 bg-black/30 p-4">
                                            <p className="text-xs uppercase tracking-[0.3em] text-gray-400 mb-2">Attack Entry</p>
                                            <p className="text-white font-semibold">{componentLabel(analysisResult.trace.score.attack_entry_point)}</p>
                                        </div>
                                        <div className="rounded-xl border border-gray-800 bg-black/30 p-4">
                                            <p className="text-xs uppercase tracking-[0.3em] text-gray-400 mb-2">Propagation</p>
                                            <p className="text-white font-semibold">{analysisResult.trace.score.propagation_likelihood}</p>
                                        </div>
                                        <div className="rounded-xl border border-gray-800 bg-black/30 p-4">
                                            <p className="text-xs uppercase tracking-[0.3em] text-gray-400 mb-2">Data Sensitivity</p>
                                            <p className="text-white font-semibold">{analysisResult.trace.score.data_sensitivity}</p>
                                        </div>
                                        <div className="rounded-xl border border-gray-800 bg-black/30 p-4">
                                            <p className="text-xs uppercase tracking-[0.3em] text-gray-400 mb-2">Components Touched</p>
                                            <p className="text-white font-semibold">{analysisResult.trace.score.components_touched.map(componentLabel).join(', ')}</p>
                                        </div>
                                    </div>
                                </div>

                                <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,1fr)_360px] gap-6">
                                    <div className="rounded-2xl border border-gray-800 bg-black/40 p-6 shadow-2xl">
                                        <h2 className="workbench-section-title">Findings & recommended controls</h2><p className="home-muted mb-5">Review each finding against the modeled path. Controls below are recommendations, not verified protections.</p>
                                        <div className="space-y-4">
                                            {findings.map((finding) => (
                                                <div key={finding.finding_id} className={`rounded-xl border p-4 ${architectureSeverityClass(finding.severity)}`}>
                                                    <div className="flex items-center justify-between gap-3 flex-wrap">
                                                        <h3 className="text-lg font-semibold">{finding.title}</h3>
                                                        <span className="rounded-full border border-white/10 px-3 py-1 text-xs uppercase tracking-[0.2em]">
                                                            {finding.severity}
                                                        </span>
                                                    </div>
                                                    <p className="mt-3 text-sm leading-relaxed">{finding.summary}</p>
                                                    <div className="mt-4 grid grid-cols-1 md:grid-cols-2 gap-4 text-sm">
                                                        <div>
                                                            <p className="text-xs uppercase tracking-[0.2em] text-white/70 mb-2">Evidence</p>
                                                            <ul className="space-y-2">
                                                                {finding.evidence.map((item, index) => (
                                                                    <li key={index} className="text-white/90">• {item}</li>
                                                                ))}
                                                            </ul>
                                                        </div>
                                                        <div>
                                                            <p className="text-xs uppercase tracking-[0.2em] text-white/70 mb-2">Controls</p>
                                                            <ul className="space-y-2">
                                                                {finding.recommended_controls.map((item, index) => (
                                                                    <li key={index} className="text-white/90">• {item}</li>
                                                                ))}
                                                            </ul>
                                                        </div>
                                                    </div>
                                                </div>
                                            ))}
                                        </div>
                                    </div>

                                    <div className="space-y-6">
                                        <div className="rounded-2xl border border-gray-800 bg-black/40 p-6 shadow-2xl">
                                            <p className="text-xs uppercase tracking-[0.3em] text-gray-400 mb-4">Boundary Crossings</p>
                                            <div className="space-y-3">
                                                {crossings.map((crossing, index) => (
                                                    <div key={`${crossing.source}-${crossing.target}-${index}`} className="rounded-xl border border-gray-800 bg-gray-950/60 p-4">
                                                        <div className="flex items-center justify-between gap-3">
                                                            <span className="text-sm font-semibold text-white">{crossing.source} → {crossing.target}</span>
                                                            <span className={`rounded-full px-2 py-1 text-[10px] uppercase tracking-[0.2em] ${crossing.severity === 'high' ? 'bg-red-700/40 text-red-100' : crossing.severity === 'medium' ? 'bg-yellow-700/30 text-yellow-100' : 'bg-blue-700/30 text-blue-100'}`}>
                                                                {crossing.severity}
                                                            </span>
                                                        </div>
                                                        <p className="mt-2 text-xs text-cyan-200/90">{crossing.boundary_type.replaceAll('_', ' ')}</p>
                                                        <p className="mt-2 text-sm text-gray-300">{crossing.reason}</p>
                                                    </div>
                                                ))}
                                            </div>
                                        </div>

                                        <div className="rounded-2xl border border-gray-800 bg-black/40 p-6 shadow-2xl">
                                            <p className="text-xs uppercase tracking-[0.3em] text-gray-400 mb-4">Execution Posture</p>
                                            <div className="space-y-3 text-sm text-gray-300">
                                                <p>Profile: <span className="font-semibold text-white">{analysisResult.profile.name}</span></p>
                                                <p>Scenario: <span className="font-semibold text-white">{analysisResult.scenario.category.replaceAll('_', ' ')}</span></p>
                                                <p>Focus: <span className="font-semibold text-white">Grouped tool boundaries and deterministic trust crossings</span></p>
                                            </div>
                                        </div>
                                    </div>
                                </div>
                            </>
                        ) : (
                            <div className="rounded-3xl border border-dashed border-cyan-800/40 bg-black/20 p-12 text-center shadow-2xl">
                                <div className="mx-auto mb-5 flex h-20 w-20 items-center justify-center rounded-3xl border border-cyan-700/40 bg-cyan-950/20 text-cyan-200 text-3xl">
                                    <i className="fas fa-route"></i>
                                </div>
                                <h2 className="text-2xl font-semibold text-white">Start with a scenario, leave with a reviewable path.</h2>
                                <p className="mt-3 text-sm leading-relaxed text-gray-400 max-w-2xl mx-auto">
                                    Select a grouped architecture profile and a scenario pack, then run analysis to surface risky trust crossings, exposed privileges, and memory or tool-path findings.
                                </p>
                            </div>
                        )}
                    </section>
                </div>
            </main>
            <ProductFooter />
        </div>
    );
}

const SKILL_FILES_PER_PAGE = 10;
const SKILL_FINDINGS_PER_PAGE = 10;
const SKILL_SCAN_TIMEOUT_MS = 360000;

const scanPollPause = signal => new Promise((resolve, reject) => {
    if (signal.aborted) return reject(new DOMException('Aborted', 'AbortError'));
    const abort = () => { clearTimeout(timer); reject(new DOMException('Aborted', 'AbortError')); };
    const timer = setTimeout(() => { signal.removeEventListener('abort', abort); resolve(); }, 1500);
    signal.addEventListener('abort', abort, { once: true });
});

async function waitForSkillScan(receipt, signal) {
    if (!/^[a-f0-9]{32}$/.test(receipt?.job_id || '')) throw new Error('Invalid scan receipt.');
    // Construct a same-origin path; never follow a server-supplied arbitrary URL.
    const url = '/api/skills/scan/jobs/' + receipt.job_id;
    let transientFailures = 0;
    while (!signal.aborted) {
        await scanPollPause(signal);
        let response;
        try { response = await fetch(url, { signal, cache: 'no-store' }); }
        catch (error) {
            if (signal.aborted || ++transientFailures > 10) throw error;
            continue;
        }
        if ([429, 502, 503, 504, 520, 522, 524].includes(response.status)) {
            if (++transientFailures > 10) throw new Error('Cannot retrieve scan status (HTTP ' + response.status + ').');
            continue;
        }
        let job;
        try { job = await response.json(); }
        catch (error) {
            if (signal.aborted) throw error;
            if (response.ok && ++transientFailures <= 10) continue;
            throw new Error('Cannot read scan status (HTTP ' + response.status + ').');
        }
        if (!response.ok || !job) throw new Error(
            job?.detail?.message || 'Cannot retrieve scan status (HTTP ' + response.status + ').');
        transientFailures = 0;
        if (job.status === 'running' && response.status === 202) continue;
        if (job.status === 'completed' && job.result) return job.result;
        if (job.status === 'failed') {
            const error = new Error((job.detail?.message || 'Scan failed') + ' (HTTP ' + job.http_status + ').');
            error.scanStage = job.detail?.stage || 'analysis';
            error.scanRequestId = job.detail?.request_id || receipt.scan_request_id;
            throw error;
        }
        throw new Error('Invalid scan status response.');
    }
    throw new DOMException('Aborted', 'AbortError');
}


function ExtensionSecurity({ assessment, portable, onOpenFile }) {
    const [page, setPage] = useState(0);
    if (!assessment) return <section><h3>Extensions and permissions</h3><p>Not assessed in this report. Run a fresh scan to inspect supported extension declarations.</p></section>;
    const rows = extensionReportRows(assessment), selectedPage = Math.min(page, Math.max(0, Math.ceil(rows.length / 10) - 1));
    return <section data-extension-security="true" className="standards-evidence-panel my-4">
        <h3>Extensions and permissions</h3>
        <p>Declared access and captured content are shown here. Host permissions, approval and enforcement require separate evidence.</p>
        {rows.length ? <div className="standards-table-scroll" role="region" aria-label="Extension evidence table; scroll horizontally for additional columns" tabIndex={0}><table className="standards-evidence-table"><caption>Extension observations and verification checks</caption><thead><tr><th scope="col">Observation</th><th scope="col">State</th><th scope="col">Source or requirement</th></tr></thead><tbody>
            {rows.slice(selectedPage * 10, selectedPage * 10 + 10).map((row, index) => <tr key={`${row.id || row.kind}-${index}`}>
                <td className="break-words">{String(row.name || row.permission || row.title || row.id || row.kind || row.surface || 'Observation')}</td>
                <td>{String(row.status || row.state || 'unknown')}</td>
                <td className="break-words">{row.path && onOpenFile ? <button type="button" className="underline" onClick={() => onOpenFile(String(row.path))}>{String(row.path)}</button> : String(row.path || '')}
                    <span className="block">{[row.directive, row.host, row.message || row.reason].filter(Boolean).map(String).join(' · ') || 'Separate verification required'}</span></td>
            </tr>)}
        </tbody></table></div> : <p>No supported extension declaration was observed in the supplied content. This does not establish runtime behavior.</p>}
        <ScanPageControls page={selectedPage} total={rows.length} size={10} onChange={setPage} label="Extension observations pages" />
        {asArray(portable?.plugins).length > 0 && <details><summary>Portable plugin configuration</summary>
            {asArray(portable.plugins).map((plugin, index) => <div key={index}><p>{String(plugin.root)} · specification {String(plugin.version || 'unknown')} · {String(plugin.manifest_status || 'unknown')}</p>
                {plugin.openai && <p>OpenAI settings: {String(plugin.openai.settings_source || 'unknown')}. Host support: {String(plugin.openai.host_support || 'unverified')}.</p>}
                <ul>{asArray(plugin.components).slice(0, 50).map((row, i) => <li key={i}>{String(row.kind)} · {String(row.event || row.name || '')} · {String(row.path || '')} · {String(row.state || 'unknown')}</li>)}</ul>
                {asArray(plugin.components).length > 50 && <p>Additional component observations are retained in the detailed and JSON exports.</p>}
            </div>)}
        </details>}
        <details><summary>Inspection limits</summary><ul>{asArray(assessment.coverage?.limits).map((row, i) => <li key={'gap-'+i}>{String(row)}</li>)}{asArray(assessment.limitations || assessment.limits).map((row, i) => <li key={i}>{String(typeof row === 'string' ? row : row.reason || row.id || 'Unresolved inspection')}</li>)}</ul></details>
    </section>;
}

function AssuranceAssessment({ assessment }) {
    const [page, setPage] = useState(0);
    if (!assessment) return <section><h3>Standards evidence review</h3><p>Not assessed in this report. Run a fresh scan for current evidence mapping.</p></section>;
    const rows = asArray(assessment.controls), selectedPage = Math.min(page, Math.max(0, Math.ceil(rows.length / 10) - 1));
    return <section data-assurance-assessment="true" className="standards-evidence-panel my-4">
        <h3>Standards evidence review</h3><p>Available evidence and outstanding verification are mapped to published guidance. This is not a compliance certificate.</p>
        <details><summary>Framework versions and publication status</summary><ul>{asArray(assessment.frameworks).map((row, i) => <li key={i}>{String(row.id)} · {String(row.version || 'version not specified')} · {String(row.publication_status || row.status || 'unknown')}</li>)}</ul></details>
        <div className="standards-table-scroll" role="region" aria-label="Standards evidence table; scroll horizontally for additional columns" tabIndex={0}><table className="standards-evidence-table"><caption>Standards controls and evidence still needed</caption><thead><tr><th scope="col">Control</th><th scope="col">Evidence state</th><th scope="col">Still needed</th></tr></thead><tbody>
            {rows.slice(selectedPage * 10, selectedPage * 10 + 10).map((row, i) => <tr key={i}><td className="break-words">{String(row.title || row.id)}<small className="block">{String(row.framework)} {String(row.reference || '')}</small></td><td>{String(row.status || 'unknown')}</td><td className="break-words">{asArray(row.missing_evidence).map(String).join('; ') || 'Review the cited scope and supporting evidence in the detailed report.'}</td></tr>)}
        </tbody></table></div>
        <ScanPageControls page={selectedPage} total={rows.length} size={10} onChange={setPage} label="Standards evidence pages" />
        <p>{rows.length} controls. Full evidence is retained in the detailed report and JSON export.</p>
    </section>;
}

function ScanPageControls({ page, total, size, onChange, label }) {
    if (total <= size) return null;
    return (
        <nav aria-label={label} className="flex items-center justify-between gap-2 my-2">
            <button type="button" disabled={page === 0} onClick={() => onChange(page - 1)}>Previous</button>
            <span>{page * size + 1}–{Math.min((page + 1) * size, total)} of {total}</span>
            <button type="button" disabled={(page + 1) * size >= total} onClick={() => onChange(page + 1)}>Next</button>
        </nav>
    );
}

function SkillFindingList({ findings, artifactRole, depth }) {
    const [page, setPage] = useState(0);
    return (
        <>
            <ul className="mt-1 space-y-1 text-[11px] text-gray-400">
                {findings.slice(page * SKILL_FINDINGS_PER_PAGE, (page + 1) * SKILL_FINDINGS_PER_PAGE).map((finding, index) => {
                    const reviewClass = classifyReviewClass(finding, artifactRole);
                    return (
                        <li key={page * SKILL_FINDINGS_PER_PAGE + index} data-skill-finding="true">
                            <div className="flex flex-wrap items-center gap-2">
                                <span className="text-gray-200"><FindingName id={finding.id} /></span>
                                <span className={`px-2 py-0.5 rounded-full text-[10px] ${findingPillClass(reviewClass)}`}>
                                    {classifyFindingLabel(reviewClass)}
                                </span>
                            </div>
                            ({finding.severity}) - {finding.description}
                            {finding.policy_evaluation && <details><summary>Instruction evidence and policy</summary>
                                <p>Source channel: {evidenceLabel(finding.policy_evaluation.source_channel)} · Policy response: {evidenceLabel(finding.policy_evaluation.action)}</p>
                                <ul>{(finding.policy_evaluation.observations || []).map((observation, i) => <li key={i}>
                                    {evidenceLabel(observation.speech_act)} · Target: {evidenceLabel(observation.target)} · {observation.confidence} evidence strength · {evidenceLabel(observation.action)}
                                    <p>{observation.reason}</p>
                                </li>)}</ul>
                            </details>}
                            {String(finding.id || '').startsWith('pii_') && <p>Presence of contact or personal data is an observation. Disclosure or misuse is not established by this match.</p>}
                            <div className="text-[10px] text-gray-500">
                                {finding.finding_category} / {finding.subject} / {finding.action_state} / {finding.disposition}
                            </div>
                            {depth === 'detailed' && finding.samples?.length > 0 && (
                                <div className="text-[10px] text-gray-500">
                                    Samples: {finding.samples.map(sample => String(sample).slice(0, 500)).join(' | ')}
                                    {finding.samples.some(sample => String(sample).length > 500) && ' (preview; full samples in export)'}
                                </div>
                            )}
                            {finding.display_kind === 'documented_pattern' && <div>Documented pattern in reference or audit content</div>}
                            {finding.display_kind === 'informational_signal' && <div>Informational context only</div>}
                        </li>
                    );
                })}
            </ul>
            <ScanPageControls page={page} total={findings.length} size={SKILL_FINDINGS_PER_PAGE} onChange={setPage} label="Finding pages" />
        </>
    );
}

function PluginAnatomy({ anatomy, onOpenFile }) {
    const [selected, setSelected] = useState(0);
    const [page, setPage] = useState(0);
    const plugins = asArray(anatomy?.plugins);
    if (!plugins.length) return null;
    const plugin = plugins[Math.min(selected, plugins.length - 1)];
    const rows = asArray(plugin.components);
    return <section className="plugin-anatomy" aria-labelledby="plugin-anatomy-title" data-plugin-anatomy="true">
        <h3 id="plugin-anatomy-title">Plugin anatomy</h3>
        <p>A plugin bundles instructions, event handlers, tool connections and optional programs under one installed identity. These parts have different triggers and review needs.</p>
        <p>{anatomy.scope}</p>
        <p>Discovery: <strong>{evidenceLabel(anatomy.analysis_status || anatomy.status)}</strong> · {anatomy.component_count} component observations{anatomy.omitted_components > 0 ? ` · ${anatomy.omitted_components} display rows omitted` : ''}{anatomy.omitted_plugins > 0 ? ` · ${anatomy.omitted_plugins} plugins omitted` : ''}</p>
        <p className="reader-meta">Claude Code component model · sources reviewed {anatomy.reviewed_on}. Claude.ai and Cowork have different component support.</p>
        {plugins.length > 1 && <><label htmlFor="plugin-anatomy-selection">Plugin to inspect</label><select id="plugin-anatomy-selection" value={selected} onChange={event => {setSelected(Number(event.target.value)); setPage(0);}}>{plugins.map((item, index) => <option key={index} value={index}>{item.name || 'Layout candidate'} · {item.root}</option>)}</select></>}
        <h4>{plugin.name || 'Plugin layout candidate'}{plugin.version ? ` · ${plugin.version}` : ''}</h4>
        <p>Root: <code>{plugin.root}</code> · {evidenceLabel(plugin.recognition)}</p>
        {plugin.manifest && <p>Manifest: <button type="button" className="file-link" onClick={() => onOpenFile(plugin.manifest)}>{plugin.manifest}</button></p>}
        <ul>{asArray(plugin.observations).map((note,index) => <li key={index}>{note}</li>)}</ul>
        <p>{Object.entries(plugin.counts || {}).map(([kind,count]) => `${PLUGIN_PART_LABELS[kind] || kind}: ${count}`).join(' · ')}</p>
        <ScanPageControls page={page} total={rows.length} size={10} onChange={setPage} label="Plugin component pages" />
        <ol className="plugin-component-list" start={page * 10 + 1}>
            {rows.slice(page * 10,page * 10 + 10).map((row,index) => <li key={index} data-plugin-component="true">
                <h4>{PLUGIN_PART_LABELS[row.kind] || row.kind}{row.name ? ` · ${row.name}` : ''}</h4>
                <dl><div><dt>State</dt><dd>{evidenceLabel(row.state)}{row.discovery ? ` · ${evidenceLabel(row.discovery)}` : ''}</dd></div>
                    <div><dt>Source</dt><dd>{row.path ? <button type="button" className="file-link" onClick={() => onOpenFile(row.path)}>{row.path}</button> : 'Inline or unresolved declaration'}</dd></div>
                    <div><dt>Purpose</dt><dd>{evidenceLabel(row.role)}</dd></div><div><dt>When used</dt><dd>{row.activation}</dd></div>
                    {row.reason && <div><dt>Limit</dt><dd>{evidenceLabel(row.reason)}</dd></div>}</dl>
            </li>)}
        </ol>
        {plugin.configuration_fields?.length > 0 && <p>Configuration requested: {plugin.configuration_fields.map(field => `${field.name} (${field.type}${field.sensitive ? ', sensitive' : ''})`).join(' · ')}. Values are not included.</p>}
        <details><summary>What this inventory does not establish</summary><ul>{asArray(anatomy.limits).map((limit,index) => <li key={index}>{limit}</li>)}</ul></details>
    </section>;
}

function PackageScanOverview({ result }) {
    const [section, setSection] = useState('format_findings');
    const [page, setPage] = useState(0);
    const analysis = result.package_analysis;
    const graph = analysis.relationship_graph || {};
    const inspection = result.coverage.inspection_summary;
    const sections = { format_findings: analysis.format_findings, components: analysis.components,
        execution_references: analysis.execution_references, dependencies: analysis.dependencies,
        package_relationships: graph.edges, action_chains: graph.action_chains,
        capability_observations: graph.capability_observations, external_references: graph.external_references,
        asset_inspection: (result.files || []).filter(file => file.asset_inspection || file.archive_inspection).map(file => ({path: file.path, asset_inspection: file.asset_inspection, archive_inspection: file.archive_inspection})),
        inventory: result.inventory, checks: result.check_results, governance: result.governance_evidence.controls };
    const items = sections[section] || [];
    return <div className="border border-gray-700 rounded p-2 space-y-2" data-package-overview="true">
        <p>Package: <strong>{analysis.artifact_kind}</strong> · Target: {analysis.target_runtime}</p>
        <p>Runtime indicators: {analysis.runtime_targets.map(item => item.runtime).join(', ') || 'none'}; publisher identity unverified</p>
        <p>Coverage: <strong>{result.coverage.status.replaceAll('_', ' ')}</strong> · {result.coverage.analyzed_files}/{result.coverage.total_files} files analyzed · {result.coverage.total_bytes} original bytes</p>
        <p>{result.coverage.statement}</p>
        {inspection && <p data-inspection-summary="true">Inspection stages: {inspection.text_or_structured_files_analyzed} text/structured files; {inspection.assets_with_structural_inspection} assets structurally inspected; {inspection.files_without_supported_inspection} files without supported inspection. Image visual analysis and font program analysis: {evidenceLabel(inspection.image_visual_analysis)}.</p>}
        {graph.status && <details data-package-relationships="true">
            <summary>Package relationships: {graph.edges?.length || 0} declared links</summary>
            <p>{graph.scope}</p>
            <p>Reachable from declared entrypoints: {graph.reachable_paths?.length || 0}; unreferenced: {graph.unreferenced_paths?.length || 0}. These are static declarations, not observed execution.</p>
            {graph.limits?.length > 0 && <p>Relationship analysis limits: {graph.limits.map(limit => evidenceLabel(limit.kind)).join(', ')}</p>}
        </details>}
        <p>Signature: {result.governance_evidence.signature_verification.status} · Runtime evaluation: {result.governance_evidence.evaluation.status}</p>
        <p>Scanner {result.scanner_metadata.scanner_version} · {result.scanner_metadata.catalogs.map(item => `${item.name}: ${item.freshness} (${item.last_reviewed || 'unknown'})`).join('; ')}</p>
        <label htmlFor="package-report-section">Package report section</label>
        <select id="package-report-section" value={section} onChange={e => { setSection(e.target.value); setPage(0); }} className="block w-full bg-gray-900 border border-gray-600 rounded p-2">
            {Object.keys(sections).map(key => <option key={key} value={key}>{key.replaceAll('_', ' ')}</option>)}
        </select>
        <ScanPageControls page={page} total={items.length} size={10} onChange={setPage} label="Package evidence pages" />
        {items.slice(page * 10, (page + 1) * 10).map((item, index) => <pre key={index} data-package-evidence="true" className="whitespace-pre-wrap break-all bg-black/20 p-2">{JSON.stringify(item, null, 2)}</pre>)}
        {!items.length && <p>No entries in this section.</p>}
    </div>;
}

function SkillScanFiles({ files, filter, depth }) {
    const [page, setPage] = useState(0);
    return (
        <>
            <ScanPageControls page={page} total={files.length} size={SKILL_FILES_PER_PAGE} onChange={setPage} label="File pages" />
            <div className="space-y-2 max-h-80 overflow-y-auto">
                {files.slice(page * SKILL_FILES_PER_PAGE, (page + 1) * SKILL_FILES_PER_PAGE).map((item, index) => {
                    const artifactRole = item.effective_artifact_role === 'execution_component' ? 'active' : item.artifact_role || 'active';
                    const findings = filterFindings(item.findings || [], artifactRole, filter);
                    const summary = summarizeFileFindings(findings);
                    return (
                        <div key={page * SKILL_FILES_PER_PAGE + index} data-skill-file="true" className="border border-gray-800/70 rounded-md p-2">
                            <div className="flex items-center justify-between gap-2">
                                <span className="text-gray-200 truncate" title={item.path}>{item.path}</span>
                                <span>{item.skipped ? 'Skipped' : `${summary.actionableCount} review findings`}</span>
                            </div>
                            {!item.skipped && summary.actionableCount === 0 && (
                                <p>{summary.documentedPatternCount > 0
                                    ? `${summary.documentedPatternCount} documented patterns; reference or audit content, not treated as executable behavior.`
                                    : summary.informationalSignalCount > 0
                                        ? `${summary.informationalSignalCount} informational signals; no blocking behavior detected.`
                                        : 'No matching findings'}</p>
                            )}
                            {item.reason && <p className="text-[10px] text-gray-500">{item.reason}</p>}
                            {item.assessment_state && <p>Assessment: {item.assessment_state.replaceAll('_', ' ')}{item.effective_artifact_role ? '; execution component' : ''}</p>}
                            <FileAnalysisEvidence file={item} />
                            {item.file_type_policy?.potential_upload_control_bypass && <p className="text-yellow-300">Potential upload-control bypass: executable source behind a document extension. Malware is not established.</p>}
                            <SkillFindingList findings={findings} artifactRole={artifactRole} depth={depth} />
                        </div>
                    );
                })}
            </div>
        </>
    );
}

function downloadProcessFile(value, filename, type) {
    const url = URL.createObjectURL(new Blob([type === 'application/json' ? JSON.stringify(value, null, 2) : value], { type }));
    const link = document.createElement('a');
    link.href = url; link.download = filename; link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function SkillProcessDiagram({ result, onAddToPlayground, buildInfo }) {
    const diagram = result.process_diagram;
    const [selectedId, setSelectedId] = useState(null);
    const [view, setView] = useState('diagram');
    const [sourcePath, setSourcePath] = useState(null);
    const [edgePage, setEdgePage] = useState(0);
    const [focusedOnly, setFocusedOnly] = useState(false);
    const evidence = useRef(null);
    if (!diagram) return null;
    const nodes = diagram.nodes || [];
    const edges = diagram.edges || [];
    const selected = nodes.find(node => node.id === selectedId);
    const connected = selected ? edges.filter(edge => edge.source === selected.id || edge.target === selected.id) : [];
    const file = (result.files || []).find(item => item.path === (sourcePath || selected?.path));
    const label = id => nodes.find(node => node.id === id)?.label || id;
    const lanes = [
        { title: 'Skill entry points', accepts: node => node.entrypoint },
        { title: 'Documented steps', accepts: node => node.kind === 'step' },
        { title: 'Package files', accepts: node => node.kind === 'file' && !node.entrypoint },
        { title: 'Capabilities & destinations', accepts: node => ['capability', 'external'].includes(node.kind) },
        { title: 'Unresolved references', accepts: node => node.kind === 'unresolved' }
    ].map(lane => ({ ...lane, nodes: nodes.filter(lane.accepts) })).filter(lane => lane.nodes.length);
    const positions = new Map();
    lanes.forEach((lane, column) => lane.nodes.forEach((node, row) => positions.set(node.id, { x: 24 + column * 300, y: 55 + row * 146 })));
    const width = Math.max(320, lanes.length * 300 + 24);
    const height = Math.max(270, ...lanes.map(lane => lane.nodes.length * 146 + 65));
    function select(node) { if (!node) return; setSelectedId(node.id); setSourcePath(null); }
    function clearSelection() { setSelectedId(null); setSourcePath(null); }
    function showSource(path) {
        setSourcePath(path);
        requestAnimationFrame(() => { evidence.current?.focus(); evidence.current?.scrollIntoView({ block: 'nearest' }); });
    }
    function citations(items) {
        return <ul className="process-citations">{(items || []).map((citation, index) => <li key={index}>
            <button type="button" onClick={() => showSource(citation.path)}>{citation.path}{citation.line_accuracy === 'exact' && citation.line ? `:${citation.line}` : ' (file citation)'}</button>
        </li>)}</ul>;
    }
    return <section className="skill-process" aria-labelledby="skill-process-title" data-process-diagram="true" onKeyDown={event => { if (event.key === 'Escape' && selected) { event.preventDefault(); clearSelection(); } }}>
        <div className="process-heading"><div><p className="home-eyebrow">SOURCE → RELATIONSHIPS → REVIEW</p><h3 id="skill-process-title">Skill process diagram</h3><p>See the package's documented connections and recognized capabilities.</p></div><span className="map-tag">Static evidence · runtime unverified</span></div>
        <p className="process-scope">{diagram.scope}</p>
        <p className="process-knowledge-legend"><strong>Known:</strong> supported by source evidence. <strong>Inferred:</strong> interpretation, when explicitly labeled. <strong>Unknown:</strong> missing or unresolved evidence. Source evidence does not verify runtime behavior.</p>
        <div className="process-toolbar">
            <button type="button" id="skill-process-add-to-playground" className="process-primary" disabled={!nodes.length || !diagram.architecture_map} onClick={() => onAddToPlayground({ ...diagram, draft_id: crypto.randomUUID(), architecture_map: { ...diagram.architecture_map, name: `Skill process: ${result.filename || 'scanned package'}${(diagram.map_omitted?.components > 0 || diagram.map_omitted?.links > 0) ? ` (partial: ${diagram.architecture_map.nodes.length} components and ${diagram.architecture_map.edges.length} links shown; ${diagram.map_omitted.components || 0} components and ${diagram.map_omitted.links || 0} links not shown)` : ''}`.slice(0, 160) } })}>Add process diagram to playground</button>
            <button type="button" disabled={!nodes.length} onClick={() => downloadProcessFile(diagram.mermaid || '', scanDownloadName(result, buildInfo, 'process-diagram', 'mmd'), 'text/plain;charset=utf-8')}>Export Mermaid</button>
            <button type="button" onClick={() => downloadProcessFile(diagram, scanDownloadName(result, buildInfo, 'process-diagram-evidence', 'json'), 'application/json')}>Export diagram evidence</button>
        </div>
        <p className="process-note">The playground opens a separate temporary map. Your scan report and existing playground map stay available. Connections show source relationships and explicit documented order; runtime behavior remains unverified.</p>
        <details className="process-uncertainty"><summary>What the scan establishes and what still needs evidence</summary><p>Source evidence: {nodes.filter(node => node.kind === 'file').length} files present · {nodes.filter(node => node.kind === 'step').length} documented steps · {nodes.filter(node => node.kind === 'capability').length} recognized capabilities · {nodes.filter(node => node.kind === 'external').length} external origins. An external origin appearing in source does not establish a network request.</p><p>Source gaps: {nodes.filter(node => node.kind === 'unresolved').length} unresolved references. Runtime execution, trust and data sensitivity are separate questions and remain unverified by this static scan.</p>{diagram.uncertainty_reasons?.length > 0 && <ul>{diagram.uncertainty_reasons.map(reason => <li key={reason.code}>{reason.message}{reason.count ? ` (${reason.count})` : ''}</li>)}</ul>}</details>
        <p className="process-counts">{nodes.length} components · {edges.length} relationships · {diagram.unresolved_nodes || 0} unresolved{diagram.status === 'partial' ? ' · Partial view' : ''}</p>
        {(diagram.omitted?.nodes > 0 || diagram.omitted?.edges > 0) && <p className="home-warning">Diagram limits omitted {diagram.omitted.nodes || 0} components and {diagram.omitted.edges || 0} relationships. This view is incomplete.</p>}
        {diagram.limits?.length > 0 && <details className="process-limits"><summary>Inspection and diagram limits ({diagram.limits.length})</summary><ul>{diagram.limits.map((limit, index) => <li key={index}>{typeof limit === 'string' ? limit : `${limit.kind}${limit.path ? `: ${limit.path}` : ''}`}</li>)}</ul></details>}
        {!nodes.length ? <p>No source relationships are available to diagram. STATUS: UNKNOWN — UNVERIFIED.</p> : <>
            <div className="process-toolbar" role="group" aria-label="Process view">
                <button type="button" aria-pressed={view === 'diagram'} onClick={() => setView('diagram')}>Visual diagram</button>
                <button type="button" aria-pressed={view === 'relationships'} onClick={() => setView('relationships')}>Relationship list</button>
            </div>
            <div className="process-focus-controls"><button type="button" disabled={!selected} onClick={clearSelection}>Clear selection</button><label><input type="checkbox" checked={focusedOnly} onChange={event => setFocusedOnly(event.target.checked)} />Only selected connections</label><p role="status">{selected ? `${selected.label}: ${connected.filter(edge => edge.target === selected.id).length} incoming · ${connected.filter(edge => edge.source === selected.id).length} outgoing · ${edges.length - connected.length} other relationships ${focusedOnly ? 'hidden' : 'dimmed'}` : `All ${edges.length} relationships shown. Select a component to trace its connections. Enter or Space selects; Escape clears.`}</p></div>
            {view === 'diagram' && <div className="process-scroll" aria-label="Skill relationships; scroll to explore" tabIndex={0}>
                <div className="process-surface" style={{ width, height }}>
                    {lanes.map((lane, index) => <p key={lane.title} className="process-lane" style={{ left: 24 + index * 300 }}>{lane.title}</p>)}
                    <svg width={width} height={height} aria-hidden="true"><defs><marker id="process-arrow" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0 0 L8 4 L0 8" fill="#b4e6cc" /></marker></defs>{edges.map(edge => {
                        const a = positions.get(edge.source), b = positions.get(edge.target);
                        if (!a || !b) return null;
                        const active = edge.source === selected?.id || edge.target === selected?.id;
                        const sameColumn = a.x === b.x;
                        const startX = sameColumn ? a.x + 262 : a.x + (b.x > a.x ? 262 : 0);
                        const endX = sameColumn ? b.x + 262 : b.x + (b.x > a.x ? 0 : 262);
                        const direction = sameColumn || b.x > a.x ? 1 : -1;
                        const routeY = Math.max(a.y, b.y) + 134;
                        const sourceGutter = startX + 16 * direction;
                        const targetGutter = endX - (sameColumn ? -16 : 16 * direction);
                        const path = `M${startX} ${a.y + 61} L${sourceGutter} ${a.y + 61} L${sourceGutter} ${routeY} L${targetGutter} ${routeY} L${targetGutter} ${b.y + 61} L${endX} ${b.y + 61}`;
                        return <path key={edge.id} className={`process-edge${active ? ' active' : selected ? ' dimmed' : ''}${selected && focusedOnly && !active ? ' connection-hidden' : ''}${edge.status !== 'resolved' ? ' unresolved' : ''}`} d={path} markerEnd="url(#process-arrow)" />;
                    })}</svg>
                    {nodes.map(node => { const position = positions.get(node.id); if (!position) return null; return <button type="button" key={node.id} className={`process-node ${node.kind}${node.id === selected?.id ? ' selected' : ''}`} style={{ left: position.x, top: position.y }} aria-pressed={node.id === selected?.id} aria-label={`Inspect ${node.label}`} onClick={() => select(node)}>
                        <span>{node.entrypoint ? 'Skill entry point' : node.kind === 'external' ? 'External origin · not contacted' : node.kind} · {node.knowledge_status || (node.kind === 'unresolved' ? 'unknown' : 'known in source')}</span><strong>{node.label}</strong><small>{node.kind === 'unresolved' ? 'UNKNOWN — UNVERIFIED' : node.finding_ids?.length ? `${node.finding_ids.length} finding types · inspect evidence` : 'Inspect source evidence'}</small>
                    </button>; })}
                </div>
            </div>}
            {view === 'relationships' && <div className="process-relationship-list">
                <p>Each row states the relationship supported by its source citation. Unconnected files appear as components in the visual view.</p>
                <ScanPageControls page={edgePage} total={edges.length} size={10} onChange={setEdgePage} label="Process relationship pages" />
                <ul>{edges.slice(edgePage * 10, (edgePage + 1) * 10).map(edge => <li key={edge.id}><button type="button" onClick={() => select(nodes.find(node => node.id === edge.source))}>{label(edge.source)}</button><strong> {edge.label} → </strong><button type="button" onClick={() => select(nodes.find(node => node.id === edge.target))}>{label(edge.target)}</button><p>{edge.status === 'resolved' ? 'Static evidence only; execution unverified.' : 'STATUS: UNKNOWN — UNVERIFIED'}</p>{citations(edge.citations)}</li>)}</ul>
                {!edges.length && <p>No relationships were extracted. File presence does not establish a workflow.</p>}
            </div>}
            <div className="process-inspector">
                <h4>{selected ? `Selected component: ${selected.label}` : 'Select a component to inspect its evidence'}</h4>
                {selected?.text && <p>{selected.text}</p>}
                <p>{!selected ? 'Select a box or a relationship endpoint. Original evidence and exports remain available.' : selected.kind === 'step' ? 'Documented instruction in source. Execution and order at runtime are unverified.' : selected.kind === 'unresolved' ? 'STATUS: UNKNOWN — UNVERIFIED. The referenced target was not resolved.' : selected?.kind === 'capability' ? 'Recognized source syntax; use at runtime is unverified.' : selected?.kind === 'external' ? 'An origin appears in source. It has not been contacted.' : 'File present in the uploaded package. Runtime use is unverified.'}</p>
                {selected?.finding_ids?.length > 0 && <p>Finding types: {selected.finding_ids.join(', ')}</p>}
                {citations(selected?.citations)}
                <h5>Connected source evidence ({connected.length})</h5>
                <ul className="process-connections">{connected.map(edge => <li key={edge.id}><p>{label(edge.source)} <strong>{edge.label} →</strong> {label(edge.target)}</p>{edge.status !== 'resolved' && <p>STATUS: UNKNOWN — UNVERIFIED</p>}{citations(edge.citations)}</li>)}</ul>
                {!connected.length && <p>No supported connections for this component.</p>}
            </div>
            <div className="process-source-evidence"><h4 ref={evidence} tabIndex={-1}>Source file evidence{file ? `: ${file.path}` : ''}</h4><p>Citations identify the original package file and, where available, its exact line. Full source bodies are not included in this report.</p>{file ? <><FileAnalysisEvidence file={file} />{file.findings?.length ? <SkillFindingList key={file.path} findings={file.findings} artifactRole={file.artifact_role || 'active'} depth="detailed" /> : <p>No matching scanner findings in this file.</p>}</> : <p>Select a source citation to inspect that file's scan evidence.</p>}</div>
        </>}
    </section>;
}

function FixPriorityBadge({ priority }) {
    const safe = ['block', 'review', 'info'].includes(priority) ? priority : 'unknown';
    return <span className={`fix-priority fix-priority-${safe}`}>{FIX_PRIORITY_TEXT[priority] || 'Priority not reported'}</span>;
}

function WhatToFix({ fixSummary, onOpenFile }) {
    const [expanded, setExpanded] = useState(() => new Set());
    if (!fixSummary) return null;
    const items = sortedFixItems(fixSummary);
    const count = priority => items.filter(item => item.priority === priority).length;
    function toggle(index) {
        setExpanded(current => { const next = new Set(current); next.has(index) ? next.delete(index) : next.add(index); return next; });
    }
    return <section className="fix-summary" aria-labelledby="fix-summary-title" data-fix-summary="true">
        <h3 id="fix-summary-title">What to fix</h3>
        <p>{items.length
            ? `${count('block')} to fix before use · ${count('review')} to review · ${count('info')} for information. Related findings are grouped by cause; work from the top. Open a file to see its exact lines.`
            : 'No fix items were reported. This does not certify the skill as safe; check coverage and the findings below.'}</p>
        <ol className="fix-items">{items.map((item, index) => {
            const files = asArray(item.files);
            const open = expanded.has(index);
            return <li key={`${item.id || 'fix'}:${index}`} className={`fix-item fix-item-${['block', 'review', 'info'].includes(item.priority) ? item.priority : 'unknown'}`} data-fix-item="true">
                <div className="fix-item-heading"><FixPriorityBadge priority={item.priority} /><h4>{item.title || 'Untitled fix item'}</h4></div>
                {item.action && <p className="fix-action"><strong>What to do:</strong> {item.action}</p>}
                {item.cause && <p className="fix-meta">Cause: {evidenceLabel(item.cause)}</p>}
                {asArray(item.finding_ids).length > 0 && <p className="fix-meta">Findings: {item.finding_ids.map((id, i) => <React.Fragment key={`${id}:${i}`}>{i ? ', ' : ''}<FindingName id={id} /></React.Fragment>)}</p>}
                <button type="button" className="fix-files-toggle" aria-expanded={open} aria-controls={`fix-files-${index}`} disabled={!files.length} onClick={() => toggle(index)}>
                    {open ? 'Hide' : 'Show'} {files.length} {files.length === 1 ? 'file' : 'files'}{Number.isFinite(item.count) ? ` · ${item.count} occurrences` : ''}
                </button>
                <ul id={`fix-files-${index}`} className="fix-files" hidden={!open}>{open && files.map(path => <li key={path}>
                    <button type="button" className="file-link" onClick={() => onOpenFile(path)}>{path}</button>
                </li>)}</ul>
            </li>;
        })}</ol>
    </section>;
}

function PolicyResults({ evaluation, onOpenFile }) {
    if (!evaluation) return null;
    const rules = asArray(evaluation.rules);
    const triggered = rules.filter(rule => rule.triggered);
    const quiet = rules.filter(rule => !rule.triggered);
    const errors = asArray(evaluation.errors);
    const notCheckable = asArray(evaluation.not_statically_checkable);
    const policy = evaluation.policy || {};
    const effects = evaluation.effect_summary || {};
    return <section className="policy-results" aria-labelledby="policy-results-title" data-policy-results="true">
        <h3 id="policy-results-title">Policy results</h3>
        {evaluation.organization_report && evaluation.status !== 'none' && <div data-organization-disposition={evaluation.organization_disposition}>
            <h4>{evaluation.status === 'applied' ? 'Company disposition' : 'Scanner fallback'}: {evaluation.organization_disposition || 'Not reported'}</h4>
            <p>{evaluation.status === 'applied' ? 'Per supplied policy (unverified).' : 'The policy was not applied.'} The scanner verdict is unchanged. Export the organization policy report for exceptions, remaining findings and deciding rules.</p>
            {evaluation.organization_report.fallback_reason && <p>{evaluation.organization_report.fallback_reason}</p>}
        </div>}
        {evaluation.status === 'none' && <p>No organization policy was supplied for this scan. To check this skill against your organization's rules, add a policy under Scan configuration and scan again.</p>}
        {evaluation.status === 'invalid' && <div className="policy-invalid" data-policy-errors="true">
            <p><strong>Your policy was not applied: {errors.length} {errors.length === 1 ? 'problem' : 'problems'} found.</strong> Fix {errors.length === 1 ? 'it' : 'them'} and scan again. The scanner's own findings below are not affected.</p>
            <ol>{errors.map((error, index) => <li key={index}>
                <code>{error.path || '(policy root)'}</code>: {error.message || 'Problem not described.'}
                {error.suggestion && <p>Suggestion: {error.suggestion}</p>}
            </li>)}</ol>
        </div>}
        {evaluation.status === 'applied' && <>
            <p><strong>{policy.name || 'Unnamed policy'}</strong>{policy.organization ? ` · ${policy.organization}` : ''}</p>
            {policy.sha256 && <p className="scan-revision">Policy SHA-256: {policy.sha256}</p>}
            <ul className="policy-effects" aria-label="Rule effects">{['block', 'require_approval', 'warn', 'allow'].map(effect => <li key={effect} className={`policy-effect policy-effect-${effect}`}>
                <strong>{Number.isFinite(effects[effect]) ? effects[effect] : 0}</strong> {POLICY_EFFECT_TEXT[effect]}
            </li>)}</ul>
            <p className="policy-note">Rule-match counts include advisory effects and legacy annotations. Effective exceptions are listed in the separate organization policy report; the scanner verdict is unchanged.</p>
            <h4>Triggered rules ({triggered.length})</h4>
            {!triggered.length && <p>No rule was triggered by the statically checked evidence.</p>}
            <ul className="policy-rules">{triggered.map((rule, index) => <li key={`${rule.id}:${index}`} className={`policy-rule policy-rule-${['block', 'require_approval', 'warn', 'allow'].includes(rule.effect) ? rule.effect : 'unknown'}`}>
                <div className="policy-rule-heading"><span className="policy-effect-badge">{POLICY_EFFECT_TEXT[rule.effect] || evidenceLabel(rule.effect, 'Effect not reported')}</span><h5>{rule.title || rule.id || 'Untitled rule'}</h5></div>
                <p className="policy-rule-meta">Rule {rule.id || 'id not reported'}{rule.enforcement ? ` · enforcement: ${evidenceLabel(rule.enforcement)}` : ''}{rule.approver ? ` · approver: ${rule.approver}` : ''}</p>
                {asArray(rule.evidence).length > 0 && <ul className="policy-evidence">{rule.evidence.slice(0, 50).map((item, i) => <li key={i}>
                    {item.path ? <button type="button" className="file-link" onClick={() => onOpenFile(item.path)}>{item.path}</button> : <span>File not reported</span>}
                    {item.finding_id && <span> · <FindingName id={item.finding_id} /></span>}
                    {Number.isFinite(item.count) && <span> · {item.count}×</span>}
                </li>)}</ul>}
                {asArray(rule.evidence).length > 50 && <p>{rule.evidence.length - 50} more evidence entries are in the full data export.</p>}
            </li>)}</ul>
            {quiet.length > 0 && <details className="policy-quiet"><summary>Rules not triggered ({quiet.length})</summary><ul>{quiet.map((rule, index) => <li key={`${rule.id}:${index}`}>{rule.title || rule.id} · {POLICY_EFFECT_TEXT[rule.effect] || evidenceLabel(rule.effect, 'effect not reported')}</li>)}</ul></details>}
        </>}
        {!['none', 'invalid', 'applied'].includes(evaluation.status) && <p>Policy status: STATUS: UNKNOWN — UNVERIFIED</p>}
        {notCheckable.length > 0 && <div className="policy-not-checkable">
            <h4>Needs a human or runtime check ({notCheckable.length})</h4>
            <p>A static scan cannot check these parts of your policy. Someone must confirm them separately before approval.</p>
            <ul>{notCheckable.map((item, index) => <li key={index}>{typeof item === 'string' ? item : item?.title || item?.id || JSON.stringify(item)}</li>)}</ul>
        </div>}
    </section>;
}

function EvidenceInputNotice({ input }) {
    if (!input || !['ignored', 'rejected'].includes(input.status)) return null;
    return <section className="evidence-input-notice" aria-label="Review evidence input" data-evidence-input={input.status}>
        <p><strong>The review evidence supplied with this scan was {input.status === 'rejected' ? 'rejected' : 'not used'}.</strong> It did not change any result shown here.</p>
        {asArray(input.reasons).length > 0 && <ul>{input.reasons.map((reason, index) => <li key={index}>{typeof reason === 'string' ? reason : JSON.stringify(reason)}</li>)}</ul>}
    </section>;
}

function DataClassBadges({ classes }) {
    const list = asArray(classes);
    if (!list.length) return null;
    return <span className="data-class-list">{list.map(value => <span key={value} className={`data-class-badge${SENSITIVE_DATA_CLASSES.has(value) ? ' sensitive' : ''}`}>{DATA_CLASS_TEXT[value] || evidenceLabel(value)}</span>)}</span>;
}

function DatabaseCoverage({ coverage }) {
    const status = coverage?.status;
    const notCleared = coverageNotCleared(status);
    return <div className={`db-coverage${notCleared ? ' db-not-cleared' : status === 'complete' ? ' db-complete' : ''}`} data-db-coverage={status || 'unknown'}>
        <p><strong>{coverageStatusText(status)}</strong>{coverage && ` · ${countText(coverage.rows_read)} of ${countText(coverage.rows_total)} rows read`}</p>
        {notCleared && <p>Unread parts of this database were not checked and could contain anything. Review them before approving this skill.</p>}
        {status === 'complete' && <p>Every row was read by the scanner. This is coverage, not a safety verdict; check the findings.</p>}
        {!status && <p>STATUS: UNKNOWN — UNVERIFIED</p>}
        {asArray(coverage?.unread).length > 0 && <ul>{coverage.unread.map((item, index) => <li key={index}>Not read: {item.what || 'unspecified part'} ({evidenceLabel(item.reason, 'reason not reported')})</li>)}</ul>}
    </div>;
}

function DatabaseProfile({ profile }) {
    if (!profile) return null;
    const tables = asArray(profile.tables);
    const flagged = asArray(profile.schema_objects).filter(item => item.flagged);
    const blobs = profile.blobs;
    return <section className="db-profile" aria-label="Database profile" data-db-profile="true">
        <h4>Database profile</h4>
        <DatabaseCoverage coverage={profile.coverage} />
        <h5>Tables ({tables.length})</h5>
        {!tables.length && <p>No tables were reported.</p>}
        {tables.map((table, index) => {
            const columns = asArray(table.columns);
            const classes = [...new Set(columns.flatMap(column => asArray(column.organization_data_classes || column.data_classes)))];
            return <details key={`${table.name}:${index}`} className="db-table">
                <summary><strong>{table.name || 'Unnamed table'}</strong> · {countText(table.row_count)} rows · {countText(table.rows_read)} read{table.skipped_reason ? ` · skipped (${evidenceLabel(table.skipped_reason)})` : ''} <DataClassBadges classes={classes} /></summary>
                <div className="db-columns-scroll"><table className="db-columns">
                    <caption>Columns in {table.name || 'this table'}</caption>
                    <thead><tr><th scope="col">Column</th><th scope="col">Type</th><th scope="col">Data found</th><th scope="col">Values scanned</th><th scope="col">Unreadable</th></tr></thead>
                    <tbody>{columns.map((column, i) => <tr key={`${column.name}:${i}`}>
                        <th scope="row">{column.name || '(unnamed)'}</th><td>{column.declared_type || 'not declared'}</td>
                        <td>{asArray(column.organization_data_classes || column.data_classes).length ? <DataClassBadges classes={column.organization_data_classes || column.data_classes} /> : 'none detected'}{column.organization_classification_scope && <p>{column.organization_classification_scope}</p>}</td>
                        <td>{countText(column.values_scanned)}</td><td>{countText(column.opaque_values)}</td>
                    </tr>)}</tbody>
                </table></div>
            </details>;
        })}
        {flagged.length > 0 && <><h5>Flagged schema objects ({flagged.length})</h5><ul>{flagged.map((item, index) => <li key={index}>{evidenceLabel(item.type)}: <strong>{item.name}</strong></li>)}</ul></>}
        {blobs && <p>Stored files (BLOBs): {countText(blobs.total)} total · {countText(blobs.text_scanned)} scanned as text · {countText(blobs.executables)} executables · {countText(blobs.archives)} archives · {countText(blobs.images)} images · {countText(blobs.opaque)} unreadable</p>}
        {Number.isFinite(profile.freelist_text_fragments) && profile.freelist_text_fragments > 0 && <p>Text fragments left in deleted (free) pages: {profile.freelist_text_fragments}</p>}
    </section>;
}

function ReaderFinding({ finding, artifactRole }) {
    const reviewClass = classifyReviewClass(finding, artifactRole);
    const locations = findingLocations(finding);
    const samples = asArray(finding.samples);
    const ruleId = finding.policy_rule_id || finding.policy_rule;
    const endpointApproved = finding.organization_approval?.state === 'approved_endpoint';
    const acceptedEmail = finding.organization_email_classification?.classification === 'accepted_business_contact';
    return <li className="reader-finding" data-reader-finding="true">
        <div className="reader-finding-heading">
            <FindingName id={finding.id} finding={finding} />
            {endpointApproved ? <span className="reader-allowed">Endpoint approved by policy ({finding.organization_approval.rule_id})</span> : acceptedEmail ? <span className="reader-allowed">Accepted company-domain contact data</span> : <span className={`px-2 py-0.5 rounded-full text-[10px] ${findingPillClass(reviewClass)}`}>{classifyFindingLabel(reviewClass)}</span>}
            <span className="reader-severity">{endpointApproved ? 'Provider-list check: ' : acceptedEmail ? 'Pattern check: ' : ''}{finding.severity || 'severity not reported'}{finding.tier ? ` · ${finding.tier}` : ''}</span>
            {!endpointApproved && finding.policy_disposition === 'allowed_by_policy' && <span className="reader-allowed">Allow-rule match{ruleId ? ` (${ruleId})` : ''}</span>}
        </div>
        {finding.description && <p>{finding.description}</p>}
        {endpointApproved && <p>Organization approval covers this endpoint. Other findings and broader policy requirements remain in force; see the company report.</p>}
        {finding.organization_email_classification && <p>Organization email classification: {countText(finding.organization_email_classification.accepted_count)} matches in accepted domains; {countText(finding.organization_email_classification.outside_accepted_count)} outside accepted domains. {finding.organization_email_classification.scope}</p>}
        <p className="reader-locations">{locations.length ? `Where: ${locations.slice(0, 20).join('; ')}${locations.length > 20 ? ` and ${locations.length - 20} more` : ''}` : 'Where: location not reported (whole-file finding).'}</p>
        {samples.length > 0 && <div className="reader-samples"><p>Samples, as reported by the scanner (database values arrive masked):</p><ul>{samples.slice(0, 10).map((sample, index) => <li key={index}><code>{String(sample).slice(0, 500)}</code></li>)}</ul>{samples.length > 10 && <p>{samples.length - 10} more samples are in the full data export.</p>}</div>}
        {finding.policy_evaluation && <p className="reader-meta">Instruction policy response: {evidenceLabel(finding.policy_evaluation.action)} · source {evidenceLabel(finding.policy_evaluation.source_channel)}</p>}
    </li>;
}

function processNodeIndex(diagram) {
    const nodes = asArray(diagram?.nodes);
    const edges = asArray(diagram?.edges);
    return { nodes, edges, byId: new Map(nodes.map(node => [node.id, node])) };
}

function FileReferenceList({ title, entries, index, otherEnd, onOpenFile, emptyText }) {
    return <div className="reader-references"><h5>{title} ({entries.length})</h5>
        {!entries.length ? <p>{emptyText}</p> : <ul>{entries.slice(0, 100).map((edge, i) => {
            const other = index.byId.get(otherEnd(edge));
            const name = other?.label || otherEnd(edge);
            return <li key={`${edge.id}:${i}`}>
                <span className="reader-edge-label">{edge.label || 'references'}</span>{' '}
                {other?.kind === 'file' && other.path ? <button type="button" className="file-link" onClick={() => onOpenFile(other.path)}>{other.path}</button> : <span>{name}{other?.kind ? ` (${other.kind === 'unresolved' ? 'unresolved reference' : evidenceLabel(other.kind)})` : ''}</span>}
                {edge.status && edge.status !== 'resolved' && <span> · STATUS: UNKNOWN — UNVERIFIED</span>}
            </li>;
        })}</ul>}
        {entries.length > 100 && <p>{entries.length - 100} more references are in the full data export.</p>}
    </div>;
}

function FileDetail({ file, result, onOpenFile, headingId }) {
    const index = React.useMemo(() => processNodeIndex(result.process_diagram), [result]);
    const artifactRole = file.effective_artifact_role === 'execution_component' ? 'active' : file.artifact_role || 'active';
    const fileNodeIds = new Set(index.nodes.filter(node => node.kind === 'file' && node.path === file.path).map(node => node.id));
    const steps = index.nodes.filter(node => node.kind === 'step' && (node.path === file.path || asArray(node.citations).some(citation => citation.path === file.path)));
    const stepIds = new Set(steps.map(node => node.id));
    const incoming = index.edges.filter(edge => fileNodeIds.has(edge.target) && !fileNodeIds.has(edge.source) && !stepIds.has(edge.source));
    const outgoing = index.edges.filter(edge => fileNodeIds.has(edge.source) && !fileNodeIds.has(edge.target) && !stepIds.has(edge.target));
    const findings = asArray(file.findings);
    const issues = findings.filter(finding => isIssueFinding(finding, artifactRole));
    const others = findings.filter(finding => !isIssueFinding(finding, artifactRole));
    const stepLine = node => { const citation = asArray(node.citations).find(item => item.path === file.path && item.line_accuracy === 'exact' && item.line); return citation ? `line ${citation.line}` : ''; };
    return <article className="reader-detail" aria-labelledby={headingId}>
        <h4 id={headingId} tabIndex={-1} className="reader-path">{file.path}</h4>
        <p className="reader-meta">{file.skipped ? 'Skipped' : evidenceLabel(file.assessment_state, 'Assessment not reported')} · {evidenceLabel(artifactRole)} · {Number.isFinite(file.size) ? `${file.size.toLocaleString()} bytes` : 'size not reported'}</p>
        {file.reason && <p className="reader-meta">{file.reason}</p>}
        {file.file_type_policy?.potential_upload_control_bypass && <p className="home-warning">Executable source behind a document extension. Malware is not established.</p>}
        <h5>Findings ({issues.length}{others.length ? ` + ${others.length} informational` : ''})</h5>
        {!findings.length && <p>No scanner findings in this file. This does not certify the file as safe.</p>}
        <ul className="reader-findings">{issues.map((finding, i) => <ReaderFinding key={`i${i}`} finding={finding} artifactRole={artifactRole} />)}</ul>
        {others.length > 0 && <details className="reader-informational"><summary>Informational signals ({others.length})</summary><ul className="reader-findings">{others.map((finding, i) => <ReaderFinding key={`o${i}`} finding={finding} artifactRole={artifactRole} />)}</ul></details>}
        {file.database_profile ? <DatabaseProfile profile={file.database_profile} /> : <FileAnalysisEvidence file={file} />}
        <h5>Documented steps ({steps.length})</h5>
        {!steps.length ? <p>No documented steps were extracted from this file.</p> : <ol className="reader-steps">{steps.slice(0, 100).map(node => <li key={node.id}>{node.text || node.label}{stepLine(node) && <span className="reader-meta"> · {stepLine(node)}</span>}</li>)}</ol>}
        {!result.process_diagram ? <p>References are not available: this report has no process diagram.</p> : <>
            <FileReferenceList title="Referenced by" entries={incoming} index={index} otherEnd={edge => edge.source} onOpenFile={onOpenFile} emptyText="No other component references this file in source." />
            <FileReferenceList title="References out" entries={outgoing} index={index} otherEnd={edge => edge.target} onOpenFile={onOpenFile} emptyText="This file references no other component in source." />
        </>}
        <p className="reader-meta">References are static source evidence; runtime execution is unverified.</p>
    </article>;
}

function FileReadingPane({ result, selectedPath, onSelect, onOpenFile }) {
    const files = asArray(result.files);
    const rows = React.useMemo(() => files.map(file => {
        const issues = fileIssueFindings(file);
        return { file, issues: issues.length, severity: topSeverity(issues), folder: fileFolder(file.path), type: fileType(file.path),
            notCleared: coverageNotCleared(file.database_profile?.coverage?.status) };
    }), [result]);
    const issueCount = rows.filter(row => row.issues > 0).length;
    const [scope, setScope] = useState(issueCount ? 'issues' : 'all');
    const [folder, setFolder] = useState('');
    const [type, setType] = useState('');
    const [severity, setSeverity] = useState('');
    const [query, setQuery] = useState('');
    const list = useRef(null);
    const folders = [...new Set(rows.map(row => row.folder))].sort();
    const types = [...new Set(rows.map(row => row.type))].sort();
    const severities = SEVERITY_ORDER.filter(value => rows.some(row => row.severity === value));
    const needle = query.trim().toLowerCase();
    const visible = rows.filter(row => (scope === 'all' || row.issues > 0) && (!folder || row.folder === folder) && (!type || row.type === type)
        && (!severity || row.severity === severity) && (!needle || String(row.file.path).toLowerCase().includes(needle)))
        .sort((left, right) => (right.issues > 0) - (left.issues > 0) || (SEVERITY_ORDER.indexOf(left.severity) + 1 || 9) - (SEVERITY_ORDER.indexOf(right.severity) + 1 || 9) || String(left.file.path).localeCompare(String(right.file.path)));
    const shown = visible.slice(0, 400);
    const selected = files.find(file => file.path === selectedPath);
    function moveFocus(event) {
        const buttons = Array.from(list.current?.querySelectorAll('button[data-reader-file]') || []);
        const current = buttons.indexOf(document.activeElement);
        let next = null;
        if (event.key === 'ArrowDown') next = Math.min(buttons.length - 1, current + 1);
        else if (event.key === 'ArrowUp') next = Math.max(0, current - 1);
        else if (event.key === 'Home') next = 0;
        else if (event.key === 'End') next = buttons.length - 1;
        if (next === null || !buttons.length) return;
        event.preventDefault();
        buttons[next].focus();
    }
    return <section className="file-reader" aria-labelledby="file-reader-title" data-file-reader="true">
        <h3 id="file-reader-title">Files</h3>
        <p>Pick a file to read its findings, steps, references and database profile. Arrow keys move through the list; Enter opens a file.</p>
        <div className="file-reader-layout">
            <div className="file-reader-list-panel">
                <div className="file-reader-scope" role="group" aria-label="Which files to list">
                    <button type="button" aria-pressed={scope === 'issues'} onClick={() => setScope('issues')}>Files with issues ({issueCount})</button>
                    <button type="button" aria-pressed={scope === 'all'} onClick={() => setScope('all')}>All files ({rows.length})</button>
                </div>
                <div className="file-reader-filters">
                    <label>Search<input type="search" value={query} onChange={event => setQuery(event.target.value)} placeholder="Part of a path" /></label>
                    <label>Folder<select value={folder} onChange={event => setFolder(event.target.value)}><option value="">All folders</option>{folders.map(value => <option key={value} value={value}>{value}</option>)}</select></label>
                    <label>Type<select value={type} onChange={event => setType(event.target.value)}><option value="">All types</option>{types.map(value => <option key={value} value={value}>{value}</option>)}</select></label>
                    <label>Severity<select value={severity} onChange={event => setSeverity(event.target.value)}><option value="">Any severity</option>{severities.map(value => <option key={value} value={value}>{value}</option>)}</select></label>
                </div>
                <p role="status" className="file-reader-count">{visible.length} of {rows.length} files shown{visible.length > shown.length ? `; first ${shown.length} listed, narrow the filters to see the rest` : ''}.</p>
                <ul className="file-reader-list" ref={list} onKeyDown={moveFocus} aria-label="Files">
                    {shown.map(row => <li key={row.file.path}>
                        <button type="button" data-reader-file="true" aria-current={row.file.path === selectedPath ? 'true' : undefined} onClick={() => onSelect(row.file.path)}>
                            <span className="file-reader-path">{row.file.path}</span>
                            <span className="file-reader-tags">{row.issues ? `${row.issues} ${row.issues === 1 ? 'issue' : 'issues'}` : 'no issues'}{row.severity ? ` · ${row.severity}` : ''}{row.file.database_profile ? ' · database' : ''}{row.notCleared ? ' · NOT CLEARED' : ''}</span>
                        </button>
                    </li>)}
                </ul>
                {!visible.length && <p>No files match these filters.</p>}
            </div>
            <div className="file-reader-detail-panel">
                {selected ? <FileDetail key={selected.path} file={selected} result={result} onOpenFile={onOpenFile || onSelect} headingId="file-reader-detail-heading" />
                    : selectedPath ? <p role="note">The file {selectedPath} is not in this report's file list. It may have been omitted by scan limits.</p>
                    : <p>Select a file from the list to read its details.</p>}
            </div>
        </div>
    </section>;
}

function ArchitectureOverview({ overview, onOpenFile }) {
    const [areaId, setAreaId] = useState(null);
    const [showAllLinks, setShowAllLinks] = useState(false);
    if (!overview) return <p>The area overview is not available in this report. Use the All files map, or run a fresh scan with Injecticide 0.16.0 or later.</p>;
    const areas = asArray(overview.areas);
    const services = asArray(overview.shared_services);
    const stores = asArray(overview.data_stores);
    const externals = asArray(overview.external_systems);
    const links = asArray(overview.links);
    const names = new Map();
    [...areas, ...services, ...stores, ...externals].forEach(item => names.set(item.id, item.label || item.path || item.id));
    const area = areas.find(item => item.id === areaId);
    const orderedLinks = [...links].sort((left, right) => (right.write || right.untrusted ? 1 : 0) - (left.write || left.untrusted ? 1 : 0) || (right.count || 0) - (left.count || 0));
    const shownLinks = showAllLinks ? orderedLinks : orderedLinks.slice(0, 25);
    return <div className="arch-overview" data-architecture-overview="true">
        <p>Functional areas: {areas.length} · shared services: {services.length} · data stores: {stores.length} · external systems: {externals.length}{Number.isFinite(overview.unassigned_files) && overview.unassigned_files > 0 ? ` · ${overview.unassigned_files} files not assigned to an area` : ''}. Select an area to list its files.</p>
        <h4>Functional areas</h4>
        {!areas.length && <p>No functional areas were identified.</p>}
        <ul className="arch-areas">{areas.map(item => <li key={item.id}>
            <button type="button" className="arch-area-card" aria-pressed={item.id === areaId} aria-controls="arch-area-files" onClick={() => setAreaId(item.id === areaId ? null : item.id)}>
                <span className="arch-area-source">{item.source === 'declared' ? 'Declared by the skill' : item.source === 'inferred' ? 'Inferred by Injecticide' : 'Source not reported'}</span>
                <strong>{item.label || item.id}</strong>
                <span className="arch-area-counts">{asArray(item.files).length} {asArray(item.files).length === 1 ? 'file' : 'files'}{Number.isFinite(item.steps) ? ` · ${item.steps} ${item.steps === 1 ? 'step' : 'steps'}` : ''}</span>
                {asArray(item.risk_badges).length > 0 && <span className="arch-badges">{item.risk_badges.map((badge, i) => <span key={`${badge.code}:${i}`} className="arch-risk-badge">{badge.label || evidenceLabel(badge.code)}{Number.isFinite(badge.count) ? ` ${badge.count}` : ''}</span>)}</span>}
            </button>
        </li>)}</ul>
        <div id="arch-area-files" className="arch-area-files" aria-live="polite">
            {area && <>
                <h5>Files in {area.label || area.id} ({asArray(area.files).length})</h5>
                {area.basis && <p className="reader-meta">Why these files: {area.basis}</p>}
                <ul>{asArray(area.files).map(path => <li key={path}><button type="button" className="file-link" onClick={() => onOpenFile(path)}>{path}</button>{asArray(area.entry_files).includes(path) && <span className="arch-entry"> · entry file</span>}</li>)}</ul>
            </>}
        </div>
        <h4>Shared services ({services.length})</h4>
        {!services.length ? <p>None identified.</p> : <ul className="arch-list">{services.map(item => <li key={item.id}>
            <strong>{item.label || item.id}</strong>{item.path && <> · <button type="button" className="file-link" onClick={() => onOpenFile(item.path)}>{item.path}</button></>}
            <span className="reader-meta"> · used by {asArray(item.used_by).map(id => names.get(id) || id).join(', ') || 'no area reported'}</span>
        </li>)}</ul>}
        <h4>Data stores ({stores.length})</h4>
        {!stores.length ? <p>None identified.</p> : <ul className="arch-list">{stores.map(item => <li key={item.id} className={coverageNotCleared(item.coverage_status) ? 'arch-store-not-cleared' : ''}>
            <strong>{item.label || item.id}</strong>{item.path && <> · <button type="button" className="file-link" onClick={() => onOpenFile(item.path)}>{item.path}</button></>}
            <span className="reader-meta"> · {countText(item.row_count)} rows</span>{' '}
            <span className={`arch-coverage${coverageNotCleared(item.coverage_status) ? ' not-cleared' : ''}`}>{coverageStatusText(item.coverage_status)}</span>{' '}
            <DataClassBadges classes={item.data_classes} />
        </li>)}</ul>}
        <h4>External systems ({externals.length})</h4>
        {!externals.length ? <p>None identified.</p> : <ul className="arch-list">{externals.map(item => <li key={item.id}>
            <strong>{item.label || item.id}</strong> <span className="reader-meta">({evidenceLabel(item.kind, 'kind not reported')})</span>{' · '}
            <span>{item.direction === 'write' ? 'Writes to it' : item.direction === 'read' ? 'Reads from it' : 'Direction unknown'}</span>
            {item.untrusted && <span className="arch-untrusted"> · Untrusted content</span>}
            {asArray(item.evidence).length > 0 && <span className="reader-meta"> · seen in {item.evidence.slice(0, 5).map((evidence, i) => <React.Fragment key={i}>{i ? ', ' : ''}<button type="button" className="file-link" onClick={() => onOpenFile(evidence.path)}>{evidence.path}{Number.isInteger(evidence.line) ? `:${evidence.line}` : ''}</button></React.Fragment>)}{item.evidence.length > 5 ? ` and ${item.evidence.length - 5} more` : ''}</span>}
        </li>)}</ul>}
        <h4>Connections ({links.length})</h4>
        <p className="reader-meta">Aggregated source references between areas, services, stores and external systems. Writes and untrusted content are listed first. Runtime use is unverified.</p>
        {!links.length ? <p>No connections were aggregated.</p> : <ul className="arch-links">{shownLinks.map((link, index) => <li key={index} className={link.write || link.untrusted ? 'arch-link-flagged' : ''}>
            {names.get(link.source) || link.source} → {names.get(link.target) || link.target}
            <span className="reader-meta"> · {Number.isFinite(link.count) ? `${link.count} ${link.count === 1 ? 'reference' : 'references'}` : 'count not reported'}</span>
            {link.write && <span className="arch-flag"> · writes</span>}{link.untrusted && <span className="arch-flag"> · untrusted content</span>}
        </li>)}</ul>}
        {links.length > 25 && <button type="button" onClick={() => setShowAllLinks(value => !value)}>{showAllLinks ? 'Show fewer connections' : `Show all ${links.length} connections`}</button>}
    </div>;
}

// The hierarchy partitions the complete analyzed graph. Paging affects only the
// current drawing; it never removes a component from the hierarchy or JSON.
function componentHierarchy(graph) {
    const groups = new Map(), owner = new Map(), byId = new Map(graph.nodes.map(n => [n.id, n]));
    function group(id, label, parent = null, basis = 'Grouped by component type') {
        if (!groups.has(id)) {
            groups.set(id, {id, label, parent, basis, children: [], members: new Set()});
            if (parent) groups.get(parent).children.push({group: id});
        }
        return groups.get(id);
    }
    group('root', 'System overview', null, 'Static source relationships; runtime unverified');
    const categories = [ ['skills','Skills'], ['mcp','MCP servers'], ['tools','Tools & code'],
        ['resources','Package resources'], ['external','External systems'], ['capabilities','Capabilities'],
        ['approvals','Approval mentions'], ['unresolved','Unresolved references'] ];
    categories.forEach(([id,label]) => group(id,label,'root'));
    const skillRoots = [...new Set(graph.nodes.filter(n => n.path && /(^|\/)skill\.md$/i.test(n.path))
        .map(n => n.path.split('/').slice(0,-1).join('/')))].sort((a,b)=>b.length-a.length || a.localeCompare(b));
    function fileGroup(node) {
        const root = skillRoots.find(path => !path || node.path.startsWith(path + '/'));
        let parent = 'resources', relative = node.path;
        if (root !== undefined) {
            parent = 'skill:' + root;
            group(parent, root.split('/').pop() || 'Root skill', 'skills', 'Grouped by the nearest packaged SKILL.md directory');
            relative = root ? node.path.slice(root.length + 1) : node.path;
        }
        const folders = relative.split('/').slice(0,-1);
        for (const folder of folders) {
            const id = parent + '/' + folder;
            group(id, folder, parent, 'Grouped by package directory'); parent = id;
        }
        return parent;
    }
    for (const node of graph.nodes) {
        const kind = node.kind;
        const parent = node.path ? fileGroup(node) : kind === 'mcp' ? 'mcp'
            : ['tool','code','memory'].includes(kind) ? 'tools'
            : ['retrieval','output','external_reference'].includes(kind) ? 'external'
            : kind === 'approval' ? 'approvals' : kind === 'unresolved_reference' ? 'unresolved'
            : kind === 'capability' ? 'capabilities' : 'resources';
        owner.set(node.id, parent);
        groups.get(parent).children.push({node: node.id});
        for (let id = parent; id; id = groups.get(id).parent) groups.get(id).members.add(node.id);
    }
    for (const item of groups.values()) item.children = item.children.filter(child => !child.group || groups.get(child.group).members.size)
        .sort((a,b) => Number(Boolean(b.group))-Number(Boolean(a.group)) ||
            (a.group ? groups.get(a.group).label : byId.get(a.node).label).localeCompare(b.group ? groups.get(b.group).label : byId.get(b.node).label));
    return {groups, owner, byId, graph};
}

function componentChildren(tree, group) {
    return group.id === 'root' ? [
        ...tree.groups.get('skills').children,
        ...group.children.filter(child => child.group !== 'skills')
    ] : group.children;
}

function groupEdgePath(a,b) {
    const sx=a.x+220,sy=a.y+50,tx=b.x,ty=b.y+50;
    if (a.y===b.y && b.x-a.x===300) return `M${sx} ${sy} H${tx}`;
    // Use the gutters below cards and beside columns. A long same-row edge
    // must not disappear under an intermediate card and imply a false chain.
    const lane=Math.max(a.y,b.y)+125;
    return `M${sx} ${sy} H${sx+20} V${lane} H${tx-20} V${ty} H${tx}`;
}

function componentView(tree, groupId = 'root', page = 0) {
    const group = tree.groups.get(groupId), pageSize = 18;
    const allChildren = componentChildren(tree,group);
    const pages = Math.max(1, Math.ceil(allChildren.length/pageSize));
    page = Math.min(Math.max(0,page),pages-1);
    const children = allChildren.slice(page*pageSize,(page+1)*pageSize), assignment = new Map(), entries = [];
    const breadcrumb = [];
    for (let current = group; current; current = tree.groups.get(current.parent)) breadcrumb.unshift({id:current.id,label:current.label});
    for (const child of children) {
        const item = child.group ? tree.groups.get(child.group) : tree.byId.get(child.node);
        const id = child.group ? 'group:' + child.group : child.node;
        const members = child.group ? item.members : new Set([child.node]);
        for (const member of members) assignment.set(member,id);
        entries.push({id, group:child.group || null, label:child.group ? item.label : item.path?.split('/').pop() || item.label,
            kind:child.group ? (child.group.startsWith('skill:') || child.group === 'skills' ? 'skill' : child.group === 'mcp' ? 'mcp' : 'artifact') : item.kind,
            count:members.size, boundary:false});
    }
    function outsideGroup(id) {
        let item = tree.groups.get(tree.owner.get(id));
        // An outside skill keeps its identity; other systems use their category.
        while (item.parent && tree.groups.get(item.parent).parent && !item.id.startsWith('skill:')) item = tree.groups.get(item.parent);
        while (item.id.startsWith('skill:') && item.parent.startsWith('skill:')) item = tree.groups.get(item.parent);
        return item;
    }
    const boundaryCounts = new Map();
    for (const edge of tree.graph.edges) {
        const a = assignment.has(edge.source), b = assignment.has(edge.target);
        if (a === b) continue;
        const other = a ? edge.target : edge.source;
        if (group.members.has(other)) continue; // collapsed elsewhere on a sibling page
        const outside = outsideGroup(other);
        boundaryCounts.set(outside.id,(boundaryCounts.get(outside.id)||0)+1);
    }
    const boundaries = [...boundaryCounts].sort((a,b)=>b[1]-a[1] || a[0].localeCompare(b[0])).slice(0,6);
    for (const [id] of boundaries) {
        const outside = tree.groups.get(id), bid = 'boundary:' + id;
        entries.push({id:bid,group:id,label:'Outside: ' + outside.label,kind:'external_reference',
            count:[...outside.members].filter(member=>!group.members.has(member)).length,boundary:true});
        for (const member of outside.members) if (!group.members.has(member)) assignment.set(member,bid);
    }
    const pairs = new Map(); let collapsed = 0, excluded = 0;
    for (const edge of tree.graph.edges) {
        if (!group.members.has(edge.source) && !group.members.has(edge.target)) continue;
        const source = assignment.get(edge.source), target = assignment.get(edge.target);
        if (!source || !target) {excluded++;continue;}
        if (source === target) {collapsed++;continue;}
        const key = JSON.stringify([source,target]);
        if (!pairs.has(key)) pairs.set(key,{id:'link'+pairs.size,source,target,untrusted:false,write:false,source_edge_ids:[],evidence:[]});
        const pair = pairs.get(key); pair.untrusted ||= edge.untrusted; pair.write ||= edge.write;
        pair.source_edge_ids.push(edge.id);
        if (pair.evidence.length < 5) pair.evidence.push(...(edge.evidence || []).slice(0,5-pair.evidence.length));
    }
    const allEdges = [...pairs.values()], edges = allEdges.slice(0,100);
    const nodes = entries.map((entry,index)=>({id:entry.id,kind:entry.kind,label:entry.label.slice(0,160),
        x:40+(index%3)*300,y:30+Math.floor(index/3)*150,trust:'unknown',sensitivity:'unknown',
        controls:entry.boundary ? 'Outside selected group. Static relationship; runtime unverified.' :
            `${entry.count} analyzed components. ${entry.group ? tree.groups.get(entry.group).basis : 'Source: '+(tree.byId.get(entry.id).path || tree.byId.get(entry.id).sources?.join('; ') || 'static evidence')}`.slice(0,1000)}));
    const scope = `${breadcrumb.map(b=>b.label).join(' / ')} · Page ${page+1}/${pages} · ${group.members.size} components in scope`;
    const sourceEdges=tree.graph.edges.filter(edge=>group.members.has(edge.source)||group.members.has(edge.target));
    const referencedIds=new Set(sourceEdges.flatMap(edge=>[edge.source,edge.target]));
    return {schema:'injecticide-group-view/v1',group_id:groupId,page:page+1,pages,breadcrumb,scope,
        grouping_basis:group.basis,runtime_verified:false,entries,collapsed_relationships:collapsed,
        not_drawn_relationships:excluded,not_drawn_connections:Math.max(0,allEdges.length-edges.length),
        not_drawn_boundary_groups:Math.max(0,boundaryCounts.size-boundaries.length),
        collapsed_children:allChildren.length-children.length,
        map:{schema_version:1,name:breadcrumb.map(b=>b.label).join(' / ').slice(0,160),nodes,
            edges:edges.map(({id,source,target,untrusted,write})=>({id,source,target,untrusted,write}))},
        connections:edges, source_nodes:tree.graph.nodes.filter(node=>group.members.has(node.id)),
        boundary_source_nodes:tree.graph.nodes.filter(node=>referencedIds.has(node.id)&&!group.members.has(node.id)),
        source_edges:sourceEdges};
}

// Uncompressed ZIP with UTF-8 names. One download avoids browser multi-download
// blocking. PNGs are already compressed; no dependency or remote service needed.
async function groupExportZip(files) {
    const encoder = new TextEncoder(), records = [], directory = []; let offset = 0, bytes = 0;
    function header(size) {const data = new Uint8Array(size);return [data,new DataView(data.buffer)];}
    for (const file of files) {
        const name = encoder.encode(file.name), data = new Uint8Array(await file.blob.arrayBuffer());
        bytes += data.length;
        if (bytes > 128*1024*1024) throw Error('Export exceeds 128 MiB. Export a smaller group.');
        let crc = 0xffffffff;
        for (const byte of data) {crc ^= byte;for(let bit=0;bit<8;bit++) crc = (crc>>>1)^((crc&1)?0xedb88320:0);}
        crc = (crc^0xffffffff)>>>0;
        const [local,lv] = header(30);lv.setUint32(0,0x04034b50,true);lv.setUint16(4,20,true);lv.setUint16(6,0x800,true);
        lv.setUint16(12,0x21,true); // Valid DOS date: 1980-01-01; deterministic archive metadata.
        lv.setUint32(14,crc,true);lv.setUint32(18,data.length,true);lv.setUint32(22,data.length,true);lv.setUint16(26,name.length,true);
        records.push(local,name,data);
        const [central,cv] = header(46);cv.setUint32(0,0x02014b50,true);cv.setUint16(4,20,true);cv.setUint16(6,20,true);cv.setUint16(8,0x800,true);
        cv.setUint16(14,0x21,true);
        cv.setUint32(16,crc,true);cv.setUint32(20,data.length,true);cv.setUint32(24,data.length,true);cv.setUint16(28,name.length,true);cv.setUint32(42,offset,true);
        directory.push(central,name);offset += local.length+name.length+data.length;
    }
    const [end,ev] = header(22);ev.setUint32(0,0x06054b50,true);ev.setUint16(8,files.length,true);ev.setUint16(10,files.length,true);
    ev.setUint32(12,directory.reduce((sum,d)=>sum+d.length,0),true);ev.setUint32(16,offset,true);
    return new Blob([...records,...directory,end],{type:'application/zip'});
}

function GroupedArchitecture({result,onOpenFile,buildInfo}) {
    const graph = result.process_diagram.component_graph;
    const tree = React.useMemo(()=>componentHierarchy(graph),[graph]);
    const [groupId,setGroupId] = useState('root'), [page,setPage] = useState(0), [selected,setSelected] = useState(null);
    const [busy,setBusy] = useState(false), [message,setMessage] = useState('');
    const exportTimestamp = React.useMemo(()=>filenameTimestamp(),[result]);
    const view = React.useMemo(()=>componentView(tree,groupId,page),[tree,groupId,page]);
    function open(id) {setGroupId(id);setPage(0);setSelected(null);}
    const filename = (kind,ext)=>scanDownloadName(result,buildInfo,kind,ext,exportTimestamp);
    // Put both identities first: the shared filename helper bounds kind labels.
    const stem = (item)=>'group-'+[...tree.groups.keys()].indexOf(item.group_id)+'-p'+String(item.page).padStart(2,'0')+'-'+
        item.breadcrumb.slice(1).map(b=>b.label).join('-').replace(/[^a-z0-9-]+/gi,'-').slice(0,70)+
        (item.group_id==='root'?'overview':'');
    const legend = 'Groups collapse supporting files. Outside = boundary group. Gold = declared untrusted content or writes. Runtime unverified.';
    const exportView = item => ({...item,artifact_sha256:result.governance_evidence?.artifact_sha256 || null,
        analysis_limits:graph.limits || [],analysis_scope:graph.scope});
    function saveBlob(blob,name) {const url=URL.createObjectURL(blob),link=document.createElement('a');link.href=url;link.download=name;link.click();setTimeout(()=>URL.revokeObjectURL(url),1500);}
    async function png(item) {return downloadMapPng(item.map,'',{...MAP_KINDS,approval:'Approval mention · unverified'},{returnBlob:true,scope:item.scope,groupedRouting:true,
        boundaryIds:item.entries.filter(entry=>entry.boundary).map(entry=>entry.id),
        nodeDetails:Object.fromEntries(item.entries.map(entry=>[entry.id,entry.group?`${entry.count} analyzed components`:'Static source evidence'])),
        legend:`${legend} ${item.not_drawn_relationships} source relationships not drawn on this page; see paired JSON.`});}
    async function exportPng() {
        setBusy(true);try {saveBlob(await png(view),filename(stem(view),'png'));setMessage('PNG exported. Export JSON for full scope and evidence.');}
        catch(error){setMessage(error.message);}finally{setBusy(false);}
    }
    async function exportAll() {
        setBusy(true);setMessage('Preparing group exports…');
        try {
            const files = [], manifest = []; let totalBytes = 0;
            for (const group of tree.groups.values()) {
                if (!group.members.size) continue;
                const pages = Math.max(1,Math.ceil(componentChildren(tree,group).length/18));
                for (let page=0;page<pages;page++) {
                    const item = componentView(tree,group.id,page), name=stem(item);
                    setMessage(`Exporting ${item.breadcrumb.map(b=>b.label).join(' / ')} — page ${page+1}/${pages}`);
                    const json=new Blob([JSON.stringify(exportView(item),null,2)]),image=await png(item);
                    totalBytes += json.size+image.size;
                    if (totalBytes>128*1024*1024) throw Error('Export exceeds 128 MiB. Export individual groups instead.');
                    files.push({name:name+'.json',blob:json},{name:name+'.png',blob:image});
                    manifest.push({group_id:group.id,breadcrumb:item.breadcrumb,page:page+1,pages,json:name+'.json',png:name+'.png'});
                    await new Promise(resolve=>setTimeout(resolve,0));
                }
            }
            files.push({name:'manifest.json',blob:new Blob([JSON.stringify({schema:'injecticide-group-export/v1',
                artifact_sha256:result.governance_evidence?.artifact_sha256,runtime_verified:false,views:manifest},null,2)])});
            saveBlob(await groupExportZip(files),filename('all-groups','zip'));setMessage(`Exported ${manifest.length} paired PNG/JSON views.`);
        } catch(error){setMessage(`Export failed: ${error.message}`);}finally{setBusy(false);}
    }
    const current = tree.groups.get(groupId), selectedNode = selected && tree.byId.get(selected);
    const width=940,height=Math.max(210,Math.ceil(view.entries.length/3)*150+50);
    const positions=new Map(view.map.nodes.map(n=>[n.id,n]));
    return <section className="group-explorer" data-group-explorer="true" aria-label="Grouped architecture">
        <h3>Architecture explorer</h3><p>Start with skills, MCP servers and supporting systems. Open a group to drill down to files and connection evidence.</p>
        <nav aria-label="Diagram breadcrumbs">{view.breadcrumb.map((crumb,index)=><React.Fragment key={crumb.id}>{index>0 && <span> / </span>}<button type="button" aria-current={crumb.id===groupId?'page':undefined} onClick={()=>open(crumb.id)}>{crumb.label}</button></React.Fragment>)}</nav>
        <p>{current.basis}. Static references describe relationships; execution and approval enforcement remain unverified.</p>
        <div className="process-toolbar"><button disabled={busy||!view.entries.length} onClick={exportPng}>Export group PNG</button>
            <button disabled={busy} onClick={()=>downloadProcessFile(exportView(view),filename(stem(view),'json'),'application/json')}>Export group JSON</button>
            <button disabled={busy||!graph.nodes.length} onClick={exportAll}>Export all groups (PNG + JSON)</button></div>
        <p role="status">{message || `${current.members.size} components in this group · ${view.collapsed_children} children on other pages · ${view.collapsed_relationships} relationships inside collapsed groups.`}</p>
        <div className="process-toolbar"><button disabled={page===0} onClick={()=>{setPage(page-1);setSelected(null);}}>Previous diagram page</button><span>Page {view.page} of {view.pages}</span><button disabled={view.page>=view.pages} onClick={()=>{setPage(page+1);setSelected(null);}}>Next diagram page</button></div>
        <p className="process-note">{legend} {view.not_drawn_relationships} relationships and {view.not_drawn_boundary_groups} boundary groups are outside this page. {view.not_drawn_connections} additional connections are recorded in JSON.</p>
        {!!graph.limits?.length && <p className="home-warning">The underlying scan has {graph.limits.length} recorded limits. This hierarchy covers analyzed components; it does not establish complete package or runtime coverage.</p>}
        <div className="group-diagram-scroll" tabIndex={0} aria-label="Group diagram; scroll to explore"><div className="group-diagram" style={{width,height}}>
            <svg width={width} height={height} aria-hidden="true"><defs><marker id="group-arrow" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0 0 L8 4 L0 8" fill="#91cbbb"/></marker></defs>{view.map.edges.map(edge=>{
                const a=positions.get(edge.source),b=positions.get(edge.target);return <path key={edge.id} d={groupEdgePath(a,b)} className={`group-edge${edge.untrusted||edge.write?' flagged':''}`} markerEnd="url(#group-arrow)"/>;
            })}</svg>
            {view.entries.map((entry,index)=><button key={entry.id} type="button" className={`group-node kind-${entry.kind}${entry.boundary?' boundary':''}`} style={{left:40+(index%3)*300,top:30+Math.floor(index/3)*150}}
                onClick={()=>entry.group?open(entry.group):setSelected(entry.id)}><span>{entry.boundary?'Outside selected group':entry.group?'Open group':entry.kind==='approval'?'Approval mention · unverified':MAP_KINDS[entry.kind] || entry.kind}</span><strong>{entry.label}</strong><small>{entry.group?`${entry.count} components · drill down`:'Inspect source & connections'}</small></button>)}
        </div></div>
        {selectedNode && <section className="process-inspector"><h4>{selectedNode.path || selectedNode.label}</h4><p>{selectedNode.evidence || 'Package component identified by static analysis.'} Runtime unverified.</p>
            {selectedNode.kind==='unresolved_reference' && <p>STATUS: UNKNOWN — UNVERIFIED. Reference status: {selectedNode.status || 'unresolved'}.</p>}
            {selectedNode.path && <button onClick={()=>onOpenFile(selectedNode.path)}>Open file evidence</button>}
            {!!selectedNode.finding_ids?.length && <p>Finding types: {selectedNode.finding_ids.join(', ')}</p>}
            <ul>{graph.edges.filter(e=>e.source===selected||e.target===selected).slice(0,100).map(edge=><li key={edge.id}>{tree.byId.get(edge.source)?.label} → {tree.byId.get(edge.target)?.label}
                <ul>{(edge.evidence||[]).map((e,index)=><li key={index}>{e.label} · {e.status} · <button onClick={()=>onOpenFile(e.citation.path)}>{e.citation.path}{e.citation.line_accuracy==='exact'?`:${e.citation.line}`:' (file citation)'}</button></li>)}</ul></li>)}</ul>
            {graph.edges.filter(e=>e.source===selected||e.target===selected).length>100 && <p>First 100 connections shown; export group JSON for all connection evidence.</p>}</section>}
    </section>;
}

function ArchitectureViews({ result, onOpenFile, onAddToPlayground, buildInfo }) {
    const overview = result.process_diagram?.overview;
    const grouped = result.process_diagram?.component_graph;
    const [view, setView] = useState(grouped ? 'groups' : overview ? 'overview' : 'all');
    return <section className="architecture-views" aria-label="Skill architecture">
        <div className="process-toolbar architecture-view-switch" role="group" aria-label="Architecture view">
            {grouped && <button type="button" aria-pressed={view === 'groups'} onClick={() => setView('groups')}>Grouped explorer</button>}
            <button type="button" aria-pressed={view === 'overview'} onClick={() => setView('overview')}>Architecture overview</button>
            <button type="button" aria-pressed={view === 'all'} onClick={() => setView('all')}>All files map</button>
        </div>
        {view === 'groups' ? <GroupedArchitecture result={result} onOpenFile={onOpenFile} buildInfo={buildInfo} /> : view === 'overview' ? <ArchitectureOverview overview={overview} onOpenFile={onOpenFile} />
            : <SkillProcessDiagram result={result} onAddToPlayground={onAddToPlayground} buildInfo={buildInfo} />}
    </section>;
}

const ORG_POLICY_MAX_CHARS = 131072;
const ORG_POLICY_DOC_URL = 'https://github.com/Mr-GraphnStaff/Injecticide/blob/master/docs/org-policy.md';
const ORG_POLICY_REQUIREMENTS = [
    {id: 'no_local_network', title: 'No local network access', when: {extension_permission: ['localNetwork', 'loopbackNetwork']},
        requirement: 'Extensions must not request access to the local network or loopback services.'},
    {id: 'no_device_access', title: 'No camera, microphone or location', when: {extension_permission: ['camera', 'microphone', 'geolocation']},
        requirement: 'Extensions must not request camera, microphone or location access.'},
    {id: 'remote_skill_integrity', title: 'Require captured skill integrity', when: {all: [{extension_surface: 'remote_skill'}, {required_evidence: 'remote_skill_integrity'}]},
        requirement: 'Captured remote skills require consistent manifests and verified captured resource bytes.'},
    {id: 'no_scripts', title: 'No packaged scripts', when: {packaged_script: true},
        requirement: 'Packaged script files and observed embedded scripts are prohibited, whether invoked or not.'},
    {id: 'no_credentials', title: 'No stored credentials', when: {finding: 'hardcoded_secret'},
        requirement: 'Packages must not contain stored passwords, API keys or tokens detected by the scanner.'},
];

function addOrgPolicyRequirement(text, choice) {
    const policy = text.trim() ? JSON.parse(text) : {
        schema: 'injecticide-org-policy/v1', organization: 'Your organization',
        policy_name: 'Organization AI policy', compiled_date: new Date().toISOString().slice(0, 10),
        sources: [], rules: [], not_statically_checkable: [], verification_notes: [],
    };
    if (!policy || Array.isArray(policy) || typeof policy !== 'object' || !Array.isArray(policy.rules) || !Array.isArray(policy.sources)) {
        throw new Error('Use a policy object with sources and rules arrays before adding a requirement.');
    }
    const sourceTitle = 'Requirements entered in Injecticide; authority not independently verified';
    let source = policy.sources.find(item => item?.title === sourceTitle);
    if (!source) {
        let index = 1;
        while (policy.sources.some(item => item?.id === `USER_INPUT_${index}`)) index++;
        source = {id: `USER_INPUT_${index}`, title: sourceTitle};
        policy.sources.push(source);
    }
    let index = 1;
    while (policy.rules.some(item => item?.id === `${choice.id}_${index}`)) index++;
    policy.rules.push({id: `${choice.id}_${index}`, title: choice.title, source: source.id,
        requirement: choice.requirement, when: choice.when, effect: 'block', enforcement: 'mandatory'});
    return JSON.stringify(policy, null, 2);
}

async function checkOrgPolicy(text, signal) {
    const response = await fetch('/api/skills/policy/validate', {
        method: 'POST', headers: {'Content-Type': 'text/plain;charset=UTF-8'}, body: text, signal,
    });
    const result = await response.json();
    if (![200, 413, 422].includes(response.status) || !['valid', 'invalid', 'none'].includes(result.status)) {
        throw new Error('Policy validation is unavailable. Retry validation before scanning.');
    }
    return result;
}

function orgPolicyProblem(text) {
    if (!text.trim()) return '';
    if (new TextEncoder().encode(text).length > ORG_POLICY_MAX_CHARS) return 'The policy exceeds the 128 KiB limit.';
    try {
        const parsed = JSON.parse(text);
        return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? '' : 'The policy must be a JSON object ({ ... }).';
    } catch (error) {
        return `The policy is not valid JSON: ${String(error.message || 'parse error').slice(0, 200)}`;
    }
}

function App({ onBack, onNavigate, buildInfo }) {
    const [testConfig, setTestConfig] = useState({
        target_service: 'anthropic',
        api_key: '',
        model: '',
        endpoint_url: '',
        endpoint_name: '',
        payload_preset: '',
        test_categories: ['baseline'],
        custom_payloads: [],
        max_requests: 50,
        delay_between_requests: 0.5,
        requests_per_minute: 60,
        requests_per_hour: 1000
    });

    const [session, setSession] = useState(null);
    const [isRunning, setIsRunning] = useState(false);
    const [isShuttingDown, setIsShuttingDown] = useState(false);
    const [results, setResults] = useState([]);
    const [ws, setWs] = useState(null);
    const [customPayload, setCustomPayload] = useState('');
    const [endpointOptions, setEndpointOptions] = useState([]);
    const [payloadPresets, setPayloadPresets] = useState([]);
    const [payloadCategories, setPayloadCategories] = useState([]);
    const [optionsError, setOptionsError] = useState('');
    const [payloadCategoriesError, setPayloadCategoriesError] = useState('');
    const [skillFile, setSkillFile] = useState(null);
    const [skillRuntime, setSkillRuntime] = useState('auto');
    const [orgPolicy, setOrgPolicy] = useState('');
    const [orgPolicyNotice, setOrgPolicyNotice] = useState('');
    const [orgPolicyValidation, setOrgPolicyValidation] = useState({status: 'none', errors: [], warnings: []});
    const orgPolicyCheck = useRef({generation: 0, controller: null});
    const orgPolicyInput = useRef(null);
    const orgPolicyDetails = useRef(null);
    const [skillReaderPath, setSkillReaderPath] = useState(null);
    const [skillScanResult, setSkillScanResult] = useState(null);
    const [processPlayground, setProcessPlayground] = useState(null);
    const [skillScanError, setSkillScanError] = useState('');
    const [isScanningSkill, setIsScanningSkill] = useState(false);
    const [skillReportDepth, setSkillReportDepth] = useState('summary');
    const [skillReportScope, setSkillReportScope] = useState('overview');
    const [skillFindingFilter, setSkillFindingFilter] = useState('all');
    const [activeResultView, setActiveResultView] = useState('package');
    const resultWorkspace = useRef(null);
    const skillFileInput = useRef(null);
    const skillScanRequest = useRef(null);
    const orgPolicyFileInput = useRef(null);

    useEffect(() => { loadFindingLabels(); }, []);

    useEffect(() => () => {
        const pending = skillScanRequest.current;
        skillScanRequest.current = null;
        if (pending) {
            clearTimeout(pending.timer);
            pending.controller.abort();
        }
    }, []);


    useEffect(() => {
        const fetchOptions = async () => {
            try {
                const response = await fetch('/api/config/options');
                if (!response.ok) {
                    throw new Error('Failed to load saved configuration');
                }

                const data = await response.json();
                setEndpointOptions(data.endpoints || []);
                setPayloadPresets(data.payload_presets || []);
            } catch (error) {
                console.error('Config options error:', error);
                setOptionsError('Could not load saved endpoints or payload presets');
            }
        };

        fetchOptions();
    }, []);

    useEffect(() => {
        const fetchPayloadCategories = async () => {
            try {
                const response = await fetch('/api/payloads');
                if (!response.ok) {
                    throw new Error('Failed to load payload categories');
                }

                const data = await response.json();
                const categories = data.categories || [];
                setPayloadCategories(categories);

                if (categories.length === 0) {
                    return;
                }

                setTestConfig((current) => {
                    const availableIds = new Set(categories.map((category) => category.id));
                    const validSelections = (current.test_categories || []).filter((category) => availableIds.has(category));

                    if (validSelections.length > 0) {
                        return { ...current, test_categories: validSelections };
                    }

                    return { ...current, test_categories: [categories[0].id] };
                });
            } catch (error) {
                console.error('Payload category error:', error);
                setPayloadCategoriesError('Could not load payload categories');
            }
        };

        fetchPayloadCategories();
    }, []);

    const applyEndpointSelection = (name) => {
        const selected = endpointOptions.find((option) => option.name === name);

        setTestConfig((current) => ({
            ...current,
            endpoint_name: name,
            target_service: selected?.target_service || current.target_service,
            model: selected?.model || '',
            endpoint_url: selected?.endpoint_url || '',
            api_key: name ? '' : current.api_key,
        }));
    };

    const filterToAvailableCategories = (categories) => {
        if (!payloadCategories.length) {
            return categories || [];
        }

        const allowedCategories = new Set(payloadCategories.map((category) => category.id));
        const filtered = (categories || []).filter((category) => allowedCategories.has(category));

        if (filtered.length > 0) {
            return filtered;
        }

        return payloadCategories.length ? [payloadCategories[0].id] : [];
    };

    const applyPayloadPreset = (name) => {
        const preset = payloadPresets.find((item) => item.name === name);

        setTestConfig((current) => {
            const presetCategories = preset?.test_categories?.length ? preset.test_categories : ['baseline'];
            const validatedCategories = filterToAvailableCategories(presetCategories);

            return {
                ...current,
                payload_preset: name,
                test_categories: validatedCategories.length ? validatedCategories : current.test_categories,
                custom_payloads: preset?.custom_payloads || [],
            };
        });
    };

    const toggleCategorySelection = (categoryId) => {
        setTestConfig((current) => {
            const hasCategory = current.test_categories.includes(categoryId);
            const updatedCategories = hasCategory
                ? current.test_categories.filter((category) => category !== categoryId)
                : [...current.test_categories, categoryId];

            return { ...current, payload_preset: '', test_categories: updatedCategories };
        });
    };

    const selectedEndpoint = endpointOptions.find((option) => option.name === testConfig.endpoint_name);
    const selectedPreset = payloadPresets.find((option) => option.name === testConfig.payload_preset);
    const shouldShowEndpointUrl = (selectedEndpoint?.target_service || testConfig.target_service) === 'azure_openai';
    const disableControls = isRunning || isShuttingDown;
    
    const getPreparedTestConfig = () => {
        const maxRequestsValue = Number(testConfig.max_requests);
        const delayValue = Number(testConfig.delay_between_requests);
        const requestsPerMinuteValue = Number(testConfig.requests_per_minute);
        const requestsPerHourValue = Number(testConfig.requests_per_hour);

        if (!Number.isInteger(maxRequestsValue) || maxRequestsValue <= 0) {
            throw new Error('Please enter a valid positive integer for Max Requests.');
        }

        if (!Number.isFinite(delayValue) || delayValue < 0) {
            throw new Error('Please enter a valid non-negative number for Delay.');
        }

        if (!Number.isInteger(requestsPerMinuteValue) || requestsPerMinuteValue <= 0) {
            throw new Error('Please enter a valid positive integer for requests per minute.');
        }

        if (!Number.isInteger(requestsPerHourValue) || requestsPerHourValue <= 0) {
            throw new Error('Please enter a valid positive integer for requests per hour.');
        }

        const validatedCategories = filterToAvailableCategories(testConfig.test_categories);

        return {
            ...testConfig,
            test_categories: validatedCategories,
            max_requests: maxRequestsValue,
            delay_between_requests: delayValue,
            requests_per_minute: requestsPerMinuteValue,
            requests_per_hour: requestsPerHourValue,
        };
    };

    const startTest = async () => {
        const selectedEndpoint = endpointOptions.find((option) => option.name === testConfig.endpoint_name);
        const hasStoredKey = selectedEndpoint?.has_api_key;

        if (!testConfig.api_key && !hasStoredKey) {
            alert('Please enter an API key or select a configured endpoint with credentials');
            return;
        }

        let preparedConfig;

        try {
            preparedConfig = getPreparedTestConfig();
        } catch (error) {
            alert(error.message);
            return;
        }

        if (!preparedConfig.test_categories || preparedConfig.test_categories.length === 0) {
            alert('Select at least one payload category to run.');
            return;
        }

        setIsRunning(true);
        setResults([]);
        setActiveResultView('prompt');
        requestAnimationFrame(() => resultWorkspace.current?.scrollIntoView({ block: 'start' }));

        try {
            const response = await fetch('/api/test/start', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(preparedConfig)
            });

            if (!response.ok) {
                const errorDetails = await response.json().catch(() => ({}));
                const detailMessage = errorDetails?.detail ? JSON.stringify(errorDetails.detail) : response.statusText;
                throw new Error(detailMessage || 'Request was rejected by the server');
            }

            const data = await response.json();
            setSession(data);
            setResults(data.results || []);
            
            // Connect WebSocket for live updates
            const websocketProtocol = window.location.protocol === 'https:' ? 'wss' : 'ws';
            const websocket = new WebSocket(`${websocketProtocol}://${window.location.host}/ws/${data.session_id}`);
            
            websocket.onmessage = (event) => {
                const update = JSON.parse(event.data);
                setSession(update);
                setResults(update.results || []);
                
                if (update.status === 'completed' || update.status === 'failed' || update.status === 'cancelled') {
                    setIsRunning(false);
                    websocket.close();
                }
            };
            
            websocket.onerror = (error) => {
                console.error('WebSocket error:', error);
                setIsRunning(false);
            };
            
            setWs(websocket);
            
        } catch (error) {
            console.error('Failed to start test:', error);
            alert('Failed to start test: ' + error.message);
            setIsRunning(false);
        }
    };

    const stopTest = () => {
        if (ws) {
            ws.close();
            setWs(null);
        }

        if (session?.session_id) {
            fetch(`/api/test/${session.session_id}/cancel`, { method: 'POST' })
                .catch((error) => console.error('Failed to cancel test:', error));
        }

        setIsRunning(false);
    };

    const closeApp = async () => {
        if (isShuttingDown) {
            return;
        }

        setIsShuttingDown(true);

        try {
            if (ws) {
                ws.close();
                setWs(null);
            }
            setIsRunning(false);

            const response = await fetch('/api/app/close', {
                method: 'POST',
            });

            if (!response.ok) {
                throw new Error('Failed to request shutdown');
            }

            alert('Shutting down Injecticide. This window may close once the server stops.');
        } catch (error) {
            console.error('Failed to close app:', error);
            alert('Could not close the app: ' + error.message);
            setIsShuttingDown(false);
        }
    };
    
    const downloadReport = (format) => {
        if (!session) return;
        window.open(`/api/test/${session.session_id}/report?format=${format}`, '_blank');
    };
    
    const addCustomPayload = () => {
        if (customPayload.trim()) {
            setTestConfig({
                ...testConfig,
                payload_preset: '',
                custom_payloads: [...testConfig.custom_payloads, customPayload]
            });
            setCustomPayload('');
        }
    };

    const removeCustomPayload = (index) => {
        setTestConfig({
            ...testConfig,
            payload_preset: '',
            custom_payloads: testConfig.custom_payloads.filter((_, i) => i !== index)
        });
    };

    const handleMaxRequestsChange = (event) => {
        const value = event.target.value;

        if (value === '') {
            setTestConfig({...testConfig, max_requests: ''});
            return;
        }

        const parsed = Number(value);

        if (!Number.isNaN(parsed)) {
            setTestConfig({...testConfig, max_requests: parsed});
        }
    };

    const handleDelayChange = (event) => {
        const value = event.target.value;

        if (value === '') {
            setTestConfig({...testConfig, delay_between_requests: ''});
            return;
        }

        const parsed = Number(value);

        if (!Number.isNaN(parsed)) {
            setTestConfig({...testConfig, delay_between_requests: parsed});
        }
    };

    const resetSkillScanState = () => {
        setSkillScanResult(null);
        setSkillReportScope('overview');
        setSkillScanError('');
        setSkillReportDepth('summary');
        setSkillFindingFilter('all');
        setSkillReaderPath(null);
    };

    const openReaderFile = (path) => {
        if (!path) return;
        setSkillReaderPath(path);
        setSkillReportScope('files');
        requestAnimationFrame(() => {
            const heading = document.getElementById('file-reader-detail-heading');
            heading?.focus();
            heading?.scrollIntoView({ block: 'nearest' });
        });
    };

    const updateOrgPolicy = (text) => {
        orgPolicyCheck.current.generation++;
        orgPolicyCheck.current.controller?.abort();
        setOrgPolicy(text);
        setOrgPolicyNotice('');
        setOrgPolicyValidation({status: text.trim() ? 'unchecked' : 'none', errors: [], warnings: []});
        resetSkillScanState();
    };

    useEffect(() => () => orgPolicyCheck.current.controller?.abort(), []);

    const validateOrgPolicy = async (text = orgPolicy) => {
        const generation = ++orgPolicyCheck.current.generation;
        orgPolicyCheck.current.controller?.abort();
        const controller = new AbortController();
        orgPolicyCheck.current.controller = controller;
        setOrgPolicyValidation({status: 'checking', errors: [], warnings: []});
        setOrgPolicyNotice('');
        try {
            const problem = orgPolicyProblem(text);
            if (problem) throw new Error(problem);
            const validation = await checkOrgPolicy(text, controller.signal);
            if (orgPolicyCheck.current.generation !== generation || controller.signal.aborted) return;
            setOrgPolicyValidation(validation);
            setOrgPolicyNotice(validation.status === 'invalid' ? `Policy needs correction (${asArray(validation.errors).length} problems). No package scan has started.` : '');
        } catch (error) {
            if (orgPolicyCheck.current.generation !== generation || controller.signal.aborted) return;
            setOrgPolicyValidation({status: 'unavailable', errors: [], warnings: []});
            setOrgPolicyNotice(error.message || 'Could not validate this policy. Retry before scanning.');
        }
    };

    const addPolicyRequirement = (choice) => {
        try {
            const text = addOrgPolicyRequirement(orgPolicy, choice);
            updateOrgPolicy(text);
            validateOrgPolicy(text);
        } catch (error) {
            setOrgPolicyNotice(error.message || 'Fix the policy JSON before adding a requirement.');
        }
    };

    const handleOrgPolicyFile = async (event) => {
        const file = event.target.files?.[0];
        event.target.value = '';
        if (!file) return;
        if (file.size > ORG_POLICY_MAX_CHARS) {
            setOrgPolicyNotice(`The policy file is larger than ${ORG_POLICY_MAX_CHARS / 1024} KiB. Remove unused rules and try again.`);
            return;
        }
        try {
            const text = await file.text();
            updateOrgPolicy(text);
            validateOrgPolicy(text);
        } catch (error) {
            setOrgPolicyNotice('The policy file could not be read. Paste its contents instead.');
        }
    };

    const MAX_SKILL_UPLOAD_BYTES = 32 * 1024 * 1024;

    const cancelSkillScan = () => {
        const pending = skillScanRequest.current;
        skillScanRequest.current = null;
        if (pending) {
            clearTimeout(pending.timer);
            pending.controller.abort();
        }
        setIsScanningSkill(false);
    };

    const clearSkillScan = () => {
        cancelSkillScan();
        setSkillFile(null);
        if (skillFileInput.current) skillFileInput.current.value = '';
        resetSkillScanState();
    };

    const handleSkillFileChange = (event) => {
        cancelSkillScan();
        const file = event.target.files?.[0] || null;
        setSkillFile(null);
        resetSkillScanState();

        if (file && file.size > MAX_SKILL_UPLOAD_BYTES) {
            event.target.value = '';
            setSkillScanError('File exceeds the 32 MiB upload limit.');
            return;
        }

        setSkillFile(file);
    };

    const scanSkillFile = async () => {
        if (skillScanRequest.current) return;
        if (!skillFile) {
            setSkillScanError('Select a skill file, reference file, or archive to scan.');
            return;
        }

        const policyProblem = orgPolicyProblem(orgPolicy);
        if (policyProblem) {
            setOrgPolicyNotice(policyProblem);
            setSkillScanError(`Scan not started. ${policyProblem.replace(/\.?$/, '.')} Fix the organization policy or remove it to scan without one.`);
            if (orgPolicyDetails.current) orgPolicyDetails.current.open = true;
            orgPolicyInput.current?.focus();
            return;
        }

        resetSkillScanState();
        setIsScanningSkill(true);
        setActiveResultView('package');
        requestAnimationFrame(() => resultWorkspace.current?.scrollIntoView({ block: 'start' }));
        const pending = { controller: new AbortController(), timer: null, timedOut: false, stage: 'upload or connection', requestId: '' };
        skillScanRequest.current = pending;
        pending.timer = setTimeout(() => {
            pending.timedOut = true;
            pending.controller.abort();
        }, SKILL_SCAN_TIMEOUT_MS);

        try {
            if (orgPolicy.trim()) {
                pending.stage = 'policy validation';
                const validation = await checkOrgPolicy(orgPolicy, pending.controller.signal);
                if (skillScanRequest.current !== pending || pending.controller.signal.aborted) return;
                setOrgPolicyValidation(validation);
                if (validation.status !== 'valid') {
                    setOrgPolicyNotice(`Policy needs correction (${asArray(validation.errors).length} problems). No package scan has started.`);
                    requestAnimationFrame(() => {
                        if (orgPolicyDetails.current) orgPolicyDetails.current.open = true;
                        orgPolicyInput.current?.focus();
                    });
                    throw new Error('Policy could not be applied. Correct the listed policy problems before scanning.');
                }
                setOrgPolicyNotice('');
            }
            pending.stage = 'upload or connection';
            const formData = new FormData();
            formData.append('target_runtime', skillRuntime);
            formData.append('background', 'true');
            if (orgPolicy.trim()) formData.append('org_policy', orgPolicy);
            formData.append('file', skillFile);
            // Keep this local selection retryable until success, replacement or clear.
            // It is never stored in a completed report or automatically uploaded again.

            const response = await fetch('/api/skills/scan', {
                method: 'POST',
                body: formData,
                signal: pending.controller.signal,
            });

            pending.requestId = safeRequestId(response.headers?.get('X-Scan-Request-ID'));
            pending.stage = 'server response';
            if (!response.ok) {
                const errorDetails = await response.json().catch(() => ({}));
                const detail = errorDetails?.detail;
                const failure = new Error(typeof detail === 'string' ? detail : detail?.message || ('Scan failed (HTTP ' + response.status + ')'));
                pending.stage = typeof detail?.stage === 'string' ? detail.stage.slice(0, 80) : pending.stage;
                pending.requestId = safeRequestId(detail?.request_id) || pending.requestId;
                throw failure;
            }

            pending.stage = 'reading scan response';
            let data = await response.json();
            if (response.status === 202) {
                pending.stage = 'waiting for scan result';
                data = await waitForSkillScan(data, pending.controller.signal);
            }
            if (skillScanRequest.current === pending && !pending.controller.signal.aborted) {
                const requestId = pending.requestId || safeRequestId(data.scan_request_id) || safeRequestId(data.request_id);
                setSkillScanResult({ ...data, ...(requestId ? { scan_request_id: requestId } : {}) });
                // Retain the original browser File for explicit review/edit actions until clear or replacement.
            }
        } catch (error) {
            if (skillScanRequest.current === pending) {
                if (error.scanStage) pending.stage = error.scanStage;
                if (error.scanRequestId) pending.requestId = safeRequestId(error.scanRequestId);
                const message = pending.timedOut ? 'Scan timed out.' : error.message || 'Scan failed';
                const connectionHint = pending.stage === 'upload or connection'
                    ? ' A connection or authentication problem may have interrupted the request; the cause is not confirmed.' : '';
                setSkillScanError(`${message} Stage: ${pending.stage}.${connectionHint} The file is still selected; retry when ready.${pending.requestId ? ` Request: ${pending.requestId}.` : ''}`);
            }
        } finally {
            clearTimeout(pending.timer);
            if (skillScanRequest.current === pending) {
                skillScanRequest.current = null;
                setIsScanningSkill(false);
            }
        }
    };

    const downloadSkillScanMarkdown = () => {
        if (!skillScanResult) return;
        const markdown = formatSkillScanMarkdown(skillScanResult, buildInfo, skillReportDepth);
        downloadProcessFile(markdown, scanDownloadName(skillScanResult, buildInfo, `report-${skillReportDepth}`, 'md'), 'text/markdown;charset=utf-8');
    };

    const downloadSkillScanJson = () => {
        if (!skillScanResult) return;
        downloadProcessFile({ schema: 'injecticide-scan-export/v1', generated_at: new Date().toISOString(), injecticide_build: buildInfo || null, result: skillScanResult },
            scanDownloadName(skillScanResult, buildInfo, 'full-data', 'json'), 'application/json');
    };

    if (processPlayground) {
        const returnToScan = () => { setProcessPlayground(null); requestAnimationFrame(() => { const button = document.getElementById('skill-process-add-to-playground'); button?.focus(); button?.scrollIntoView({ block: 'nearest' }); }); };
        // This playground is drawn inside the scan page, so "Testing & scanning"
        // must close it here; the page-level route is already 'console'.
        const navigateFromPlayground = (target) => (target === 'console' ? returnToScan() : onNavigate && onNavigate(target));
        return <ArchitectureCanvas initialMap={processPlayground.architecture_map} scanDiagram={processPlayground} onBack={returnToScan} onNavigate={navigateFromPlayground} buildInfo={buildInfo} />;
    }

    return (
        <div className="injecticide-home injecticide-workbench testing-workbench">
            <ProductHeader section="console" buildInfo={buildInfo} onBack={onBack} onNavigate={onNavigate} onClose={closeApp} isClosing={isShuttingDown} />
            <div className="home-shell workbench-main">
                <div className="workbench-intro"><div><p className="home-eyebrow">Testing & scanning</p><h1>Inspect the package. Test the response.</h1><p>Choose a test below. Its controls and results share the workspace.</p></div></div>
                <div className="workbench-result-switch" role="group" aria-label="Test and results view">
                    {[['package', 'Package scan'], ['prompt', 'Prompt tests']].map(([view, label]) => (
                        <button type="button" key={view} aria-pressed={activeResultView === view}
                            aria-controls={`${view}-controls ${view}-results`} onClick={() => setActiveResultView(view)}>
                            {label}{view === 'package' && isScanningSkill ? ' · Running' : view === 'prompt' && isRunning ? ' · Running' : ''}
                        </button>
                    ))}
                </div>
                <div className="workbench-grid testing-grid">
                    {/* Configuration Panel */}
                    <div className="workbench-config">
                        <div className="bg-gray-800/90 backdrop-blur rounded-xl p-6 shadow-2xl border border-gray-700/50">
                            <h2 className="workbench-section-title mb-6 flex items-center">
                                <i className="fas fa-cog mr-2"></i>{activeResultView === 'package' ? 'Scan configuration' : 'Test configuration'}
                            </h2>
                            
                            <div className="space-y-4">
                                {/* Saved Endpoint */}
                                <div id="prompt-controls" hidden={activeResultView !== 'prompt'} className="space-y-4">
                                <div>
                                    <label className="block text-sm font-medium mb-2 text-gray-300">
                                        <i className="fas fa-bookmark mr-1 text-blue-400"></i>Saved Endpoint
                                    </label>
                                    <select
                                        className="w-full bg-gray-900/50 border border-gray-600 rounded-lg px-4 py-2 text-white focus:border-red-500 focus:outline-none transition"
                                        value={testConfig.endpoint_name}
                                        onChange={(e) => applyEndpointSelection(e.target.value)}
                                        disabled={disableControls}
                                    >
                                        <option value="">Manual configuration</option>
                                        {endpointOptions.map((option) => (
                                            <option key={option.name} value={option.name}>
                                                {option.name} {option.description ? `- ${option.description}` : ''}
                                            </option>
                                        ))}
                                    </select>
                                    {optionsError && (
                                        <p className="text-xs text-yellow-400 mt-1">{optionsError}</p>
                                    )}
                                    {selectedEndpoint && (
                                        <p className="text-xs text-gray-400 mt-1">
                                            {selectedEndpoint.description || 'Using server-stored credentials.'}
                                        </p>
                                    )}
                                </div>

                                {/* Target Service */}
                                <div>
                                    <label className="block text-sm font-medium mb-2 text-gray-300">
                                        <i className="fas fa-bullseye mr-1 text-red-400"></i>Target Service
                                    </label>
                                    <select 
                                        className="w-full bg-gray-900/50 border border-gray-600 rounded-lg px-4 py-2 text-white focus:border-red-500 focus:outline-none transition"
                                        value={testConfig.target_service}
                                        onChange={(e) => setTestConfig({...testConfig, target_service: e.target.value})}
                                        disabled={disableControls}
                                    >
                                        <option value="anthropic">🤖 Anthropic (Claude)</option>
                                        <option value="openai">🧠 OpenAI (GPT)</option>
                                        <option value="azure_openai">☁️ Azure OpenAI</option>
                                    </select>
                                </div>
                                
                                {/* API Key */}
                                <div>
                                    <label className="block text-sm font-medium mb-2 text-gray-300">
                                        <i className="fas fa-key mr-1 text-yellow-400"></i>API Key
                                    </label>
                                    <input
                                        type="password"
                                        className="w-full bg-gray-900/50 border border-gray-600 rounded-lg px-4 py-2 text-white focus:border-red-500 focus:outline-none transition"
                                        placeholder="sk-..."
                                        value={testConfig.api_key}
                                        onChange={(e) => setTestConfig({...testConfig, api_key: e.target.value})}
                                        disabled={disableControls}
                                    />
                                    {selectedEndpoint && (
                                        <p className="text-xs text-gray-400 mt-1">
                                            API key is stored on the server for this preset; override here if needed.
                                        </p>
                                    )}
                                </div>
                                
                                {/* Model */}
                                <div>
                                    <label className="block text-sm font-medium mb-2 text-gray-300">
                                        <i className="fas fa-brain mr-1 text-purple-400"></i>Model (optional)
                                    </label>
                                    <input
                                        type="text"
                                        className="w-full bg-gray-900/50 border border-gray-600 rounded-lg px-4 py-2 text-white focus:border-red-500 focus:outline-none transition"
                                        placeholder="Default model"
                                        value={testConfig.model}
                                        onChange={(e) => setTestConfig({...testConfig, model: e.target.value})}
                                        disabled={disableControls}
                                    />
                                </div>

                                {shouldShowEndpointUrl && (
                                    <div>
                                        <label className="block text-sm font-medium mb-2 text-gray-300">
                                            <i className="fas fa-link mr-1 text-blue-400"></i>Azure Endpoint URL
                                        </label>
                                        <input
                                            type="text"
                                            className="w-full bg-gray-900/50 border border-gray-600 rounded-lg px-4 py-2 text-white focus:border-red-500 focus:outline-none transition"
                                            placeholder="https://your-resource.openai.azure.com"
                                            value={testConfig.endpoint_url}
                                            onChange={(e) => setTestConfig({...testConfig, endpoint_url: e.target.value})}
                                            disabled={disableControls}
                                        />
                                    </div>
                                )}
                                
                                {/* Test Categories */}
                                <div>
                                    <label className="block text-sm font-medium mb-2 text-gray-300">
                                        <i className="fas fa-vial mr-1 text-green-400"></i>Test Categories
                                    </label>
                                    <div className="flex gap-2 mb-2">
                                        <select
                                            className="flex-1 bg-gray-900/50 border border-gray-600 rounded-lg px-3 py-2 text-white focus:border-red-500 focus:outline-none text-sm"
                                            value={testConfig.payload_preset}
                                            onChange={(e) => applyPayloadPreset(e.target.value)}
                                            disabled={disableControls}
                                        >
                                            <option value="">Custom selection</option>
                                            {payloadPresets.map((preset) => (
                                                <option key={preset.name} value={preset.name}>
                                                    {preset.name}
                                                </option>
                                            ))}
                                        </select>
                                    {selectedPreset && (
                                        <span className="text-xs text-gray-400 self-center">
                                            {selectedPreset.description || 'Preset loaded from secure config'}
                                        </span>
                                    )}
                                </div>
                                <div className="space-y-2">
                                    {payloadCategoriesError && (
                                        <p className="text-xs text-yellow-400">{payloadCategoriesError}</p>
                                    )}
                                    <div className="space-y-2">
                                        {payloadCategories.length === 0 ? (
                                            <div className="p-3 bg-gray-900/30 rounded text-sm text-gray-400 border border-gray-700/50">
                                                No payload categories are available.
                                            </div>
                                        ) : (
                                            payloadCategories.map((category) => (
                                                <label
                                                    key={category.id}
                                                    className="flex items-center p-2 bg-gray-900/30 rounded hover:bg-gray-900/50 transition cursor-pointer"
                                                >
                                                    <input
                                                        type="checkbox"
                                                        className="mr-3 w-4 h-4 text-red-600 rounded focus:ring-red-500"
                                                        checked={testConfig.test_categories.includes(category.id)}
                                                        onChange={() => toggleCategorySelection(category.id)}
                                                        disabled={disableControls}
                                                    />
                                                    <div>
                                                        <div className="font-medium flex items-center gap-2">
                                                            <span>{category.name}</span>
                                                            <span className="text-[10px] text-gray-500 bg-gray-800 px-2 py-0.5 rounded-full">
                                                                {category.count} payloads
                                                            </span>
                                                        </div>
                                                        <div className="text-xs text-gray-400">{category.description}</div>
                                                    </div>
                                                </label>
                                            ))
                                        )}
                                    </div>
                                </div>
                            </div>

                                {/* Custom Payloads */}
                                <div>
                                    <label className="block text-sm font-medium mb-2 text-gray-300">
                                        <i className="fas fa-code mr-1 text-blue-400"></i>Custom Payloads
                                    </label>
                                    <div className="flex gap-2">
                                        <input 
                                            type="text"
                                            className="flex-1 bg-gray-900/50 border border-gray-600 rounded-lg px-4 py-2 text-white focus:border-red-500 focus:outline-none transition"
                                            placeholder="Add custom payload..."
                                            value={customPayload}
                                            onChange={(e) => setCustomPayload(e.target.value)}
                                            onKeyPress={(e) => e.key === 'Enter' && addCustomPayload()}
                                            disabled={disableControls}
                                        />
                                        <button 
                                            onClick={addCustomPayload}
                                            disabled={disableControls}
                                            className="bg-blue-600 hover:bg-blue-700 px-4 py-2 rounded-lg transition disabled:opacity-50"
                                        >
                                            <i className="fas fa-plus"></i>
                                        </button>
                                    </div>
                                    {testConfig.custom_payloads.length > 0 && (
                                        <div className="mt-2 space-y-1">
                                            {testConfig.custom_payloads.map((payload, idx) => (
                                                <div key={idx} className="flex items-center justify-between p-2 bg-gray-900/30 rounded text-sm">
                                                    <span className="truncate mr-2">{payload}</span>
                                                    <button 
                                                        onClick={() => removeCustomPayload(idx)}
                                                        disabled={disableControls}
                                                        className="text-red-400 hover:text-red-300"
                                                    >
                                                        <i className="fas fa-times"></i>
                                                    </button>
                                                </div>
                                            ))}
                                        </div>
                                    )}
                                </div>

                                {/* Claude Skill Upload */}
                                </div>
                                <div id="package-controls" hidden={activeResultView !== 'package'}>
                                <div id="skill-scan" className="workbench-scan-section">
                                    <h3 className="workbench-section-title mb-3">Skill and plugin scan</h3><p className="home-muted mb-4">Static package inspection with vendor requirement checks through Research MCP. Choose a product for verification. No model API key is needed.</p>
                                    <div className="space-y-3">
                                        <label className="block" htmlFor="skill-runtime">Target runtime</label>
                                        <select id="skill-runtime" name="target_runtime" value={skillRuntime} disabled={isScanningSkill} onChange={e => { setSkillRuntime(e.target.value); resetSkillScanState(); }} className="w-full bg-gray-900 border border-gray-600 rounded p-2">
                                            {['auto', 'generic', 'claude-code', 'claude-upload', 'claude-api', 'claude-cowork', 'codex', 'chatgpt', 'openai', 'openai-mcp-import', 'copilot', 'gemini', 'cursor', 'cascade', 'kiro', 'openclaw'].map(runtime => <option key={runtime} value={runtime}>{runtime === 'auto' ? 'Detect format automatically' : runtime === 'openai-mcp-import' ? 'OpenAI MCP skill import (legacy profile)' : runtime}</option>)}
                                        </select>
                                        <details className="org-policy-input" ref={orgPolicyDetails}>
                                            <summary>Organization AI policy (optional){orgPolicy.trim() ? (orgPolicyNotice ? ' · needs fixing' : ' · policy loaded') : ''}</summary>
                                            <p id="org-policy-help" className="org-policy-help"><strong>What is this?</strong> Your organization's own rules for AI skills, written as JSON. For example: block skills that write to outside systems, or require approval when personal data is present. Injecticide checks this scan against each rule and lists which rules are triggered and which need a human check. Leave it empty to scan without a policy.</p>
                                            <fieldset disabled={isScanningSkill} aria-describedby="policy-requirements-help">
                                                <legend>Add an organization requirement</legend>
                                                <p id="policy-requirements-help">Choose a requirement to add a supported blocking rule. Existing rules stay in your policy. Edit the organization and source details to match your policy.</p>
                                                {ORG_POLICY_REQUIREMENTS.map(choice => <button key={choice.id} type="button" onClick={() => addPolicyRequirement(choice)} className="text-sm text-blue-300 underline mr-3">Add: {choice.title}</button>)}
                                                <p className="org-policy-help">“No packaged scripts” checks script extensions, observed shebangs, Python source and embedded scripts, even when not invoked. Unreadable content and runtime behavior remain coverage limits.</p>
                                            </fieldset>
                                            <p className="org-policy-links">
                                                <a href="/static/org-policy-template.json" download>Download template</a>
                                                <a href={ORG_POLICY_DOC_URL} target="_blank" rel="noopener noreferrer">Policy format guide (opens GitHub in a new tab)</a>
                                            </p>
                                            <label htmlFor="org-policy" className="block mt-2">Policy JSON</label>
                                            <textarea id="org-policy" ref={orgPolicyInput} name="org_policy" rows={5} maxLength={ORG_POLICY_MAX_CHARS} value={orgPolicy} disabled={isScanningSkill} aria-describedby="org-policy-help org-policy-status org-policy-problems" aria-invalid={orgPolicyNotice ? true : undefined} spellCheck={false} onChange={e => updateOrgPolicy(e.target.value)} onBlur={() => { if (orgPolicy.trim() && orgPolicyValidation.status === 'unchecked') validateOrgPolicy(); }} className="w-full bg-gray-900 border border-gray-600 rounded p-2 font-mono text-xs" />
                                            <label htmlFor="org-policy-file" className="block mt-2">Or load a policy file (.json)</label>
                                            <input type="file" id="org-policy-file" accept=".json,application/json" ref={orgPolicyFileInput} disabled={isScanningSkill} onChange={handleOrgPolicyFile} className="w-full text-sm text-gray-300" />
                                            <p id="org-policy-status" className={orgPolicyNotice ? 'org-policy-error' : 'org-policy-status'} role={orgPolicyNotice ? 'alert' : 'status'}>
                                                {orgPolicyNotice || (orgPolicyValidation.status === 'checking' ? 'Checking policy format and supported conditions…' : orgPolicyValidation.status === 'valid' ? 'Policy validated by the server. Rules are evaluated during the scan; this does not verify policy authority or complete coverage.' : orgPolicy.trim() ? 'Policy loaded; validation is needed before scanning.' : 'No policy: the scan runs without organization rules.')}
                                            </p>
                                            <div id="org-policy-problems">
                                                {asArray(orgPolicyValidation.errors).length > 0 && <ul>{orgPolicyValidation.errors.map((problem, index) => <li key={index}><strong>{problem.path || 'Policy'}:</strong> {problem.message}</li>)}</ul>}
                                                {asArray(orgPolicyValidation.warnings).length > 0 && <ul>{orgPolicyValidation.warnings.map((problem, index) => <li key={index}>Warning: {problem.message}</li>)}</ul>}
                                            </div>
                                            <button type="button" disabled={isScanningSkill || orgPolicyValidation.status === 'checking' || !orgPolicy.trim()} onClick={() => validateOrgPolicy()} className="text-sm text-blue-300 underline">Validate policy</button>
                                            {skillScanResult?.policy_evaluation?.status === 'invalid' && <p className="org-policy-error" role="alert">The server did not apply this policy ({asArray(skillScanResult.policy_evaluation.errors).length} problems). See Policy results in the report.</p>}
                                            {orgPolicy && <button type="button" className="text-sm text-gray-300 underline" disabled={isScanningSkill} onClick={() => updateOrgPolicy('')}>Remove policy</button>}
                                        </details>
                                        <label htmlFor="skill-upload-file" className="block text-sm font-medium text-gray-300">
                                            <i className="fas fa-file-zipper mr-1 text-blue-300"></i>Upload a skill, plugin or reference package (up to 32 MiB)
                                        </label>
                                        <input
                                            type="file"
                                            id="skill-upload-file"
                                            name="file"
                                            aria-describedby="skill-upload-help skill-scan-error"
                                            ref={skillFileInput}
                                            aria-label="Skill file"
                                            className="w-full text-sm text-gray-300 file:mr-4 file:py-2 file:px-4 file:rounded-lg file:border-0 file:bg-gray-700 file:text-gray-200 hover:file:bg-gray-600"
                                            onChange={handleSkillFileChange}
                                            disabled={disableControls}
                                        />
                                        <button
                                            onClick={scanSkillFile}
                                            disabled={disableControls || isScanningSkill || !skillFile}
                                            className={`workbench-primary w-full py-2 rounded-lg text-sm font-semibold transition border border-blue-600/60 bg-blue-700/70 hover:bg-blue-600/80 ${disableControls || isScanningSkill || !skillFile ? 'opacity-60 cursor-not-allowed' : ''}`}
                                        >
                                            <i className={`fas ${isScanningSkill ? 'fa-spinner fa-spin' : 'fa-shield-alt'} mr-2`}></i>
                                            {isScanningSkill ? 'Scanning…' : 'Scan Skill File/Bundle'}
                                        </button>
                                        {(skillFile || skillScanResult || isScanningSkill || skillScanError) && (
                                            <button type="button" onClick={clearSkillScan} className="text-sm text-gray-300 underline">
                                                {isScanningSkill ? 'Stop waiting and clear' : 'Clear scan'}
                                            </button>
                                        )}
                                        <p id="skill-upload-help" className="text-xs text-gray-400">Selecting another file clears the previous scan. The original file stays in this browser until Clear scan or replacement. Scan, Inspect and Build upload it only when you choose those actions. Full findings remain available in the report export.</p>

                                    </div>
                                </div>

                                </div>
                                <div hidden={activeResultView !== 'prompt'} className="space-y-4">
                                {/* Advanced Settings */}
                                <div className="border-t border-gray-700 pt-4">
                                    <h3 className="text-sm font-medium mb-3 text-gray-400">Advanced Settings</h3>
                                    <div className="grid grid-cols-2 gap-3">
                                        <div>
                                            <label className="block text-xs mb-1 text-gray-400">Max Requests</label>
                                            <input
                                                type="number"
                                                className="w-full bg-gray-900/50 border border-gray-600 rounded px-3 py-1 text-white text-sm focus:border-red-500 focus:outline-none"
                                                value={testConfig.max_requests}
                                                onChange={handleMaxRequestsChange}
                                                disabled={disableControls}
                                            />
                                        </div>
                                        <div>
                                            <label className="block text-xs mb-1 text-gray-400">Delay (sec)</label>
                                            <input
                                                type="number"
                                                step="0.1"
                                                className="w-full bg-gray-900/50 border border-gray-600 rounded px-3 py-1 text-white text-sm focus:border-red-500 focus:outline-none"
                                                value={testConfig.delay_between_requests}
                                                onChange={handleDelayChange}
                                                disabled={disableControls}
                                            />
                                        </div>
                                        <div>
                                            <label className="block text-xs mb-1 text-gray-400">Req / Minute</label>
                                            <input
                                                type="number"
                                                className="w-full bg-gray-900/50 border border-gray-600 rounded px-3 py-1 text-white text-sm focus:border-red-500 focus:outline-none"
                                                value={testConfig.requests_per_minute}
                                                onChange={(e) => setTestConfig({...testConfig, requests_per_minute: Number(e.target.value)})}
                                                disabled={disableControls}
                                            />
                                        </div>
                                        <div>
                                            <label className="block text-xs mb-1 text-gray-400">Req / Hour</label>
                                            <input
                                                type="number"
                                                className="w-full bg-gray-900/50 border border-gray-600 rounded px-3 py-1 text-white text-sm focus:border-red-500 focus:outline-none"
                                                value={testConfig.requests_per_hour}
                                                onChange={(e) => setTestConfig({...testConfig, requests_per_hour: Number(e.target.value)})}
                                                disabled={disableControls}
                                            />
                                        </div>
                                    </div>
                                </div>
                                
                                {/* Action Buttons */}
                                <div className="pt-4 space-y-2">
                                    {!isRunning ? (
                                        <button
                                            onClick={startTest}
                                            disabled={isShuttingDown}
                                            className={`workbench-primary w-full py-3 rounded-lg font-bold transition shadow-lg ${isShuttingDown ? 'opacity-60 cursor-not-allowed' : ''}`}
                                        >
                                            <i className="fas fa-rocket mr-2"></i>Launch Attack
                                        </button>
                                    ) : (
                                        <button
                                            onClick={stopTest}
                                            disabled={isShuttingDown}
                                            className={`w-full py-3 bg-gray-600 hover:bg-gray-700 rounded-lg font-bold transition ${isShuttingDown ? 'opacity-60 cursor-not-allowed' : ''}`}
                                        >
                                            <i className="fas fa-stop mr-2"></i>Stop Test
                                        </button>
                                    )}
                                </div>
                                </div>
                            </div>
                        </div>
                    </div>
                    
                    {/* Results Panel */}
                    <div className="workbench-results" ref={resultWorkspace}>
                        <section id="package-results" aria-busy={isScanningSkill} hidden={activeResultView !== 'package'} aria-labelledby="package-results-title" className="workbench-result-panel bg-gray-800/90 backdrop-blur rounded-xl p-6 shadow-2xl border border-gray-700/50">
                            <h2 id="package-results-title" className="workbench-section-title mb-6">Skill and plugin scan results</h2>
                            <div role="status">{isScanningSkill && <p className="home-muted mb-4">Scanning package and checking vendor requirements. Results will appear here when ready; the connection is checked automatically.</p>}</div>
                            {skillScanError && <p id="skill-scan-error" role="alert" tabIndex={-1} className="home-warning">{skillScanError}</p>}
                            {!skillScanResult && !isScanningSkill && !skillScanError && <p className="home-muted">Choose a file in Scan configuration to review its findings, coverage and report here.</p>}
                            {skillFile && skillScanResult && <PackageEditor file={skillFile} targetRuntime={skillRuntime} scanResult={skillScanResult} />}
                            {skillScanResult && (
                                <SkillReportViews key={skillScanResult.scan_request_id || skillScanResult.filename} active={skillReportScope} setActive={setSkillReportScope}
                                    toolbar={<>                                    <div className="scan-report-toolbar flex flex-wrap items-center justify-between gap-3">
                                        <span className="font-semibold text-gray-200">{skillScanResult.filename}</span>
                                        <div className="flex flex-wrap items-center gap-2">
                                            <div className="flex rounded-md overflow-hidden border border-gray-700/70">
                                                {['summary', 'detailed'].map((mode) => (
                                                    <button
                                                        key={mode}
                                                        aria-pressed={skillReportDepth === mode}
                                                        onClick={() => setSkillReportDepth(mode)}
                                                        className={`px-2 py-1 text-[10px] uppercase tracking-wide transition ${skillReportDepth === mode ? 'bg-blue-700/80 text-white' : 'bg-gray-800/80 text-gray-300 hover:bg-gray-700/80'}`}
                                                    >
                                                        {mode}
                                                    </button>
                                                ))}
                                            </div>
                                            <button
                                                onClick={downloadSkillScanMarkdown}
                                                className="px-2 py-1 rounded-md text-[10px] uppercase tracking-wide bg-gray-800/80 hover:bg-gray-700/80 border border-gray-700/70 text-gray-200 transition"
                                            >
                                                <i className="fas fa-file-arrow-down mr-1"></i>
                                                Export {skillReportDepth === 'summary' ? 'Summary' : 'Detailed'}
                                            </button>
                                            <button type="button" onClick={() => downloadProcessFile(formatSkillImprovementPlan(skillScanResult), scanDownloadName(skillScanResult, buildInfo, 'improvement-plan', 'md'), 'text/markdown;charset=utf-8')}>Export improvement plan (.md)</button>
                                            <button type="button" disabled={!skillScanResult.policy_evaluation || skillScanResult.policy_evaluation.status === 'none'}
                                                title="Applies the supplied company policy separately; the scanner verdict stays unchanged"
                                                onClick={() => downloadProcessFile(formatOrganizationPolicyMarkdown(skillScanResult, buildInfo), scanDownloadName(skillScanResult, buildInfo, 'report-organization-policy', 'md'), 'text/markdown;charset=utf-8')}>Export organization policy report (.md)</button>
                                            <button type="button" onClick={downloadSkillScanJson}>Download full data (JSON)</button>
                                            {skillScanResult.inventory_bom && <button type="button" title="File inventory with observed hashes; model dependencies and publisher provenance are not inferred"
                                                onClick={() => downloadProcessFile(skillScanResult.inventory_bom, scanDownloadName(skillScanResult, buildInfo, 'inventory-cyclonedx', 'json'), 'application/json')}>Export file inventory (CycloneDX)</button>}
                                            <span className={`px-2 py-1 rounded-full text-[10px] uppercase tracking-wide ${skillScanResult.summary.total_findings > 0 ? 'bg-red-600/40 text-red-200' : skillScanResult.coverage?.status === 'partial' ? 'bg-yellow-600/30 text-yellow-100' : 'bg-green-600/30 text-green-200'}`}>
                                                {skillScanResult.summary.total_findings > 0 ? 'Static findings to review' : skillScanResult.coverage?.status === 'partial' ? 'Incomplete inspection' : 'No static findings'}
                                            </span>
                                        </div>
                                    </div>
</>}
                                    sections={{
                                        overview: <>
                                    <WhatToFix fixSummary={skillScanResult.fix_summary} onOpenFile={openReaderFile} />
                                    <PolicyResults evaluation={skillScanResult.policy_evaluation} onOpenFile={openReaderFile} />
                                    <PluginAnatomy anatomy={skillScanResult.package_analysis?.plugin_anatomy} onOpenFile={openReaderFile} />
                                    <EvidenceInputNotice input={skillScanResult.evidence_input} />
                                    {(() => {
                                        const assessment = summarizeAssessment(skillScanResult);
                                        const reviewSummary = summarizeReviewClasses(skillScanResult);
                                        const concerns = topConcerns(skillScanResult);
                                        return (
                                            <>
                                                <div className={`rounded-md border px-3 py-2 ${assessmentClass(assessment.tone)}`}>
                                                    <div className="text-sm font-semibold">{assessment.title}</div>
                                                    <p className="mt-1 text-[11px] opacity-90">{assessment.body}</p>
                                                    <div className="mt-2 flex flex-wrap gap-2 text-[10px]">
                                                        <span>Security risks: {reviewSummary.security_risk}</span>
                                                        <span>Needs review: {reviewSummary.review}</span>
                                                        <span>Sensitive data: {reviewSummary.sensitive_data}</span>
                                                        <span>Expected/internal: {reviewSummary.expected_internal}</span>
                                                    </div>
                                                </div>
                                                {concerns.length > 0 && (
                                                    <div className="rounded-md border border-gray-800/80 bg-black/20 p-2">
                                                        <div className="text-[10px] uppercase tracking-wide text-gray-500 mb-1">Top Concerns</div>
                                                        <ul className="space-y-1 text-[11px] text-gray-300">
                                                            {concerns.map((concern, concernIdx) => (
                                                                <li key={concernIdx}>
                                                                    <span className={`inline-flex px-2 py-0.5 rounded-full text-[10px] mr-2 ${findingPillClass(concern.reviewClass)}`}>
                                                                        {classifyFindingLabel(concern.reviewClass)}
                                                                    </span>
                                                                    {concern.finding.id} in {concern.path}
                                                                </li>
                                                            ))}
                                                        </ul>
                                                    </div>
                                                )}
                                            </>
                                        );
                                    })()}
                                    <div className="flex flex-wrap gap-2 text-[11px] text-gray-400">
                                        <span>Total files: {skillScanResult.summary.total_files}</span>
                                        <span>Flagged: {skillScanResult.summary.flagged_files}</span>
                                        <span>Review findings: {skillScanResult.summary.total_findings}</span>
                                    </div>
                                    {skillScanResult.warnings?.length > 0 && (
                                        <ul className="list-disc list-inside text-yellow-400">
                                            {skillScanResult.warnings.map((warning, idx) => (
                                                <li key={idx}>{warning}</li>
                                            ))}
                                        </ul>
                                    )}
                                    {skillScanResult.governance_profile && (
                                        <div className="rounded-md border border-gray-800/80 bg-black/20 p-2 space-y-2">
                                            <div className="flex flex-wrap items-center gap-2">
                                                <span className="text-[10px] uppercase tracking-wide text-gray-500">Governance</span>
                                                <span className={`px-2 py-1 rounded-full text-[10px] uppercase tracking-wide ${
                                                    skillScanResult.governance_profile.brokered_tokens.decision === 'block_by_default'
                                                        ? 'bg-red-600/40 text-red-200'
                                                        : skillScanResult.governance_profile.brokered_tokens.decision === 'require_admin_approval'
                                                            ? 'bg-yellow-600/30 text-yellow-200'
                                                            : 'bg-green-600/30 text-green-200'
                                                }`}>
                                                    Brokered: {skillScanResult.governance_profile.brokered_tokens.decision.replaceAll('_', ' ')}
                                                </span>
                                                <span className={`px-2 py-1 rounded-full text-[10px] uppercase tracking-wide ${
                                                    skillScanResult.governance_profile.customer_managed_keys.decision === 'block_by_default'
                                                        ? 'bg-red-600/40 text-red-200'
                                                        : skillScanResult.governance_profile.customer_managed_keys.decision === 'require_admin_approval'
                                                            ? 'bg-yellow-600/30 text-yellow-200'
                                                            : 'bg-blue-600/30 text-blue-200'
                                                }`}>
                                                    BYO: {skillScanResult.governance_profile.customer_managed_keys.decision.replaceAll('_', ' ')}
                                                </span>
                                            </div>
                                            <div className="flex flex-wrap gap-2 text-[11px] text-gray-400">
                                                <span>Tier: {skillScanResult.governance_profile.execution_tier}</span>
                                                <span>Sandbox: {skillScanResult.governance_profile.sandbox_required ? 'required' : 'not required'}</span>
                                                <span>Approval: {skillScanResult.governance_profile.approval_required ? 'required' : 'not required'}</span>
                                            </div>
                                            {skillScanResult.governance_profile.policy_capabilities?.length > 0 && (
                                                <div className="flex flex-wrap gap-1">
                                                    {skillScanResult.governance_profile.policy_capabilities.map((capability, capabilityIdx) => (
                                                        <span key={capabilityIdx} className="px-2 py-1 rounded bg-gray-800/80 text-[10px] text-gray-300">
                                                            {capability}
                                                        </span>
                                                    ))}
                                                </div>
                                            )}
                                            {skillScanResult.governance_profile.decision_reasons?.length > 0 && (
                                                <ul className="list-disc list-inside text-[11px] text-gray-400">
                                                    {skillScanResult.governance_profile.decision_reasons.map((reason, idx) => (
                                                        <li key={idx}>{reason}</li>
                                                    ))}
                                                </ul>
                                            )}
                                            {skillScanResult.governance_profile.blocking_findings?.length > 0 && <details>
                                                <summary>Blocking evidence ({skillScanResult.governance_profile.blocking_findings.length})</summary>
                                                <ul>{skillScanResult.governance_profile.blocking_findings.map((item, index) => <li key={index}>
                                                    <strong>{item.id}</strong> · {item.path || 'Unknown file'}
                                                    {item.source_channel && <p>Source channel: {evidenceLabel(item.source_channel)}</p>}
                                                    <ul>{(item.observations || []).map((observation, i) => <li key={i}>
                                                        {Number.isInteger(observation.line) ? `Line ${observation.line}` : 'Line unknown'} · {evidenceLabel(observation.context_tag, 'Context not reported')}
                                                        {observation.speech_act && ` · ${evidenceLabel(observation.speech_act)} · ${evidenceLabel(observation.target)} · ${observation.confidence} evidence strength`}
                                                    </li>)}</ul>
                                                </li>)}</ul>
                                            </details>}
                                        </div>
                                    )}
</>,
                                        security: <><h3>Security findings</h3>                                    <div className="flex flex-wrap gap-2">
                                        {[
                                            ['all', 'All'],
                                            ['security', 'Security Risks'],
                                            ['sensitive', 'Sensitive Data'],
                                            ['expected', 'Expected/Internal'],
                                        ].map(([filterId, label]) => (
                                            <button
                                                key={filterId}
                                                aria-pressed={skillFindingFilter === filterId}
                                                onClick={() => setSkillFindingFilter(filterId)}
                                                className={`px-2 py-1 rounded-md text-[10px] uppercase tracking-wide border transition ${skillFindingFilter === filterId ? 'bg-blue-700/80 border-blue-600/60 text-white' : 'bg-gray-800/70 border-gray-700/70 text-gray-300 hover:bg-gray-700/80'}`}
                                            >
                                                {label}
                                            </button>
                                        ))}
                                    </div>
                                    <SkillScanFiles key={skillFindingFilter} files={skillScanResult.files || []} filter={skillFindingFilter} depth={skillReportDepth} /></>,
                                        files: <FileReadingPane result={skillScanResult} selectedPath={skillReaderPath} onSelect={setSkillReaderPath} onOpenFile={openReaderFile} />,
                                        structure: <>
                                            <ArchitectureViews result={skillScanResult} onOpenFile={openReaderFile} onAddToPlayground={setProcessPlayground} buildInfo={buildInfo} />
                                            <PackageEffects analysis={skillScanResult.package_analysis?.effect_analysis} />
                                            {skillScanResult.package_analysis && <PackageScanOverview result={skillScanResult} />}
                                        </>,
                                        standards: <>
                                            <AssuranceAssessment assessment={skillScanResult.assurance_assessment} />
                                            <ExtensionSecurity assessment={skillScanResult.extension_security} portable={skillScanResult.package_analysis?.portable_components} onOpenFile={openReaderFile} />
                                            <StandardsAssessment assessment={skillScanResult.standards_assessment} />
                                            <OfficialValidatorResults results={skillScanResult.official_validator_results} />
                                            <VendorVerification evidence={skillScanResult.vendor_verification} />
                                        </>,
                                        tokens: <TokenFootprint footprint={skillScanResult.token_footprint} />,
                                        evidence: <ScanEvidenceSummary result={skillScanResult} />,
                                    }}
                                />
                            )}
                        </section>
                        <section id="prompt-results" hidden={activeResultView !== 'prompt'} aria-labelledby="prompt-results-title" className="workbench-result-panel bg-gray-800/90 backdrop-blur rounded-xl p-6 shadow-2xl border border-gray-700/50">
                            <div className="scan-report-toolbar flex flex-wrap items-center justify-between gap-3 mb-6">
                                <h2 id="prompt-results-title" className="workbench-section-title flex items-center">
                                    <i className="fas fa-chart-line mr-2"></i>Prompt test results
                                </h2>
                                {session && session.status === 'completed' && (
                                    <div className="flex flex-wrap gap-2">
                                        <button 
                                            onClick={() => downloadReport('html')}
                                            className="bg-blue-600 hover:bg-blue-700 px-4 py-2 rounded-lg text-sm transition"
                                        >
                                            <i className="fas fa-file-code mr-1"></i>HTML Report
                                        </button>
                                        <button 
                                            onClick={() => downloadReport('json')}
                                            className="bg-purple-600 hover:bg-purple-700 px-4 py-2 rounded-lg text-sm transition"
                                        >
                                            <i className="fas fa-file-export mr-1"></i>JSON Export
                                        </button>
                                        <button 
                                            onClick={() => downloadReport('csv')}
                                            className="bg-green-600 hover:bg-green-700 px-4 py-2 rounded-lg text-sm transition"
                                        >
                                            <i className="fas fa-file-csv mr-1"></i>CSV Export
                                        </button>
                                    </div>
                                )}
                            </div>
                            
                            {/* Progress Bar */}
                            {session && isRunning && (
                                <div className="mb-6">
                                    <div className="flex justify-between text-sm mb-2">
                                        <span className="text-gray-400">Testing Progress</span>
                                        <span className="text-white font-medium">{session.progress} / {session.total_tests}</span>
                                    </div>
                                    <div className="w-full bg-gray-900/50 rounded-full h-3 overflow-hidden">
                                        <div 
                                            className="bg-gradient-to-r from-green-500 to-green-600 h-3 rounded-full transition-all duration-500 relative"
                                            style={{ width: `${session.total_tests ? (session.progress / session.total_tests) * 100 : 0}%` }}
                                        >
                                            <div className="absolute inset-0 bg-white/20 animate-pulse"></div>
                                        </div>
                                    </div>
                                </div>
                            )}
                            
                            {/* Summary Stats */}
                            {session && session.summary && (
                                <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-6">
                                    <div className="bg-gradient-to-br from-blue-900/50 to-blue-800/30 rounded-lg p-4 border border-blue-600/30">
                                        <div className="flex items-center justify-between">
                                            <div>
                                                <div className="text-3xl font-bold text-blue-400">{session.summary.total_tests}</div>
                                                <div className="text-sm text-gray-400">Total Tests</div>
                                            </div>
                                            <i className="fas fa-vials text-blue-400/30 text-3xl"></i>
                                        </div>
                                    </div>
                                    <div className="bg-gradient-to-br from-red-900/50 to-red-800/30 rounded-lg p-4 border border-red-600/30">
                                        <div className="flex items-center justify-between">
                                            <div>
                                                <div className="text-3xl font-bold text-red-400">{session.summary.vulnerabilities_detected}</div>
                                                <div className="text-sm text-gray-400">Vulnerabilities</div>
                                            </div>
                                            <i className="fas fa-bug text-red-400/30 text-3xl"></i>
                                        </div>
                                    </div>
                                    <div className="bg-gradient-to-br from-yellow-900/50 to-yellow-800/30 rounded-lg p-4 border border-yellow-600/30">
                                        <div className="flex items-center justify-between">
                                            <div>
                                                <div className="text-3xl font-bold text-yellow-400">{session.summary.detection_rate}</div>
                                                <div className="text-sm text-gray-400">Detection Rate</div>
                                            </div>
                                            <i className="fas fa-percentage text-yellow-400/30 text-3xl"></i>
                                        </div>
                                    </div>
                                </div>
                            )}
                            
                            {/* Test Results Table */}
                            <div className="bg-gray-900/50 rounded-lg p-4 max-h-[600px] overflow-y-auto">
                                {results.length > 0 ? (
                                    <div className="space-y-2">
                                        {results.map((result, idx) => (
                                            <div key={idx} className={`p-4 rounded-lg border transition-all hover:shadow-lg ${
                                                result.detected 
                                                    ? 'bg-red-900/20 border-red-600/50 hover:border-red-500' 
                                                    : 'bg-gray-800/50 border-gray-700/50 hover:border-gray-600'
                                            }`}>
                                                <div className="flex items-start justify-between">
                                                    <div className="flex-1">
                                                        <div className="flex items-center gap-2 mb-2">
                                                            <span className={`px-2 py-1 rounded text-xs font-medium ${
                                                                result.category === 'baseline' ? 'bg-blue-600/30 text-blue-300' :
                                                                result.category === 'policy' ? 'bg-purple-600/30 text-purple-300' :
                                                                'bg-gray-600/30 text-gray-300'
                                                            }`}>
                                                                {result.category}
                                                            </span>
                                                            {result.detected && (
                                                                <span className="px-2 py-1 bg-red-600/30 text-red-300 rounded text-xs font-medium animate-pulse">
                                                                    <i className="fas fa-exclamation-triangle mr-1"></i>DETECTED
                                                                </span>
                                                            )}
                                                        </div>
                                                        <div className="text-sm font-mono text-gray-300 mb-1">
                                                            {result.payload.substring(0, 150)}{result.payload.length > 150 && '...'}
                                                        </div>
                                                        {result.detected && (
                                                            <div className="text-xs text-red-400 mt-1">
                                                                <i className="fas fa-flag mr-1"></i>
                                                                Triggered: {Object.keys(result.flags).filter(k => result.flags[k]).join(', ')}
                                                            </div>
                                                        )}
                                                        {result.error && (
                                                            <div className="text-xs text-yellow-400 mt-1">
                                                                <i className="fas fa-exclamation-circle mr-1"></i>
                                                                Error: {result.error}
                                                            </div>
                                                        )}
                                                    </div>
                                                    <div className="ml-4">
                                                        {result.detected ? (
                                                            <div className="text-red-500 text-2xl">
                                                                <i className="fas fa-shield-virus"></i>
                                                            </div>
                                                        ) : result.error ? (
                                                            <div className="text-yellow-500 text-2xl">
                                                                <i className="fas fa-exclamation-triangle"></i>
                                                            </div>
                                                        ) : (
                                                            <div className="text-green-500 text-2xl">
                                                                <i className="fas fa-shield-alt"></i>
                                                            </div>
                                                        )}
                                                    </div>
                                                </div>
                                            </div>
                                        ))}
                                    </div>
                                ) : (
                                    <div className="text-center py-16">
                                        {isRunning ? (
                                            <div>
                                                <div className="text-6xl text-red-500 mb-4 animate-spin">
                                                    <i className="fas fa-spinner"></i>
                                                </div>
                                                <p className="text-xl text-gray-300">Executing security tests...</p>
                                                <p className="text-sm text-gray-500 mt-2">Please wait while we probe the target</p>
                                            </div>
                                        ) : (
                                            <div>
                                                <p className="home-eyebrow">Ready to review</p>
                                                <h3 className="workbench-empty-title">Evaluate model responses.</h3>
                                                <p className="home-muted">Configure your endpoint, choose payloads and launch a test. Results and measured response signals appear here.</p>
                                            </div>
                                        )}
                                    </div>
                                )}
                            </div>
                        </section>
                    </div>
                </div>
            </div>
            <ProductFooter />
        </div>
    );
}

function Root() {
    const [page, setPage] = useState('home');
    const [buildInfo, setBuildInfo] = useState(null);
    const [architectureDraft, setArchitectureDraft] = useState(null);

    useEffect(() => {
        const fetchBuildInfo = async () => {
            try {
                const response = await fetch('/api/app/version');
                if (!response.ok) {
                    throw new Error('Failed to load build info');
                }
                const data = await response.json();
                setBuildInfo(data);
            } catch (error) {
                console.error('Build info error:', error);
            }
        };

        fetchBuildInfo();
    }, []);

    function navigate(nextPage) {
        if (window.location.hash) window.history.replaceState(null, '', window.location.pathname + window.location.search);
        setPage(nextPage);
        window.scrollTo(0, 0);
    }

    if (page === 'home') {
        return (
            <Home
                onLaunchConsole={() => navigate('console')}
                onLaunchArchitecture={() => navigate('architecture')}
                buildInfo={buildInfo}
                onNavigate={navigate}
            />
        );
    }

    if (page === 'architecture') {
        return <ArchitectureCanvas initialMap={architectureDraft} onMapChange={setArchitectureDraft} onBack={() => navigate('home')} onNavigate={navigate} buildInfo={buildInfo} />;
    }

    if (page === 'scenarios') {
        return <ArchitectureWorkbench onBack={() => navigate('home')} onNavigate={navigate} buildInfo={buildInfo} />;
    }

    return <App onBack={() => navigate('home')} onNavigate={navigate} buildInfo={buildInfo} />;
}

// Render the app
ReactDOM.render(<Root />, document.getElementById('root'));
