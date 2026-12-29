"""Organization-specific classification of fully accounted email observations."""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from copy import deepcopy

MAX_EMAIL_DOMAINS = 1024
LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')


def normalize_email_domain(value, *, wildcard=False):
    if not isinstance(value, str) or not value or len(value) > 253 or value != value.strip():
        return None
    prefix = '*.' if wildcard and value.startswith('*.') else ''
    value = value[len(prefix):]
    try:
        value = value[:-1] if value.endswith('.') else value
        value = value.lower() if value.isascii() else value.encode('idna').decode('ascii').lower()
    except UnicodeError:
        return None
    labels = value.split('.')
    if len(labels) < 2 or any(not LABEL.fullmatch(label) for label in labels):
        return None
    return prefix + value


def domain_accepted(domain, patterns):
    return any(domain == pattern if not pattern.startswith('*.') else
               domain.endswith(pattern[1:]) and domain != pattern[2:] for pattern in patterns)


def accounting_matches(finding):
    accounting = finding.get('email_domain_accounting')
    if not isinstance(accounting, dict) or accounting.get('complete') is not True:
        return False
    counts = accounting.get('counts')
    return (isinstance(counts, dict) and bool(counts) and len(counts) <= MAX_EMAIL_DOMAINS
            and all(isinstance(domain,str) and type(count) is int and count > 0 for domain,count in counts.items())
            and type(finding.get('count')) is int and sum(counts.values()) == finding['count']
            and accounting.get('unaccounted_matches', 0) == 0)


def merge_email_accounting(existing, incoming):
    """Combine complete chunk counts, independently of the bounded display samples."""
    left = deepcopy(existing.get('email_domain_accounting') or {})
    right = incoming.get('email_domain_accounting') or {}
    counts = Counter(left.get('counts') or {})
    counts.update(right.get('counts') or {})
    overflow = sum(count for domain,count in list(counts.items())[MAX_EMAIL_DOMAINS:])
    counts = dict(list(counts.items())[:MAX_EMAIL_DOMAINS])
    unaccounted = left.get('unaccounted_matches',0) + right.get('unaccounted_matches',0) + overflow
    locations = deepcopy(left.get('locations') or {})
    for domain,rows in (right.get('locations') or {}).items():
        if domain not in counts:
            continue
        retained = locations.setdefault(domain, [])
        for row in rows:
            if row not in retained and len(retained) < 2:
                retained.append(deepcopy(row))
    existing['email_domain_accounting'] = {
        'counts':counts, 'locations':locations, 'unaccounted_matches':unaccounted,
        'complete':left.get('complete') is True and right.get('complete') is True
                   and not unaccounted and sum(counts.values()) == existing.get('count')}


def classify_organization_emails(result, patterns):
    """Annotate address presence only; retain raw findings and all other data checks."""
    if not patterns:
        return
    for entry in result.get('files', []):
        for finding in entry.get('findings', []):
            if finding.get('id') != 'pii_email_address':
                continue
            accounting = finding.get('email_domain_accounting') or {}
            accounting = accounting if isinstance(accounting,dict) else {}
            raw_counts = accounting.get('counts') or {}
            counts = {domain:count for domain,count in raw_counts.items()
                      if isinstance(domain,str) and type(count) is int and count>0} if isinstance(raw_counts,dict) else {}
            complete = accounting_matches(finding)
            accepted = {domain:count for domain,count in counts.items()
                        if normalize_email_domain(domain) is not None and domain_accepted(domain,patterns)}
            accepted_count = sum(accepted.values()) if complete else 0
            total = finding.get('count', 0)
            total = total if type(total) is int and total>=0 else 0
            classification = ('accepted_business_contact' if complete and accepted_count == total else
                              'mixed_email_domains' if accepted_count else 'outside_accepted_email_domains')
            if not complete:
                classification = 'incomplete_domain_accounting'
            identity = json.dumps({'counts':counts,'total':total,'complete':complete},sort_keys=True,separators=(',',':'))
            finding['organization_email_classification'] = {
                'classification':classification, 'accounting_complete':complete,
                'accepted_count':accepted_count, 'outside_accepted_count':max(0,total-accepted_count),
                'accepted_domains':sorted(accepted),
                'outside_accepted_domains':sorted(domain for domain in counts if domain not in accepted),
                'evidence_scope_sha256':hashlib.sha256(identity.encode()).hexdigest(),
                'authority':'supplied_organization_policy',
                'scope':'Classification and allowance of observed email-address presence only; domain ownership, transfers, other identifiers and unread material are not approved.'}
        profile = entry.get('database_profile')
        email_findings = [row for row in entry.get('findings',[]) if row.get('id')=='pii_email_address']
        if (isinstance(profile,dict) and profile.get('coverage',{}).get('status')=='complete' and email_findings
                and all(row.get('organization_email_classification',{}).get('classification')=='accepted_business_contact'
                        for row in email_findings)):
            for table in profile.get('tables',[]):
                for column in table.get('columns',[]):
                    classes = column.get('data_classes') or []
                    if 'personal_email' in classes or 'business_contact_email' in classes:
                        column['organization_data_classes'] = sorted(set('business_contact_email' if value=='personal_email' else value for value in classes))
                        column['organization_classification_scope'] = 'Accepted email domains; raw inferred classes retained. Other identifiers and unread material are not waived.'
