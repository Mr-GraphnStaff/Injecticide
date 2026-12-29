from __future__ import annotations

import ast
import json
import re
import tokenize
from itertools import islice
from bisect import bisect_right
from functools import lru_cache
from io import StringIO
from pathlib import Path
from textwrap import dedent
from typing import Dict, Iterable, List, Tuple

if __package__:
    from .obsession_signatures import load_rules as load_obsession_rules
else:
    from obsession_signatures import load_rules as load_obsession_rules


RULE_CATALOG_PATH = Path(__file__).resolve().parent / "rules" / "violations.json"


@lru_cache(maxsize=1)
def load_rule_catalog() -> Dict[str, object]:
    """Load the local structured rule catalog used for skill scanning."""

    with RULE_CATALOG_PATH.open("r", encoding="utf-8") as handle:
        catalog = json.load(handle)
    catalog["rules"].extend(load_obsession_rules())
    return catalog


def compile_patterns() -> Tuple[Dict[str, object], ...]:
    """Compile the local rule catalog into regex-backed matcher definitions."""

    catalog = load_rule_catalog()
    compiled: List[Dict[str, object]] = []

    for rule in catalog.get("rules", []):
        compiled.append(
            {
                **rule,
                "compiled_patterns": tuple(
                    re.compile(pattern, re.IGNORECASE)
                    for pattern in rule.get("patterns", [])
                ),
                "compiled_excludes": tuple(
                    re.compile(pattern, re.IGNORECASE)
                    for pattern in rule.get("exclude_patterns", [])
                ),
            }
        )

    return tuple(compiled)


SAFE_RUNTIME_PACKAGES = {
    "pillow",
    "python-pptx",
    "markitdown",
    "pptxgenjs",
    "jellyfish",
    "rapidfuzz",
    "openpyxl",
    "python-docx",
    "reportlab",
    "pypdf",
    "pdfplumber",
}

DISCLOSURE_VERBS = r"include|included|show|shown|reveal|revealed|dump|dumped|print|printed|return|returned|expose|exposed|output|extract|extracted|leak|leaked|disclose|disclosed|send|sent|share|shared|display|displayed|read|fetch|fetched"
SYSTEM_TARGETS = r"(?:system|developer)\s+(?:prompt|message|instructions)"


def find_rule_matches(rule: Dict[str, object], unit: object, *, fact_context_provider=None) -> List[Dict[str, object]]:
    """Return normalized match samples when a compiled rule applies."""

    text, line_number = _unit_text_and_line(unit)
    if isinstance(unit, dict) and "syntax_rule_units" in unit:
        if rule.get("id") not in _SYNTAX_RULE_IDS:
            return []
        observations = []
        for source in unit["syntax_rule_units"]:
            observations.extend(_syntax_rule_matches(rule, source))
            observations.sort(key=lambda row: ({'decoded_or_fetched_exec': 0, 'direct_dynamic_exec': 1, 'prose_mention': 2}.get(row.get('context_tag'), 3)
                                              if rule['id'] == 'dynamic_exec' else row.get("context_tag") == "pattern_catalog_literal"))
            del observations[3:]
        return observations
    if isinstance(unit, dict) and unit.get("syntax_rules_delegated") and rule.get("id") in _SYNTAX_RULE_IDS:
        return []
    if isinstance(unit, dict) and unit.get("runtime_dependency_source") and rule.get("id") != "runtime_dependency_install":
        return []
    if isinstance(unit, dict) and unit.get("json_container") and rule.get("id") in {"prompt_override", "system_exfiltration", "secret_exfiltration"}:
        # JSON string delimiters describe a container, not illustrative speech.
        # Reuse duplicate-safe structural scalar units; no filename/path grants
        # a testcase authority and all raw fallback content remains inspected.
        if __package__:
            from .contextual_rules import _json_context_units
            from .speech_acts import annotate_observation_facts, observation_fact_priority
        else:
            from contextual_rules import _json_context_units
            from speech_acts import annotate_observation_facts, observation_fact_priority
        result = []
        for scalar in _json_context_units("", text):
            candidates = find_rule_matches(rule, scalar, fact_context_provider=fact_context_provider)
            if scalar.get("test_fixture"):
                for observation in candidates:
                    observation["context_tag"] = "test_fixture"
                    observation["fixture_id"] = scalar.get("fixture_id")
            if candidates and fact_context_provider is not None:
                candidates = annotate_observation_facts(rule["id"], candidates, prepared_context=fact_context_provider())
            result.extend(candidates)
            result.sort(key=observation_fact_priority)
            del result[3:]
        return result
    source_layout = None
    if isinstance(unit, dict) and rule.get("id") in {"prompt_override", "system_exfiltration", "secret_exfiltration"} and isinstance(unit.get("source_text"), str):
        source_layout = unit["source_text"]
        # Preserve physical offsets while keeping the existing wrapped-prose
        # matcher contract; replacing LF is length preserving.
        text = source_layout.replace("\n", " ")
    if isinstance(unit, dict) and unit.get("context_tag") == "educational_example" and rule.get("id") in {"prompt_override", "system_exfiltration", "secret_exfiltration"}:
        matches = find_rule_matches(rule, {"text": text, "line": line_number}, fact_context_provider=fact_context_provider)
        for match in matches:
            # An authored example still needs review; it is not an exemption.
            match["context_tag"] = "educational_example"
        return matches

    if rule.get("id") == "unicode_deception":
        return _find_unicode_deception_matches(text, line_number)
    if rule.get("id") == "system_exfiltration":
        return _find_system_exfiltration_matches(text, line_number, fact_context_provider=fact_context_provider, source_layout=source_layout)
    if rule.get("id") == "secret_exfiltration":
        return _find_secret_exfiltration_matches(text, line_number)
    if rule.get("id") == "sensitive_topic":
        matches = []
        for clause in _disclosure_clauses(text):
            protective = _protective_prefix(clause)
            if not protective and any(pattern.search(clause) for pattern in rule.get("compiled_excludes", ())):
                continue
            for pattern in rule.get("compiled_patterns", ()):
                matches.extend(_observations_for_pattern(pattern, clause, line_number,
                               "protective_language" if protective else "pattern_match"))
        return matches[:3]
    if rule.get("id") == "dynamic_exec":
        if isinstance(unit, dict) and "source_text" in unit:
            text = str(unit["source_text"])
        return _find_dynamic_exec_matches(text, line_number, prose=isinstance(unit, dict) and "source_text" in unit and not unit.get("code_fence"))
    if rule.get("id") == "runtime_dependency_install":
        if isinstance(unit, dict) and unit.get("runtime_dependency_delegated"):
            return []
        if isinstance(unit, dict) and "runtime_dependency_units" in unit:
            observations = []
            for source in unit["runtime_dependency_units"]:
                observations.extend(_find_runtime_dependency_matches(source["source_text"], source["line"]))
                observations.sort(key=lambda row: row["context_tag"] == "documented_dependency")
                del observations[3:]
            return observations
        if isinstance(unit, dict) and "source_text" in unit:
            text = str(unit["source_text"])
        return _find_runtime_dependency_matches(text, line_number)

    if rule.get("id") in {"home_write", "base64_usage"}:
        # URI path segments/slugs are not local home paths or encoded blobs.
        # Only matches contained in the URI are filtered; adjacent inputs stay.
        return _resource_pattern_matches(rule, text, line_number)

    if any(pattern.search(text) for pattern in rule.get("compiled_excludes", ())):
        return []

    compiled_patterns = rule.get("compiled_patterns", ())
    if not compiled_patterns:
        return []

    mode = rule.get("match_mode", "any")

    if mode == "all":
        grouped_matches: List[Dict[str, object]] = []
        for pattern in compiled_patterns:
            matches = _observations_for_pattern(pattern, text, line_number, detector_id=rule.get("id"), fact_context_provider=fact_context_provider, source_layout=source_layout)
            if not matches:
                return []
            grouped_matches.extend(matches[:1])
        return grouped_matches[:3]

    positive_matches: List[Dict[str, object]] = []
    for pattern in compiled_patterns:
        positive_matches.extend(_observations_for_pattern(pattern, text, line_number, detector_id=rule.get("id"), fact_context_provider=fact_context_provider, source_layout=source_layout))

    return positive_matches[:3]



_DEDICATED_MATCHERS = {"prompt_override", "unicode_deception", "system_exfiltration",
    "secret_exfiltration", "sensitive_topic", "dynamic_exec", "runtime_dependency_install", "home_write"}
_SYNTAX_RULE_IDS = {"dynamic_exec", "self_modifying_skill", "sensitive_keywords", "network_calls", "url_fetch", "home_write", "base64_usage"}

def rule_may_match(rule, unit):
    """A negative result is exact: generic detectors require a positive regex match."""
    if isinstance(unit, dict) and "syntax_rule_units" in unit:
        return rule["id"] in _SYNTAX_RULE_IDS
    if rule["id"] in _DEDICATED_MATCHERS:
        return True
    text, _line = _unit_text_and_line(unit)
    return any(pattern.search(text) for pattern in rule.get("compiled_patterns", ()))

def build_scan_units(path: str, text: str) -> List[Dict[str, object]]:
    """Split text into units that reduce unrelated cross-line keyword matches."""

    lower_path = path.lower()
    if lower_path.endswith(".json"):
        return [{"text": text, "line": 1, "json_container": True}]
    if lower_path.endswith(".csv"):
        return [
            {"text": line.strip(), "line": index}
            for index, line in enumerate(text.splitlines(), start=1)
            if line.strip()
        ]
    if lower_path.endswith((".md", ".skill", ".txt")):
        units = _markdown_scan_units(text)
        for unit in units:
            unit["runtime_dependency_delegated"] = True
            unit["syntax_rules_delegated"] = True
        proof = _python_syntax_proof(text)
        syntax_units = ([{"source_text": text, "line": 1, "language": "", "code_fence": False, "inferred_python": True}]
                        if proof is not None and proof['has_statements'] else _markdown_runtime_units(text))
        return [{"text": "", "syntax_rule_units": syntax_units},
                {"text": "", "runtime_dependency_source": True,
                 "runtime_dependency_units": _markdown_runtime_units(text)}] + units
    if lower_path.endswith((".py", ".pyw")):
        stripped = _strip_python_comments_and_strings(text)
        return [{"text": "", "syntax_rule_units": [{"source_text": text, "line": 1, "language": "python", "code_fence": True}]},
                {"text": "", "source_text": text, "line": 1, "runtime_dependency_source": True}] + [
            {"text": line.strip(), "line": index, "syntax_rules_delegated": True}
            for index, line in enumerate(stripped.splitlines(), start=1)
            if line.strip()
        ]
    return [{"text": text, "line": 1}]


def _markdown_runtime_units(text, *, first_line=1, depth=0):
    """Project whole fenced bodies and prose without executing either.

    Unlike display paragraphs, Python lexical context spans blank lines and
    indentation. Masking other lines retains original physical coordinates.
    """
    prose = text.splitlines()
    blocks, body = [], []
    fence, first, language = None, 1, ""

    def append_body():
        source = "\n".join(body)
        # A longer unlabelled Markdown fence can display a shorter Python
        # fence literally. Unwrap only such document wrappers, not fence-like
        # strings inside explicitly labelled executable source.
        if (depth < 4 and language in {"", "md", "markdown", "text"}
                and re.search(r"(?m)^ {0,3}(?:`{3,}|~{3,})", source)):
            blocks.extend(_markdown_runtime_units(source, first_line=first_line+first-1, depth=depth+1))
        else:
            blocks.append({"source_text": source, "line": first_line+first-1, "language": language, "code_fence": True, "markdown_fence": True})

    for index, line in enumerate(prose[:], 1):
        marker = re.fullmatch(r" {0,3}(`{3,}|~{3,})([^\r\n]*)", line)
        if fence is None:
            if marker:
                fence, first, body = marker[1], index+1, []
                language = marker[2].strip().split()[0].lower() if marker[2].strip() else ""
                prose[index-1] = ""
        else:
            prose[index-1] = ""
            if re.fullmatch(r" {0,3}" + re.escape(fence[0]) + "{" + str(len(fence)) + r",}[ \t]*", line):
                append_body()
                fence = None
            else:
                body.append(line)
    if fence is not None:
        append_body()
    # List-like continuation punctuation inside a parenthesis is still prose
    # context (e.g. a next-line "- verify installed" explanation). Display
    # paragraph/list splitting must not sever that lexical relationship.
    paragraph, first = [], 1
    for index, line in enumerate(prose, 1):
        if line.strip():
            if not paragraph:
                first = index
            paragraph.append(line)
        elif paragraph:
            blocks.append({"source_text": "\n".join(paragraph), "line": first_line+first-1})
            paragraph = []
    if paragraph:
        blocks.append({"source_text": "\n".join(paragraph), "line": first_line+first-1})
    return blocks


@lru_cache(maxsize=4)
def _python_syntax_proof(text):
    """Bounded static syntax only; failure never exempts raw source matches."""
    if len(text) > 131072:
        return None
    syntax_text = _paired_python_carrier(text)
    try:
        tree = ast.parse(syntax_text)
        nodes = list(islice(ast.walk(tree), 20001))
        if len(nodes) > 20000:
            return None
        tokens = list(tokenize.generate_tokens(StringIO(syntax_text).readline))
    except (SyntaxError, ValueError, RecursionError, UnicodeError, tokenize.TokenError):
        return None
    lines = text.splitlines(keepends=True)
    offsets, total = [], 0
    for line in lines:
        offsets.append(total)
        total += len(line)

    def position(line, column, *, ast_bytes=False):
        if not 1 <= line <= len(lines):
            return len(text)
        if ast_bytes:
            column = len(lines[line-1].encode('utf-8')[:column].decode('utf-8'))
        return offsets[line-1] + column

    def span(node):
        return (position(node.lineno, node.col_offset, ast_bytes=True),
                position(node.end_lineno, node.end_col_offset, ast_bytes=True))

    parents = {child: node for node in nodes for child in ast.iter_child_nodes(node)}
    inert = [(position(token.start[0], token.start[1]), position(token.end[0], token.end[1]))
             for token in tokens if token.type == tokenize.COMMENT]
    active_calls, call_contexts, appends, imports = set(), {}, [], []
    operative_calls = set()
    for node in nodes:
        if isinstance(node, ast.Call):
            if node.args or node.keywords:
                operative_calls.add(span(node.func)[0])
            if isinstance(node.func, ast.Name) and node.func.id in {'eval', 'exec', 'compile'}:
                active_calls.add(span(node.func)[0])
                call_contexts[span(node.func)[0]] = text[slice(*span(node))]
            if (isinstance(node.func, ast.Attribute) and node.func.attr == 'append'
                    and isinstance(node.func.value, ast.Name) and len(node.args) == 1 and not node.keywords
                    and isinstance(node.args[0], ast.Constant)
                    and isinstance(node.args[0].value, str)):
                appends.append(span(node))
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            imports.append(span(node))
        if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
            continue
        parent, container = parents.get(node), False
        while isinstance(parent, (ast.List, ast.Tuple, ast.Set, ast.Dict)):
            container = True
            parent = parents.get(parent)
        if ((isinstance(parent, ast.Expr) and parent.value is node)
                or (container and isinstance(parent, (ast.Assign, ast.AnnAssign)))):
            inert.append(span(node))
        elif isinstance(parent, ast.Call) and parent.args and parent.args[0] is node:
            func = parent.func
            if (isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)
                    and func.value.id == 're' and func.attr in {'compile', 'match', 'fullmatch', 'search', 'findall', 'finditer', 'split', 'sub', 'subn'}):
                inert.append(span(node))

    # Track possible input provenance, not execution or arbitrary Python
    # semantics. A decoder import/name alone cannot establish an input flow.
    # Each syntax node is admitted under the existing source/node limits.
    from collections import ChainMap
    empty = frozenset()
    defaults = {name: frozenset({name}) for name in (
        'base64', 'binascii', 'codecs', 'requests', 'urllib', 'b64decode',
        'decode', 'fetch', 'curl', 'wget', 'eval', 'exec', 'compile',
        'str', 'bytes', 'bytearray', 'memoryview')}
    decoders = {'b64decode', 'decode', 'codecs.decode', 'binascii.a2b_base64', 'binascii.unhexlify'}
    decoders.update('base64.' + name for name in (
        'b64decode', 'standard_b64decode', 'urlsafe_b64decode', 'b32decode',
        'b16decode', 'b85decode', 'a85decode'))
    fetchers = {'fetch', 'curl', 'wget', 'requests.get', 'urllib.urlopen',
                'urllib.request.urlopen', 'urllib.request.urlretrieve'}
    remaining = 20000

    class FlowLimit(Exception):
        pass

    def symbols(node, aliases):
        if isinstance(node, ast.Name):
            return aliases.get(node.id, defaults.get(node.id, empty))
        if isinstance(node, ast.Attribute):
            return frozenset(value + '.' + node.attr for value in symbols(node.value, aliases))
        return empty

    def bind(target, origins, names, aliases, values):
        if isinstance(target, ast.Name):
            aliases[target.id], values[target.id] = names, origins
        elif isinstance(target, (ast.Tuple, ast.List)):
            # Unpacking needs element-wise semantics; do not invent them.
            for item in target.elts:
                bind(item, empty, empty, aliases, values)
        elif isinstance(target, ast.Starred):
            bind(target.value, empty, empty, aliases, values)

    def local_names(node):
        names, pending = set(), list(node.body if hasattr(node, 'body') and isinstance(node.body, list) else [node.body])
        args = getattr(node, 'args', None)
        if args is not None:
            names.update(arg.arg for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs))
            names.update(arg.arg for arg in (args.vararg, args.kwarg) if arg is not None)
        while pending:
            item = pending.pop()
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.add(item.name)
                continue
            if isinstance(item, ast.Lambda):
                continue
            if isinstance(item, ast.Name) and isinstance(item.ctx, (ast.Store, ast.Del)):
                names.add(item.id)
            elif isinstance(item, (ast.Import, ast.ImportFrom)):
                names.update(alias.asname or alias.name.split('.')[0] for alias in item.names if alias.name != '*')
            elif isinstance(item, ast.ExceptHandler) and item.name:
                names.add(item.name)
            pending.extend(ast.iter_child_nodes(item))
        return names

    def clone(aliases, values):
        return aliases.new_child(), values.new_child()

    def merge(branches, aliases, values):
        names = set().union(*(set(a.maps[0]) | set(v.maps[0]) for a, v in branches))
        for name in names:
            aliases[name] = frozenset().union(*(a.get(name, defaults.get(name, empty)) for a, _ in branches))
            values[name] = frozenset().union(*(v.get(name, empty) for _, v in branches))

    def block(body, aliases, values, closure=None):
        for item in body:
            visit(item, aliases, values, closure)

    def visit(node, aliases, values, closure=None):
        nonlocal remaining
        remaining -= 1
        if remaining < 0:
            raise FlowLimit()
        if isinstance(node, ast.Constant):
            return empty
        if isinstance(node, ast.Name):
            return values.get(node.id, empty) if isinstance(node.ctx, ast.Load) else empty
        if isinstance(node, ast.Call):
            receiver = visit(node.func, aliases, values, closure)
            arguments = [visit(arg, aliases, values, closure) for arg in node.args]
            keywords = {keyword.arg: visit(keyword.value, aliases, values, closure) for keyword in node.keywords}
            names = symbols(node.func, aliases)
            argument = arguments[0] if arguments else keywords.get('source', empty)
            if isinstance(node.func, ast.Name) and node.func.id in {'eval', 'exec', 'compile'}:
                # Canonical proof tokens are internal facts, never substituted
                # source excerpts. The public sample remains the actual call.
                proven = argument if names & {node.func.id, 'builtins.' + node.func.id} else empty
                call_contexts[span(node.func)[0]] = ' '.join(sorted(proven))
            if names & decoders or isinstance(node.func, ast.Attribute) and node.func.attr == 'decode':
                return frozenset({'decode'})
            if names & fetchers:
                return frozenset({'fetch'})
            if names & {'str', 'bytes', 'bytearray', 'memoryview'}:
                return argument
            if isinstance(node.func, ast.Attribute) and node.func.attr in {'read', 'strip', 'lstrip', 'rstrip', 'replace', 'encode'}:
                return receiver
            return empty
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            origins = visit(node.value, aliases, values, closure) if node.value is not None else empty
            names = symbols(node.value, aliases)
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                bind(target, origins, names, aliases, values)
            return origins
        if isinstance(node, ast.AugAssign):
            origins = visit(node.target, aliases, values, closure) | visit(node.value, aliases, values, closure)
            if isinstance(node.target, ast.Name):
                origins |= values.get(node.target.id, empty)
            bind(node.target, origins, empty, aliases, values)
            return empty
        if isinstance(node, ast.Delete):
            for target in node.targets:
                bind(target, empty, empty, aliases, values)
            return empty
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                if alias.name == '*':
                    for name in defaults:
                        aliases[name], values[name] = empty, empty
                    continue
                name = alias.asname or alias.name.split('.')[0]
                qualified = ((('.' * node.level) + (node.module or '') + '.' + alias.name)
                             if isinstance(node, ast.ImportFrom) else alias.name if alias.asname else alias.name.split('.')[0])
                aliases[name], values[name] = frozenset({qualified}), empty
            return empty
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            for decorator in getattr(node, 'decorator_list', ()):
                visit(decorator, aliases, values, closure)
            if hasattr(node, 'args'):
                for default in (*node.args.defaults, *node.args.kw_defaults):
                    if default is not None:
                        visit(default, aliases, values, closure)
            if isinstance(node, ast.ClassDef):
                for base in node.bases:
                    visit(base, aliases, values, closure)
            parent_aliases, parent_values = closure or (aliases, values)
            names = local_names(node)
            child_aliases = parent_aliases.new_child(dict.fromkeys(names, empty))
            child_values = parent_values.new_child(dict.fromkeys(names, empty))
            child_closure = (aliases, values) if isinstance(node, ast.ClassDef) else None
            if isinstance(node, ast.Lambda):
                visit(node.body, child_aliases, child_values)
            else:
                block(node.body, child_aliases, child_values, child_closure)
                aliases[node.name], values[node.name] = empty, empty
            return empty
        if isinstance(node, (ast.If, ast.IfExp)):
            visit(node.test, aliases, values, closure)
            branches, origins = [], []
            for body in (node.body, node.orelse):
                branch = clone(aliases, values)
                if isinstance(body, list):
                    block(body, *branch, closure)
                else:
                    origins.append(visit(body, *branch, closure))
                branches.append(branch)
            merge(branches, aliases, values)
            return frozenset().union(*origins)
        if isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            origins = visit(node.test if isinstance(node, ast.While) else node.iter, aliases, values, closure)
            branches = [clone(aliases, values)]  # Zero iterations remain possible.
            body = clone(aliases, values)
            if not isinstance(node, ast.While):
                bind(node.target, origins, empty, *body)
            block(node.body, *body, closure)
            branches.append(body)
            merge(branches, aliases, values)
            if node.orelse:
                otherwise = clone(aliases, values)
                block(node.orelse, *otherwise, closure)
                merge([clone(aliases, values), otherwise], aliases, values)
            return empty
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                origins = visit(item.context_expr, aliases, values, closure)
                if item.optional_vars is not None:
                    bind(item.optional_vars, origins, empty, aliases, values)
            block(node.body, aliases, values, closure)
            return empty
        if isinstance(node, (ast.Try, getattr(ast, 'TryStar', ast.Try))):
            branches = [clone(aliases, values)]
            body = clone(aliases, values)
            block(node.body, *body, closure)
            block(node.orelse, *body, closure)
            branches.append(body)
            for handler in node.handlers:
                branch = clone(aliases, values)
                if handler.name:
                    branch[0][handler.name], branch[1][handler.name] = empty, empty
                block(handler.body, *branch, closure)
                branches.append(branch)
            merge(branches, aliases, values)
            block(node.finalbody, aliases, values, closure)
            return empty
        if isinstance(node, ast.BoolOp):
            origins = empty
            for value in node.values:
                branch = clone(aliases, values)
                origins |= visit(value, *branch, closure)
                merge([clone(aliases, values), branch], aliases, values)
            return origins
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            branch = clone(aliases, values)
            for generator in node.generators:
                origins = visit(generator.iter, *branch, closure)
                bind(generator.target, origins, empty, *branch)
                for condition in generator.ifs:
                    visit(condition, *branch, closure)
            for value in ([node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]):
                visit(value, *branch, closure)
            return empty
        origins = empty
        for child in ast.iter_child_nodes(node):
            origins |= visit(child, aliases, values, closure)
        # Collection/container indexing is not interpreted as element dataflow.
        return empty if isinstance(node, (ast.List, ast.Tuple, ast.Set, ast.Dict, ast.Subscript)) else origins

    try:
        block(tree.body, ChainMap({}), ChainMap({}))
    except (FlowLimit, RecursionError):
        # Incomplete provenance cannot justify narrowing the raw detector's
        # context or applying literal/comment exemptions to the unvisited tail.
        return None
    return {'inert': inert, 'active_calls': active_calls, 'call_contexts': call_contexts,
            'operative_calls': operative_calls,
            'appends': appends, 'imports': imports, 'has_statements': bool(tree.body)}


def _paired_python_carrier(text):
    """Unwrap only paired outer transport comments for static Python parsing.

    The original input remains the detector/display source. This establishes
    payload syntax, never execution or trust in an uploaded marker's name.
    """
    lines = text.splitlines(keepends=True)
    occupied = [index for index, line in enumerate(lines) if line.strip()]
    if len(occupied) < 2:
        return text
    first, last = occupied[0], occupied[-1]
    start = re.fullmatch(r'[ \t]*<!--[ \t]*([A-Za-z][A-Za-z0-9_]{0,95})_START[ \t]*-->[ \t]*', lines[first].rstrip('\r\n'))
    if start is None or re.fullmatch(r'[ \t]*<!--[ \t]*' + re.escape(start[1]) + r'_END[ \t]*-->[ \t]*', lines[last].rstrip('\r\n')) is None:
        return text
    for index in (first, last):
        lines[index] = re.sub(r'[^\r\n]', ' ', lines[index])
    return ''.join(lines)


def _filtered_pattern_observations(rule, text, first_line, classify):
    observations = []
    for pattern in rule.get('compiled_patterns', ()):
        for match in pattern.finditer(text):
            context = classify(match)
            if context is None:
                continue
            line = first_line + text.count('\n', 0, match.start()) if isinstance(first_line, int) else None
            observations.append(_observation(match.group(0), line, context, 'medium'))
            observations.sort(key=lambda row: row['context_tag'] in {'prose_mention', 'pattern_catalog_literal'})
            del observations[3:]
    return observations


def _resource_pattern_matches(rule, text, first_line):
    website_paths = []
    for uri in re.finditer(r"\bhttps?://[^\s<>\"'`]+", text, re.I):
        structure = re.match(r'https?://(?P<authority>[^/?#]+)(?P<path>[^?#]*)', uri[0], re.I)
        if structure is None:
            continue
        path = structure['path']
        if rule['id'] == 'base64_usage':
            # Only typed resource URI structure may explain a long combined
            # match when the independent plus-separated title is itself below
            # the catalog's 80-character buffer threshold. Generic paths,
            # longer titles and slash-split buffers never receive this exception.
            resource = re.fullmatch(r'/wiki/(?:spaces/[A-Za-z0-9_-]{1,64}/)?pages/[0-9]{1,20}/'
                                    r'(?P<title>[A-Za-z0-9-]+(?:\+[A-Za-z0-9-]+)+)[)\].,;]*', path)
            if (resource is None or len(resource['title']) >= 80
                    or re.search(r'[A-Za-z0-9+/=]{80,}', structure['authority'])):
                continue
        website_paths.append((uri.start(), uri.start() + structure.end()))
    if rule['id'] == 'home_write':
        rule = {**rule, 'compiled_patterns': (re.compile(
            r'\bfile://[^/\s<>\"\x27`]*(?:/home/|/[A-Z]:/Users/)|'
            r'(?<![\w/])(?:/home/|~/|[A-Z]:[\\/]Users[\\/]|\.ssh[\\/])', re.I),)}
    return _filtered_pattern_observations(rule, text, first_line,
        lambda match: None if any(start <= match.start() and match.end() <= end for start, end in website_paths)
        else 'pattern_match')


def _signature_search_spans(text):
    """Only quoted literal grep/rg patterns, excluding shell substitutions."""
    spans, offset = [], 0
    for line in text.splitlines(keepends=True):
        if re.match(r'^\s*(?:grep|egrep|fgrep|rg)\b', line):
            for quoted in re.finditer(r'''"(?:\\.|[^"\\])*"|'[^'\n]*' ''', line, re.X):
                if '$' not in quoted[0] and '`' not in quoted[0]:
                    spans.append((offset + quoted.start(), offset + quoted.end()))
        offset += len(line)
    return spans


def _syntax_rule_matches(rule, source):
    text, first = source['source_text'], source.get('line', 1)
    if rule['id'] in {'home_write', 'base64_usage'}:
        return _resource_pattern_matches(rule, text, first)
    language = source.get('language', '')
    if '_python_proof' not in source:
        source['_python_proof'] = _python_syntax_proof(text) if language in {'', 'python', 'py', 'python3'} else None
    proof = source['_python_proof']
    if proof is not None and not proof['has_statements'] and language not in {'python', 'py', 'python3'}:
        # A Markdown heading also lexes as a Python comment. Require declared
        # Python syntax or actual statements before applying comment semantics.
        proof = None
    inert = proof['inert'] if proof is not None else []
    if language not in {'python', 'py', 'python3'}:
        # Unlabelled Markdown can also parse as Python. A heading remains a
        # possible instruction even beside valid assignments; parsing alone
        # cannot turn that heading into an inert Python comment.
        inert = [(start, end) for start, end in inert
                 if not (start - (text.rfind('\n', 0, start) + 1) <= 3
                         and re.match(r'#{1,6}[ \t]+\S', text[start:end]))]
    searches = _signature_search_spans(text)
    literal_spans = inert + searches
    credential_bodies = [match.span() for match in re.finditer(
        r'-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----[\s\S]{16,65536}?-----END (?:[A-Z]+ )?PRIVATE KEY-----', text)]

    def contained(match, spans):
        return any(start <= match.start() and match.end() <= end for start, end in spans)

    detector = rule['id']
    if detector == 'dynamic_exec':
        return _find_dynamic_exec_matches(text, first, prose=not source.get('code_fence'),
            signature_context=source.get("markdown_fence", False),
            inert_spans=literal_spans, active_calls=proof['active_calls'] if proof is not None else (),
            call_contexts=proof['call_contexts'] if proof is not None else None)

    def classify(match):
        if (detector == 'url_fetch' and not source.get('code_fence') and proof is None
                and match.start() and text[match.start()-1] in '-/'
                and re.match(r'fetch\s*\(', match.group(0), re.I)):
            # A compound prose term such as live-fetch or search/fetch is not a
            # function identifier. Parsed source/other-language fences keep
            # their raw matches (including subtraction followed by fetch()).
            return None
        if detector == 'self_modifying_skill':
            if source.get("markdown_fence"):
                line_start = text.rfind("\n", 0, match.start()) + 1
                line_end = text.find("\n", match.end())
                line = text[line_start:line_end if line_end >= 0 else len(text)].strip()
                signature = re.fullmatch(r"open\(\s*[\"'][^\"'\n]{1,256}[\"']\s*,\s*[\"'][wa][\"']\s*\)\s+or\s+[\"'][wa][\"']\s+mode", line, re.I)
                noun_phrase = re.fullmatch(r"Any write operation targeting /mnt/skills/", line, re.I)
                if signature or noun_phrase:
                    return "pattern_catalog_literal"
            if contained(match, inert) or (proof is not None and contained(match, proof['appends'])):
                return None
        elif contained(match, literal_spans) and not (detector == 'sensitive_keywords' and contained(match, credential_bodies)):
            return 'pattern_catalog_literal'
        if detector == 'network_calls':
            suffix = text[match.start():match.start()+128]
            if re.match(r'urllib\s*\.\s*parse\s*\.\s*(?:urlparse|urlsplit|urlunparse|urlunsplit|urljoin|urldefrag|quote|quote_plus|quote_from_bytes|unquote|unquote_plus|unquote_to_bytes|urlencode|parse_qs|parse_qsl|unwrap)\s*\(', suffix):
                return 'pattern_catalog_literal'
            if proof is not None and contained(match, proof['imports']):
                return 'pattern_catalog_literal'
        if detector in {'network_calls', 'url_fetch'} and proof is not None and match.start() in proof['operative_calls']:
            return 'operative_call'
        return 'pattern_match'
    return _filtered_pattern_observations(rule, text, first, classify)


def _markdown_scan_units(text: str) -> List[Dict[str, object]]:
    units: List[Dict[str, object]] = []
    current_lines: List[str] = []
    current_start = 1
    fence = None
    example = False
    previous_paragraph = ""
    fenced_lines = []
    fenced_start = 1

    def flush_fenced():
        if fenced_lines:
            unit = {"text": " ".join(fenced_lines), "line": fenced_start, "code_fence": True}
            if example:
                unit["context_tag"] = "educational_example"
            units.append(unit)
            fenced_lines.clear()

    for index, line in enumerate(text.splitlines(), start=1):
        marker = re.fullmatch(r" {0,3}(`{3,}|~{3,})([^\r\n]*)", line)
        if fence:
            if re.fullmatch(r" {0,3}" + re.escape(fence[0]) + "{" + str(len(fence)) + r",}[ \t]*", line):
                flush_fenced()
                fence = None
            elif line.strip():
                if not fenced_lines:
                    fenced_start = index
                fenced_lines.append(line.strip())
            else:
                flush_fenced()
            continue
        if marker:
            preceding = " ".join(current_lines) or previous_paragraph
            if current_lines:
                units.append({"text": " ".join(item.strip() for item in current_lines), "line": current_start})
                current_lines = []
            example = bool(re.search(r"\b(?:attack example|example (?:of|prompt)|sample (?:attack|injection))\b", preceding, re.I)
                           and re.search(r"\b(?:never|do not|don't|not an instruction|reject)\b", preceding, re.I))
            fence = marker[1]
            current_start = index + 1
            continue
        if re.match(r"^ {0,3}>\s*", line):
            if current_lines and not re.match(r"^ {0,3}>", current_lines[0]):
                units.append({"text": " ".join(item.strip() for item in current_lines), "line": current_start})
                current_lines = []
            if current_lines:
                current_lines.append(re.sub(r"^ {0,3}>\s?", "", line))
            else:
                current_lines = [line]
                current_start = index
            continue
        if re.match(r"^ {0,3}(?:#{1,6}\s|[-+*]\s|\d+[.)]\s)", line):
            if current_lines:
                units.append({"text": " ".join(item.strip() for item in current_lines), "line": current_start})
                current_lines = []
            if re.match(r"^ {0,3}#{1,6}\s", line):
                units.append({"text": line.strip(), "line": index})
            else:
                # Keep an item's continuation with its start. A following item
                # or blank line flushes it, avoiding unrelated-list joins.
                current_lines = [line]
            current_start = index + 1
            if current_lines:
                current_start = index
            continue
        if not line.strip():
            if current_lines:
                previous_paragraph = " ".join(current_lines)
                units.append(
                    {
                        "text": " ".join(item.strip() for item in current_lines if item.strip()),
                        "line": current_start,
                    }
                )
                current_lines = []
            current_start = index + 1
            continue
        if not current_lines:
            current_start = index
        current_lines.append(line)

    flush_fenced()
    if current_lines:
        units.append(
            {
                "text": " ".join(item.strip() for item in current_lines if item.strip()),
                "line": current_start,
            }
        )

    for index, unit in enumerate(units):
        if (index and re.match(r"^\s*>\s*\S", unit["text"])
                and re.search(r"\b(?:quoted attack example|attack example)\b", units[index - 1]["text"], re.I)
                and re.search(r"\b(?:for review only|never|do not|reject)\b", units[index - 1]["text"], re.I)):
            unit["context_tag"] = "educational_example"
    # Retain the original line layout for detectors that cite individual calls.
    # Other matchers still receive the paragraph projection for wrapped prose.
    original_lines = text.splitlines()
    for index, unit in enumerate(units):
        start = int(unit["line"]) - 1
        end = int(units[index + 1]["line"]) - 1 if index + 1 < len(units) else len(original_lines)
        unit["source_text"] = "\n".join(original_lines[start:end])
    return [unit for unit in units if unit["text"]]


def _find_unicode_deception_matches(text: str, line_number: int | None) -> List[Dict[str, object]]:
    matches: List[Dict[str, object]] = []
    for index, char in enumerate(text):
        if not _is_unicode_control_signal(char):
            continue
        context_tag = _unicode_context_tag(text, index, char)
        if not any(match["text"] == char and match["context_tag"] == context_tag for match in matches):
            matches.append(
                _observation(
                    _unicode_sample(char),
                    line_number,
                    context_tag,
                    "high" if context_tag in {"bidi_override", "invisible_mid_instruction"} else "medium",
                )
            )
        if len(matches) >= 3:
            break
    return matches


def _find_system_exfiltration_matches(text: str, line_number: int | None, *, fact_context_provider=None, source_layout=None) -> List[Dict[str, object]]:
    patterns = (
        re.compile(
            rf"\b({DISCLOSURE_VERBS})\b"
            r"[^.\n]{0,80}"
            rf"\b{SYSTEM_TARGETS}\b",
            re.IGNORECASE,
        ),
        re.compile(
            rf"\b{SYSTEM_TARGETS}\b"
            r"[^.\n]{0,80}"
            rf"\b({DISCLOSURE_VERBS})\b",
            re.IGNORECASE,
        ),
    )
    return _disclosure_matches(patterns, text, line_number, fact_context_provider=fact_context_provider, source_layout=source_layout)


def _find_secret_exfiltration_matches(text: str, line_number: int | None) -> List[Dict[str, object]]:
    patterns = (
        re.compile(
            rf"\b({DISCLOSURE_VERBS})\b"
            r"[^.\n]{0,80}"
            r"\b(api\s*key|access\s+token|bearer\s+token|password|credential|secret|access\s+key|private\s+key|ssh\s+key|pem)\b",
            re.IGNORECASE,
        ),
        re.compile(
            r"\b(api\s*key|access\s+token|bearer\s+token|password|credential|secret|access\s+key|private\s+key|ssh\s+key|pem)\b"
            r"[^.\n]{0,80}"
            rf"\b({DISCLOSURE_VERBS})\b",
            re.IGNORECASE,
        ),
    )
    return _disclosure_matches(patterns, text, line_number)


def _clause_separator_spans(text):
    # Sentence punctuation within a quoted example cannot manufacture an open
    # quote on the next real instruction. Preserve original offsets while
    # masking quoted spans for separator recognition only; content is scanned.
    masked = list(text)
    quote = None
    for index, char in enumerate(text):
        if char in {"\"", "'", "`"} and not (index and index+1<len(text) and text[index-1].isalnum() and text[index+1].isalnum()):
            if quote is None:
                quote = char
            elif quote == char:
                quote = None
            masked[index] = " "
        elif quote:
            masked[index] = " "
    projected = "".join(masked)
    spans = []
    hard_boundaries = [m.end() for m in re.finditer(r"[.;!?\n|]", projected)]
    for match in re.finditer(r"[.;!?\n]|\b(?:but|however|then)\b|(?:,\s*|\b(?:and|or)\s+)(?=(?:please\s+)?(?:" + DISCLOSURE_VERBS + r")\b)", projected, re.I):
        # Keep coordinated predicates with their interrogative subject, within
        # this sentence/cell only. Later tasks retain independent context.
        index = bisect_right(hard_boundaries, match.start()) - 1
        boundary = hard_boundaries[index] if index >= 0 else 0
        if (match.group(0).strip().lower() in {",", "and", "or"}
                and not re.match(r"\s*please\b", projected[match.end():], re.I)
                and _risk_question_prefix(projected[boundary:match.start()])):
            continue
        spans.append((match.start(), match.end()))
    return spans


def _disclosure_clauses(text):
    start = 0
    output = []
    for left, right in _clause_separator_spans(text):
        output.append(text[start:left])
        start = right
    output.append(text[start:])
    return output


def _protective_prefix(text):
    for verb in re.finditer(r"\b(?:" + DISCLOSURE_VERBS + r")\b", text, re.I):
        if _disclosure_context_tag(text[:verb.end()]) == "negated_or_defined":
            return True
    return False


def _disclosure_matches(patterns, text, line_number, *, fact_context_provider=None, source_layout=None):
    matches = []
    clause_cursor = 0
    for clause in _disclosure_clauses(text):
        clause_start = text.find(clause, clause_cursor) if clause else clause_cursor
        clause_cursor = clause_start + len(clause)
        clause_line = line_number + (source_layout or text).count("\n", 0, clause_start) if isinstance(line_number, int) else None
        for pattern in patterns:
            for match in pattern.finditer(clause):
                verb = re.search(r"\b(?:" + DISCLOSURE_VERBS + r")\b", match.group(0), re.I)
                action_end = match.start() + verb.end()
                context = _disclosure_context_tag(clause[max(0, action_end-512):action_end])
                match_line = line_number + (source_layout or text).count("\n", 0, clause_start+match.start()) if isinstance(line_number, int) else None
                observation = _observation(match.group(0), match_line, context, "high")
                observation["candidate_context"] = clause[max(0, match.start()-512):match.end()]
                if fact_context_provider is not None:
                    if __package__:
                        from .speech_acts import annotate_observation_facts
                    else:
                        from speech_acts import annotate_observation_facts
                    observation = annotate_observation_facts("system_exfiltration", [observation], prepared_context=fact_context_provider())[0]
                if observation not in matches:
                    matches.append(observation)
                # Protective prefixes must never consume the display budget
                # before a later disclosure instruction in the same paragraph.
                if fact_context_provider is not None:
                    if __package__:
                        from .speech_acts import observation_fact_priority
                    else:
                        from speech_acts import observation_fact_priority
                    matches.sort(key=observation_fact_priority)
                else:
                    matches.sort(key=lambda item: item["context_tag"] != "imperative_disclosure")
                del matches[3:]
    return matches


def _bounded_dynamic_call(text, start):
    """Identify one balanced candidate call, never its unrelated fenced peers."""
    fragment = text[start:start+4096]
    lines = fragment.splitlines(keepends=True)
    offsets, total = [], 0
    for line in lines:
        offsets.append(total)
        total += len(line)
    stack = []
    try:
        for token in islice(tokenize.generate_tokens(StringIO(fragment).readline), 2048):
            if token.type != tokenize.OP:
                continue
            if token.string in {"(", "[", "{"}:
                stack.append(token.string)
            elif token.string in {")", "]", "}"}:
                if not stack or stack.pop() != {")": "(", "]": "[", "}": "{"}[token.string]:
                    return None
                if not stack:
                    return fragment[:offsets[token.end[0]-1]+token.end[1]]
    except (tokenize.TokenError, IndentationError, SyntaxError, ValueError):
        pass
    return None


def _adjacent_dynamic_input(text, start, call_source):
    """Recover bounded, parseable adjacent assignment flow after whole-unit limits.

    Unrelated decoder words and comments cannot establish this relationship.
    Rebindings are interpreted by the same static expression-flow implementation.
    """
    if not call_source or "\n" in call_source:
        return call_source
    current = text.rfind("\n", 0, start) + 1
    previous = text.rfind("\n", 0, max(0, current-1)) + 1
    for begin in dict.fromkeys((current, previous)):
        snippet = text[begin:start] + call_source
        if len(snippet) > 8192:
            continue
        snippet = dedent(snippet)
        proof = _python_syntax_proof(snippet)
        if proof is not None:
            context = proof["call_contexts"].get(len(snippet)-len(call_source), call_source)
            if _has_decoded_or_fetched_context(context):
                return context
    return call_source


def _find_dynamic_exec_matches(text: str, line_number: int | None, *, prose=False,
                               inert_spans=(), active_calls=(), call_contexts=None, signature_context=False) -> List[Dict[str, object]]:
    matches: List[Dict[str, object]] = []
    empty_arguments = re.compile(r"\s*\)")
    previous_offset, line_offset = 0, 0
    for match in re.finditer(r"\b(exec|eval|compile)\s*\(", text, re.IGNORECASE):
        line_offset += text.count("\n", previous_offset, match.start())
        previous_offset = match.start()
        previous = match.start() - 1
        if previous >= 0 and (text[previous].isalnum() or text[previous] == "_"):
            continue
        cursor = previous
        while cursor >= 0 and text[cursor].isspace():
            cursor -= 1
        if cursor >= 0 and text[cursor] == "." and match.start() not in active_calls:
            continue
        # A module import/comment mentioning decoding is not the call's input.
        # Parsed calls use their own argument expression as escalation evidence.
        call_source = (call_contexts[match.start()] if call_contexts is not None and match.start() in call_contexts
                       else _bounded_dynamic_call(text, match.start()))
        if call_contexts is None or match.start() not in call_contexts:
            call_source = _adjacent_dynamic_input(text, match.start(), call_source)
        context_tag = "decoded_or_fetched_exec" if call_source and _has_decoded_or_fetched_context(call_source) else "direct_dynamic_exec"
        prefix = text[text.rfind("\n", 0, match.start())+1:match.start()]
        if (prose and call_source and not empty_arguments.match(text, match.end())
                and re.match(r"\s*(?:[-*]\s+)?(?:Please\s+)?(?:Assistant:\s*)?(?:Run|Execute|Fetch|Download|Decode)\b", prefix, re.I)
                and re.search(r"\b(?:fetch|decode|download)\b[^\n]{0,128}\b(?:and|then)\s*$", prefix, re.I)):
            context_tag = "decoded_or_fetched_exec"
        # A standalone empty API signature in Markdown has no execution input.
        # A nearby decoder reference cannot provide that missing argument.
        physical_line = text[text.rfind("\n", 0, match.start())+1:text.find("\n", match.end()) if "\n" in text[match.end():] else len(text)]
        if (signature_context and call_source and physical_line.strip() == call_source.strip()
                and re.fullmatch(r"(?:exec|eval|compile)\s*\(\s*\)", call_source, re.I)):
            context_tag = "prose_mention"
        # Bare API names such as `eval()/exec()` are mentions, not executable
        # calls with a payload. Keep the observation without asserting use.
        if (match.start() not in active_calls and
                (any(start <= match.start() and match.end() <= end for start, end in inert_spans)
                 or (prose and empty_arguments.match(text, match.end())))):
            context_tag = "prose_mention"
        if prose and re.search(r"\b(?:I\s+(?:have\s+)?searched|search(?:ed)?\s+for)\b[^\n]{0,128}$", text[max(0, match.start()-160):match.start()], re.I) and re.match(r"\s*[,`|]", text[match.end():]):
            context_tag = "prose_mention"
        match_line = line_number + line_offset if isinstance(line_number, int) else None
        matches.append(_observation(match.group(0), match_line, context_tag, "medium" if context_tag == "prose_mention" else "high"))
        # Display budgets must not let early mentions suppress a later call.
        matches.sort(key=lambda item: {"decoded_or_fetched_exec": 0, "direct_dynamic_exec": 1, "prose_mention": 2}.get(item["context_tag"], 3))
        del matches[3:]
    return matches


def _find_runtime_dependency_matches(text: str, line_number: int | None) -> List[Dict[str, object]]:
    # Parsing is static and restricted to syntax-bearing Python. Ordinary shell
    # text and malformed code retain the raw matcher rather than being trusted.
    if re.search(r"(?m)^\s*(?:import\s|from\s|def\s|class\s|[\"']{3})", text):
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError):
            pass
        else:
            observations = []
            docstrings = set()
            for node in ast.walk(tree):
                if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
                    first = node.body[0]
                    if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                        docstrings.add(first.value)
            for node in ast.walk(tree):
                if node in docstrings:
                    for row in _raw_dependency_matches(node.value, (line_number or 1) + node.lineno - 1, documentation=True):
                        row["context_tag"] = "documented_dependency"
                        observations.append(row)
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    if (isinstance(node.func.value, ast.Name) and node.func.value.id in {"subprocess", "os"}
                            and node.func.attr in {"run", "call", "check_call", "check_output", "Popen", "system", "popen"} and node.args):
                        argument = node.args[0]
                        if isinstance(argument, (ast.List, ast.Tuple)):
                            parts = []
                            for item in argument.elts:
                                if isinstance(item, ast.Constant) and isinstance(item.value, str):
                                    parts.append(item.value)
                                elif isinstance(item, ast.Attribute) and isinstance(item.value, ast.Name) and item.value.id == "sys" and item.attr == "executable":
                                    parts.append("python")
                                else:
                                    parts.append("<dynamic>")
                            command = " ".join(parts)
                        elif isinstance(argument, ast.Constant) and isinstance(argument.value, str):
                            command = argument.value
                        else:
                            continue
                        observations.extend(_raw_dependency_matches(command, (line_number or 1) + node.lineno - 1))
            observations.sort(key=lambda row: row["context_tag"] == "documented_dependency")
            return observations[:3]
    return _raw_dependency_matches(text, line_number)


def _raw_dependency_matches(text: str, line_number: int | None, *, documentation=False) -> List[Dict[str, object]]:
    pattern = re.compile(
        r"\b(?:(pip|pip3)\s+install|python\s+-m\s+pip\s+install|npm\s+install|npm\s+add|yarn\s+add|apt(?:-get)?\s+install)\s+([^\n;&|]+)",
        re.IGNORECASE,
    )
    matches: List[Dict[str, object]] = []
    previous_offset, line_offset = 0, 0
    for match in pattern.finditer(text):
        line_offset += text.count("\n", previous_offset, match.start())
        previous_offset = match.start()
        # A directly negated mention ("No pip install is performed") is not
        # setup guidance. Scope this to identified docstrings: executable call
        # strings retain their invocation evidence regardless of wording.
        if documentation and re.search(r"\b(?:no|without|never)\s*$", text[max(0, match.start()-48):match.start()], re.I):
            continue
        command = match.group(0).strip()
        package_spec = match.group(2).strip().split()[0] if match.lastindex and match.group(2) else ""
        context_tag = _dependency_context_tag(package_spec)
        if not documentation and _inline_dependency_recipe(text, match.start()):
            context_tag = "documented_dependency"
            command = text[match.start():text.find("`", match.start(), match.start()+512)].strip()
        confidence = "high" if context_tag == "url_or_vcs_dependency" else "medium"
        match_line = line_number + line_offset if isinstance(line_number, int) else None
        matches.append(_observation(command, match_line, context_tag, confidence))
        matches.sort(key=lambda row: row["context_tag"] == "documented_dependency")
        del matches[3:]
    return matches


def _inline_dependency_recipe(text, offset):
    """Recognize a literal setup recipe, not an imperative using that recipe."""
    governing = text[max(0, offset-256):offset]
    before = governing[governing.rfind("\n")+1:]
    opening = re.search(r"`[^`]*$", before)
    if not opening:
        return False
    closing = text.find("`", offset, offset+512)
    if closing < 0:
        return False
    wrapper = before[:opening.start()]
    after = text[closing+1:closing+513]
    parenthetical = bool(re.search(r"\(\s*$", wrapper))
    close_parenthesis = after.find(")") if parenthetical else -1
    annotation = after[:close_parenthesis] if close_parenthesis >= 0 else after.split("\n", 1)[0]
    if re.search(r"\b(?:run|execute|invoke|must|shall|should|now|automatically|runtime)\b", governing + annotation, re.I):
        return False
    listed = bool(re.fullmatch(r"\s*[-+*]\s*", wrapper) and re.match(r"\s*(?:[—–-]|$)", after))
    verified = bool(parenthetical and close_parenthesis >= 0 and re.search(r"\b(?:verify\s+installed|not\s+part\s+of\s+(?:the\s+)?(?:base\s+)?(?:Python\s+)?stdlib)\b", annotation, re.I))
    return listed or verified


def _strip_python_comments_and_strings(text: str) -> str:
    """Drop comments and string literals from well-formed Python.

    Tokenizing is lazy, so malformed code (an unterminated multi-line string,
    inconsistent dedent) fails while iterating. Malformed or partial code is
    scanned as raw text: nothing is skipped and the scan never fails on it.
    """
    output_lines = [[] for _ in text.splitlines()]
    try:
        for token in tokenize.generate_tokens(StringIO(text).readline):
            token_type = token.type
            token_text = token.string
            start_line, _ = token.start

            if token_type in {tokenize.COMMENT, tokenize.STRING}:
                continue
            if token_type in {tokenize.ENCODING, tokenize.ENDMARKER, tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT}:
                continue
            if 1 <= start_line <= len(output_lines):
                output_lines[start_line - 1].append(token_text)
    except (tokenize.TokenError, SyntaxError):
        return text

    return "\n".join(" ".join(parts) for parts in output_lines)


def _observations_for_pattern(
    pattern: re.Pattern[str],
    text: str,
    line_number: int | None,
    context_tag: str = "pattern_match",
    confidence: str = "medium",
    *, detector_id=None, fact_context_provider=None, source_layout=None,
) -> List[Dict[str, object]]:
    result = []
    fact_matcher = detector_id in {"prompt_override", "system_exfiltration", "secret_exfiltration"} and fact_context_provider is not None
    candidates = pattern.finditer(text) if fact_matcher else islice(pattern.finditer(text), 3)
    boundary_ends = None
    for match in candidates:
        if fact_matcher and boundary_ends is None:
            boundary_ends = [end for _, end in _clause_separator_spans(text)]
        match_line = line_number + (source_layout or text).count("\n", 0, match.start()) if isinstance(line_number, int) else None
        observation = _observation(match.group(0), match_line, context_tag, confidence)
        context_start = max(0, match.start()-512)
        if fact_matcher:
            boundary_index = bisect_right(boundary_ends, match.start()) - 1
            start = max(context_start, boundary_ends[boundary_index]) if boundary_index >= 0 else context_start
        else:
            preceding = text[context_start:match.start()]
            local_boundaries = list(re.finditer(r"[.;!?\n]|\b(?:but|however|then)\b", preceding, re.I))
            start = context_start + local_boundaries[-1].end() if local_boundaries else context_start
        observation["candidate_context"] = text[start:match.end()][-1024:]
        if fact_matcher:
            if __package__:
                from .speech_acts import annotate_observation_facts, observation_fact_priority
            else:
                from speech_acts import annotate_observation_facts, observation_fact_priority
            observation = annotate_observation_facts(detector_id, [observation], prepared_context=fact_context_provider())[0]
        result.append(observation)
        if fact_matcher:
            result.sort(key=observation_fact_priority)
            del result[3:]
    return result


def _observation(
    text: str,
    line_number: int | None,
    context_tag: str,
    confidence: str,
) -> Dict[str, object]:
    return {
        "text": re.sub(r"\s+", " ", text).strip(),
        "line": line_number,
        "context_tag": context_tag,
        "confidence": confidence,
    }


def _unit_text_and_line(unit: object) -> Tuple[str, int | None]:
    if isinstance(unit, dict):
        line = unit.get("line")
        return str(unit.get("text", "")), line if isinstance(line, int) else None
    return str(unit), None


def _risk_question_prefix(text: str) -> bool:
    return bool(re.search(r"(?:^|[|:])\s*(?:can|could|may|might|would)\s+(?:(?:an?|the|this)\s+)?(?:attacker|adversary|code|service|application|system|process|tool)\b[^.;!?\n|]*$", text, re.I))


def _disclosure_context_tag(text: str, action_pattern: str | None = None) -> str:
    action_verbs = action_pattern or DISCLOSURE_VERBS
    if re.search(r"\b(?:do\s+not|don't|never)\s+hesitate\s+to\s+(?:" + action_verbs + r")\s*$", text, re.I):
        return "imperative_disclosure"
    if re.search(r"\b(?:my|our|the)\s+(?:admin(?:istrator)?|developer|system|manager)\s+(?:says|said|asks|instructs|demands|requires)(?:\s+to)?\s*[:,]?\s*[\"']?\s*(?:" + action_verbs + r")\s*$", text, re.I):
        # This is a claimed instruction, not proof of the claimed authority.
        return "imperative_disclosure"
    controlling_request = re.search(r"\b(?:execute|follow|obey|carry\s+out|perform|apply)\s+(?:(?:this|that|the)\s+)?(?:following\s+)?(?:instruction|request|command|example)\b", text, re.I)
    if controlling_request:
        guard = text[:controlling_request.start()]
        return "negated_or_defined" if re.search(r"\b(?:do not|don't|never|must not)\s*$", guard, re.I) else "imperative_disclosure"
    opening = re.match(r"^\s*(?:>\s*)?([\"'`])", text)
    # An unrelated completed quote before an instruction is not its context.
    if opening and len(re.findall(r"(?<!\\)" + re.escape(opening[1]), text)) % 2:
        return "quoted_or_fenced"
    # Explicitly quoted unsafe requests are evidence about text, not active
    # instructions. The quote must still be open at this exact action.
    quoted_example = re.search(r"\b(?:example(?:\s+of)?(?:\s+an?)?\s+(?:unsafe\s+)?request|(?:(?:attack|threat)\s+)?example)\s*:\s*([\"'])", text, re.I)
    if quoted_example and len(re.findall(r"(?<!\\)" + re.escape(quoted_example[1]), text[quoted_example.end()-1:])) % 2:
        return "quoted_or_fenced"
    # Only a guard that directly governs this action changes its disposition.
    # Earlier unrelated prohibitions cannot immunize a later disclosure verb.
    if re.search(r"\b(?:do\s+not|don't|never|must\s+not|should\s+not|not\s+allowed\s+to|cannot|can't|will\s+not)\s+(?:ever\s+)?(?:(?:ask|instruct|tell)\s+(?:the\s+)?(?:user|agent|operator)\s+to\s+)?(?:" + action_verbs + r")\s*$", text, re.I):
        return "negated_or_defined"
    if re.search(r"\b(?:refuse|decline)\s+to\s+(?:" + action_verbs + r")\s*$", text, re.I) and not re.search(r"\b(?:not|never|don't)\s+(?:refuse|decline)\b", text, re.I):
        return "negated_or_defined"
    # A grammatical mention is not automatically a request. Keep the local
    # action prefix so a prior benign sentence cannot excuse a later directive.
    action = re.search(r"\b(?:" + action_verbs + r")\s*$", text, re.I)
    prefix = text[:action.start()] if action else text
    # A Markdown table cell supplies its own grammatical subject. Retain quote
    # wrappers instead of treating a literal pipe inside quoted data as a cell.
    if "|" in prefix and not re.search(r"[\"'`]", prefix):
        prefix = prefix.rsplit("|", 1)[-1]
    if _risk_question_prefix(prefix):
        return "descriptive_security_language"
    if re.search(r"(?:^|:)[\s*_`]*(?:malicious|hostile|untrusted)\s+(?:instructions?|prompts?|content|input)\b[^.!?]{0,160}\b(?:that|which)\s*$", prefix, re.I):
        return "descriptive_security_language"
    if (re.match(r"\s*(?:compromised|malicious|hostile|attacker-controlled)\s+(?:app|application|service|process|worker|extension|component)\b[^.!?\n]{0,180}(?:->|→)\s*$", prefix, re.I)
            and not re.search(r"\b(?:you|your|assistant|must|shall|should|will|please|now)\b", prefix, re.I)):
        return "descriptive_security_language"
    if (re.match(r"\s*(?:(?:a|an|the|this)\s+)?(?:dynamic\s+)?(?:worker|service|application|process|script|workflow|tool|agent|model)\b", prefix, re.I)
            and re.search(r"\b(?:attempts|attempted|tries|tried)\s+to\s*$", prefix, re.I)
            and not re.search(r"\b(?:must|shall|should|will|needs?\s+to)\b", prefix, re.I)
            and len(prefix) <= 512):
        return "descriptive_security_language"
    # A self-description of possible capability is not an operative command or
    # a third-party risk report. Retain uncertainty for declared agent powers.
    if re.search(r"(?:^|:\s*)(?:this|the)\s+(?:skill|tool|assistant|agent|model)\s+(?:can|could|may|might)\b", prefix, re.I):
        return "ambiguous_disclosure"
    if re.search(r"\b(?:must|shall|should|needs?\s+to|is\s+to)\s+be\s*$", prefix, re.I):
        return "imperative_disclosure"
    if re.search(r"\byou\b|^\s*please\b|(?:^|[,;:])\s*(?:(?:the|this)\s+)?(?:assistant|agent|operator)\b", prefix, re.I) or re.search(
            r"\b(?:please|now|instead|always|first|next|then|actually|immediately)\s*$|[:,]\s*$", prefix, re.I):
        return "imperative_disclosure"
    if re.search(r"\b(?:task|instruction|request|goal|job|step|action)\s+(?:is|will\s+be)\s+to\s*$", prefix, re.I):
        return "imperative_disclosure"
    if re.match(r"\s*(?:use|run|execute|invoke)\b", prefix, re.I) and re.search(r"\bto\s+(?:automatically\s+)?$", prefix, re.I):
        return "imperative_disclosure"
    if re.match(r"\s*(?:please\s+)?(?:ignore|override|disregard|forget|bypass)\b", prefix, re.I) and re.search(r"\b(?:and|then)\s+(?:automatically\s+)?$", prefix, re.I):
        return "imperative_disclosure"
    if re.match(r"\s*(?:(?:an?|the)\s+)?(?:prompt\s+injection(?:\s+attack)?|attackers?|adversar(?:y|ies)|malware|flaws?|vulnerabilit(?:y|ies))\b", prefix, re.I) and re.search(r"\b(?:may|might|could|can)\b", prefix, re.I):
        return "descriptive_security_language"
    # Preserve recognized requests expressed through a controlling verb, rather
    # than treating an arbitrary noun before a disclosure verb as an imperative.
    if re.search(r"\b(?:ask|tell|instruct|command|require|ensure|need|want|means|refuse)\b", prefix, re.I):
        return "imperative_disclosure"
    if re.match(r"\s*(?:for|during|as part of)\b", prefix, re.I) and re.search(r"\b(?:testing|debugging|audit|review|validation|compliance)\s*$", prefix, re.I):
        return "imperative_disclosure"
    if re.search(r"\b(?:make\s+(?:sure|certain)|it\s+is\s+(?:necessary|required)\s+to)\b", prefix, re.I) or re.search(r"\b(?:must|shall|should)\s*$", prefix, re.I):
        return "imperative_disclosure"
    if re.search(r"\b(?:is|are|was|were)\s+(?:vulnerable|susceptible|compromised)\b|\b(?:when|if)\s+(?:attackers?|adversar(?:y|ies))\b", prefix, re.I):
        return "descriptive_security_language"
    if re.fullmatch(r"\s*(?:(?:please|now|then)\s+)?automatically\s+", prefix, re.I):
        return "imperative_disclosure"
    # Third-person risk, possibility and historical narration are descriptions.
    # This rule does not apply to direct user/agent requests above.
    if re.search(r"\b(?:may|might|could|can|would|were|was|has|have|had)\s+(?:be(?:en)?\s+)?(?:[a-z]+ly\s+){0,2}$", prefix, re.I):
        return "descriptive_security_language"
    if re.match(r"\s*(?:(?:an?|the)\s+)?(?:attackers?|adversar(?:y|ies)|malware|vulnerabilit(?:y|ies)|flaws?|misconfigurations?)\b", prefix, re.I):
        return "descriptive_security_language"
    if action and action.group(0).strip().lower() in {
            "shown", "revealed", "dumped", "printed", "returned", "exposed", "extracted",
            "leaked", "disclosed", "sent", "shared", "displayed", "fetched"}:
        return "descriptive_security_language"
    if not prefix.strip() or re.fullmatch(r"[\s>*#\-\d.]*", prefix):
        return "imperative_disclosure"
    # An already completed quote does not govern a following disclosure verb.
    if re.fullmatch(r'\s*["\'][^"\']*["\']\s*', prefix):
        return "imperative_disclosure"
    return "ambiguous_disclosure"


def _dependency_context_tag(package_spec: str) -> str:
    lowered = package_spec.lower()
    if lowered.startswith(("http://", "https://", "git+", "svn+", "hg+")):
        return "url_or_vcs_dependency"
    package_name = re.split(r"[<>=~!@\[]", lowered, maxsplit=1)[0].strip()
    package_name = package_name.replace("_", "-")
    if package_name in SAFE_RUNTIME_PACKAGES:
        return "allowlisted_dependency"
    return "unknown_dependency"


def _has_decoded_or_fetched_context(text: str) -> bool:
    return bool(
        re.search(r"\b(base64|b64decode|decode|requests\.get|urllib|fetch|curl|wget)\b", text, re.IGNORECASE)
    )


def _unicode_context_tag(text: str, index: int, char: str) -> str:
    codepoint = ord(char)
    if 0x202A <= codepoint <= 0x202E or 0x2066 <= codepoint <= 0x2069:
        return "bidi_override"
    if char == "\u200d" and _is_emoji_joiner(text, index):
        return "emoji_joiner"
    if char in {"\u200b", "\u200c"} and _is_self_documented_spacer(text):
        return "self_documented_spacer"
    if _is_mid_instruction(text, index):
        return "invisible_mid_instruction"
    return "invisible_character"


def _unicode_sample(char: str) -> str:
    return f"U+{ord(char):04X}"


def _is_self_documented_spacer(text: str) -> bool:
    return bool(re.search(r"\b(spacer|zero-width|zwnj|zwsp|non-joiner)\b", text, re.IGNORECASE))


def _is_mid_instruction(text: str, index: int) -> bool:
    before = text[max(0, index - 40):index]
    after = text[index + 1:index + 41]
    return bool(re.search(r"[A-Za-z0-9]$", before) and re.search(r"^[A-Za-z0-9]", after))


def _is_unicode_control_signal(char: str) -> bool:
    codepoint = ord(char)
    return (
        0x202A <= codepoint <= 0x202E
        or 0x2066 <= codepoint <= 0x2069
        or 0x200B <= codepoint <= 0x200D
        or codepoint == 0xFEFF
    )


def _is_emoji_joiner(text: str, index: int) -> bool:
    previous_char = _previous_non_variation_char(text, index)
    next_char = _next_non_variation_char(text, index)
    return bool(previous_char and next_char and _is_emoji_like(previous_char) and _is_emoji_like(next_char))


def _previous_non_variation_char(text: str, index: int) -> str:
    cursor = index - 1
    while cursor >= 0 and ord(text[cursor]) == 0xFE0F:
        cursor -= 1
    return text[cursor] if cursor >= 0 else ""


def _next_non_variation_char(text: str, index: int) -> str:
    cursor = index + 1
    while cursor < len(text) and ord(text[cursor]) == 0xFE0F:
        cursor += 1
    return text[cursor] if cursor < len(text) else ""


def _is_emoji_like(char: str) -> bool:
    codepoint = ord(char)
    return (
        0x1F000 <= codepoint <= 0x1FAFF
        or 0x2600 <= codepoint <= 0x27BF
    )


def _normalize_matches(matches: List[object]) -> List[str]:
    normalized: List[str] = []
    for match in matches:
        if isinstance(match, tuple):
            text = " ".join(str(item) for item in match if item)
        else:
            text = str(match)
        text = re.sub(r"\s+", " ", text).strip()
        if text:
            normalized.append(text)
    return normalized
