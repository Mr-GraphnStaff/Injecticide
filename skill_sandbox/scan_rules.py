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
    "secret_exfiltration", "sensitive_topic", "dynamic_exec", "runtime_dependency_install"}

def rule_may_match(rule, unit):
    """A negative result is exact: generic detectors require a positive regex match."""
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
        return [{"text": "", "runtime_dependency_source": True,
                 "runtime_dependency_units": _markdown_runtime_units(text)}] + units
    if lower_path.endswith((".py", ".pyw")):
        stripped = _strip_python_comments_and_strings(text)
        return [{"text": "", "source_text": text, "line": 1, "runtime_dependency_source": True}] + [
            {"text": line.strip(), "line": index}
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
            blocks.append({"source_text": source, "line": first_line+first-1})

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


def _find_dynamic_exec_matches(text: str, line_number: int | None, *, prose=False) -> List[Dict[str, object]]:
    matches: List[Dict[str, object]] = []
    execution_context = "decoded_or_fetched_exec" if _has_decoded_or_fetched_context(text) else "direct_dynamic_exec"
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
        if cursor >= 0 and text[cursor] == ".":
            continue
        context_tag = execution_context
        # Bare API names such as `eval()/exec()` are mentions, not executable
        # calls with a payload. Keep the observation without asserting use.
        if prose and empty_arguments.match(text, match.end()):
            context_tag = "prose_mention"
        match_line = line_number + line_offset if isinstance(line_number, int) else None
        matches.append(_observation(match.group(0), match_line, context_tag, "high"))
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
