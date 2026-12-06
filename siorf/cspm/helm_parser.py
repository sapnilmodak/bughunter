"""
Helm Chart Parser - v1 scope is deliberately limited, documented here and
surfaced to the user via CSPMResult.templates_best_effort /
files_skipped rather than silently under-reporting:

1. values.yaml / values.schema.json are parsed exactly (plain YAML/JSON,
   never templated - these are Helm's *inputs*).
2. templates/*.yaml files are Go-templated (`{{ .Values.x }}`, `{{ include
   ... }}`, `{{ if ... }}`) which is not valid YAML. Actually rendering a
   chart requires either the `helm` binary (subprocess - not done here) or
   a full Go-template interpreter (not implemented). Instead:
   - Bare scalar interpolations on a single line (e.g. `image: {{ .Values.
     image.repository }}`) are replaced with a YAML-safe placeholder string
     so the surrounding document structure still parses.
   - Any line containing control-flow tokens (`{{ if`, `{{- if`, `{{ range`,
     `{{ with`, `{{ define`, `{{ template`, `{{ end`, `{{ else`) causes the
     WHOLE FILE to be skipped rather than guessed at - a regex strip cannot
     safely approximate branching, since it changes document *structure*,
     not just scalar values, and pretending otherwise risks a
     structurally-wrong document silently passing as "clean".
"""

import re
from typing import Any, Dict, List, Tuple

import yaml

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_CONTROL_FLOW_RE = re.compile(
    r"\{\{-?\s*(?:if|range|with|define|template|end|else)\b"
)
_BARE_INTERPOLATION_RE = re.compile(r"\{\{-?\s*[^{}]*?-?\}\}")
# Matches a "key: <value containing one or more {{ }}>" line so the ENTIRE
# value can be replaced as one placeholder scalar, not each interpolation
# span individually - a line with multiple interpolations (e.g.
# `image: {{ .Values.repo }}:{{ .Values.tag }}`, extremely common for
# Helm image refs) would otherwise become
# `image: "__TEMPLATE_VALUE__":"__TEMPLATE_VALUE__"` after a naive
# per-span substitution, which is invalid YAML (an unquoted colon
# followed by another scalar in a mapping value).
_KEY_WITH_INTERPOLATED_VALUE_RE = re.compile(
    r'^(\s*(?:-\s+)?[A-Za-z0-9_.\-"\']+\s*:\s*).*\{\{.*$'
)


def parse_values_file(content: str, filename: str) -> Tuple[Dict[str, Any], bool]:
    try:
        data = list(yaml.safe_load_all(content))
    except yaml.YAMLError as exc:
        logger.warning("Failed to parse Helm values file %s: %s", filename, exc)
        return {}, False
    merged: Dict[str, Any] = {}
    for doc in data:
        if isinstance(doc, dict):
            merged.update(doc)
    return merged, True


def _neutralize_line(line: str) -> str:
    """
    Replace an entire templated value with one placeholder scalar, rather
    than substituting each `{{ ... }}` span independently - a line with
    multiple interpolations (e.g. `image: {{ .Values.repo }}:{{ .Values.tag }}`,
    the pattern Helm's own `helm create` scaffold generates for image refs)
    would otherwise become `image: "X":"Y"`, which is invalid YAML (an
    unquoted colon followed by another scalar in a mapping value).
    """
    m = _KEY_WITH_INTERPOLATED_VALUE_RE.match(line)
    if m:
        return f'{m.group(1)}"__TEMPLATE_VALUE__"'
    # Not a "key: value-with-templating" line (e.g. templating inside a
    # list item, or a value that's part of a larger non-mapping context) -
    # fall back to per-span substitution, which is correct as long as
    # there's at most one interpolation contributing to the line's value.
    return _BARE_INTERPOLATION_RE.sub('"__TEMPLATE_VALUE__"', line)


def try_parse_template_best_effort(content: str, filename: str) -> Tuple[List[Dict[str, Any]], bool]:
    """
    Returns (parsed_documents, was_best_effort). was_best_effort=False means
    the file was skipped entirely (contains control-flow templating this
    parser will not attempt to approximate).
    """
    if _CONTROL_FLOW_RE.search(content):
        return [], False

    neutralized = "\n".join(_neutralize_line(line) for line in content.splitlines())
    try:
        docs = [d for d in yaml.safe_load_all(neutralized) if d]
    except yaml.YAMLError as exc:
        logger.debug("Best-effort Helm template parse failed for %s: %s", filename, exc)
        return [], False
    return docs, True
