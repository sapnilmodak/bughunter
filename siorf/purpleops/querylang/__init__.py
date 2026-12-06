"""Pure-Python SIEM detection query validators: SPL, KQL, ES|QL and EQL.

Every validator here does SYNTAX and FIELD-COMPATIBILITY checking only. None of them execute a query against a live backend: the only query execution this platform performs is through
`siorf.purpleops.connectors.adapters` (OpenSearch `query_string`, and Elasticsearch's additional ES|QL/EQL execution), and only against a connector actually configured for one of those two
products. A result from this package saying a query "is valid" or "is compatible with declared fields" means it parsed and (if a schema was given) referenced only known fields -- never that
it ran, and never that it would run against any particular vendor's real data. Nothing in this package makes a network call."""
from __future__ import annotations

from typing import Any, Dict, Optional

from . import esql, eql, kql, spl

LANGUAGES = {"spl": spl.validate, "kql": kql.validate, "esql": esql.validate, "eql": eql.validate}


def validate(language: str, query: str, schema: Optional[Any] = None) -> Dict[str, Any]:
    """Dispatch to the validator for `language` (one of "spl", "kql", "esql", "eql"). See the module docstring: this never executes `query`."""
    if language not in LANGUAGES:
        raise ValueError(f"unknown query language '{language}'; expected one of {sorted(LANGUAGES)}")
    return LANGUAGES[language](query, schema)
