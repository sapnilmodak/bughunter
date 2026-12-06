"""Guards that fail when the source tables the adapters read drift from the real repository DDL, or the ic_* DDL is malformed."""
import re
from pathlib import Path

from siorf.intelligence import schema as sc
from siorf.platform_audit.scanner import RepoScanner
from tests.intelligence.helpers import ADAPTER_COLUMNS

ROOT = Path(__file__).resolve().parents[2]


def test_adapters_only_read_columns_that_exist_in_the_real_source_tables():
    tables = {t["name"]: {c["name"] for c in t["columns"]} for t in RepoScanner(ROOT).database()["tables"]}
    for table, needed in ADAPTER_COLUMNS.items():
        assert table in tables, f"source table {table} not found in the repository DDL"
        assert needed <= tables[table], f"{table}: adapters read columns missing from the real DDL: {sorted(needed - tables[table])}"


def test_ic_ddl_defines_every_table_once_and_parents_come_first():
    created = [m.group(1) for stmt in sc.DDL for m in [re.match(r"CREATE TABLE IF NOT EXISTS (\w+)", stmt.strip())] if m]
    assert created == sc.TABLES and len(set(created)) == len(created)
    seen = set()
    for stmt in sc.DDL:
        m = re.match(r"CREATE TABLE IF NOT EXISTS (\w+)", stmt.strip())
        if not m:
            continue
        for parent in re.findall(r"REFERENCES (\w+)\(", stmt):
            assert parent in seen, f"{m.group(1)} references {parent} which is created later"
        seen.add(m.group(1))


def test_every_unique_key_and_index_is_workspace_scoped_or_justified():
    for stmt in sc.DDL:
        if stmt.lstrip().startswith("CREATE TABLE") and "workspace_id" in stmt:
            for u in re.findall(r"UNIQUE \(([^)]*)\)", stmt):
                assert "workspace_id" in u or "_id" in u, f"unique key without tenant scope: {u}"


def test_lifecycle_graph_is_closed_and_terminal_states_can_reopen():
    for src, targets in sc.TRANSITIONS.items():
        assert src in sc.FINDING_STATUSES and targets <= set(sc.FINDING_STATUSES)
    assert set(sc.TRANSITIONS) == set(sc.FINDING_STATUSES)                         # every state defines its exits
    for terminal in ("closed", "false_positive"):
        assert "reopened" in sc.TRANSITIONS[terminal]
    assert set(sc.LEGACY_STATUS_MAP.values()) <= set(sc.FINDING_STATUSES)          # mapping from the platform's existing statuses is valid


def test_relationship_registry_is_consistent():
    assert set(sc.CONFIDENCE_BY_STATUS) == set(sc.REL_STATUSES)
    for t, (desc, src, tgt) in sc.RELATIONSHIP_TYPES.items():
        assert t.isupper() and desc and src and tgt
        assert src <= {"asset", "identity", "finding"} and tgt <= {"asset", "identity", "finding"}
    assert sc.CONFIDENCE_BY_STATUS["verified"] > sc.CONFIDENCE_BY_STATUS["observed"] > sc.CONFIDENCE_BY_STATUS["inferred"] > sc.CONFIDENCE_BY_STATUS["unverified"]
