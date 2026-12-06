"""Tests for SCA import-graph parsing and reachability scoring."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

from siorf.sca.import_graph import (
    ImportGraph,
    build_import_graph_from_directory,
    build_import_graph_from_zip,
    parse_js_imports,
    parse_python_imports,
)
from siorf.sca.reachability import (
    package_to_import_candidates,
    score_package_reachability,
)


def test_parse_python_imports_ast():
    source = """
import requests
from flask import Flask
from .local import helper
import urllib3.util
"""
    imports = parse_python_imports(source)
    assert "requests" in imports
    assert "flask" in imports
    assert "urllib3" in imports
    assert "local" not in imports  # relative import skipped


def test_parse_js_imports_and_requires():
    source = """
import lodash from 'lodash';
import { foo } from '@scope/pkg';
const x = require('express');
export { bar } from 'react';
import('left-pad');
import('./relative-mod');
"""
    imports = parse_js_imports(source)
    assert "lodash" in imports
    assert "@scope/pkg" in imports
    assert "express" in imports
    assert "react" in imports
    assert "left-pad" in imports
    assert "relative-mod" not in imports  # relative path skipped


def test_build_import_graph_from_zip(tmp_path: Path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("app/main.py", "import requests\nfrom PIL import Image\n")
        zf.writestr("web/index.ts", "import express from 'express';\n")
        zf.writestr("requirements.txt", "requests==2.0.0\n")
        zf.writestr("node_modules/lodash/index.js", "module.exports = {};\n")
    graph = build_import_graph_from_zip(buf.getvalue())
    assert graph.built
    assert "requests" in graph.imports
    assert "PIL" in graph.imports
    assert "express" in graph.imports
    # vendor paths under node_modules are skipped
    assert "lodash" not in graph.imports
    assert graph.files_scanned == 2


def test_build_import_graph_from_directory(tmp_path: Path):
    (tmp_path / "svc").mkdir()
    (tmp_path / "svc" / "app.py").write_text("import django\n", encoding="utf-8")
    (tmp_path / "ui").mkdir()
    (tmp_path / "ui" / "app.jsx").write_text("import React from 'react';\n", encoding="utf-8")
    graph = build_import_graph_from_directory(tmp_path)
    assert graph.built
    assert "django" in graph.imports
    assert "react" in graph.imports


def test_package_to_import_candidates_pypi_aliases():
    candidates = package_to_import_candidates("Pillow", "PyPI")
    assert "PIL" in candidates
    assert "pillow" in candidates


def test_score_reachable_when_imported():
    graph = ImportGraph(imports={"requests", "flask"}, files_scanned=2)
    result = score_package_reachability("requests", "PyPI", graph)
    assert result["supported"] is True
    assert result["status"] == "reachable"
    assert "requests" in result["matched_imports"]


def test_score_not_imported_when_graph_built():
    graph = ImportGraph(imports={"flask"}, files_scanned=1)
    result = score_package_reachability("requests", "PyPI", graph)
    assert result["supported"] is True
    assert result["status"] == "not_imported"


def test_score_unknown_when_graph_missing():
    result = score_package_reachability("requests", "PyPI", None)
    assert result["supported"] is False
    assert result["status"] == "unknown"


def test_score_npm_scoped_package():
    graph = ImportGraph(imports={"@scope/pkg"}, files_scanned=1)
    result = score_package_reachability("@scope/pkg", "npm", graph)
    assert result["status"] == "reachable"
