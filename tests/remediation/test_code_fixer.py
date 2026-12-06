"""
Tests for siorf.remediation.code_fixer.CodeFixer - pure prompt-building/
response-parsing/plausibility-check logic, plus generate_fix()'s gating
(disabled by default) with the HTTP call mocked.
"""
import json
from unittest.mock import AsyncMock, patch

import pytest

from siorf.remediation.code_fixer import CodeFixer, CodeFixResult


def test_disabled_by_default():
    fixer = CodeFixer()
    assert fixer.enabled is False


@pytest.mark.asyncio
async def test_generate_fix_returns_none_when_disabled():
    fixer = CodeFixer(config={"auto_remediation": {"enabled": False}})

    result = await fixer.generate_fix({"vulnerability": "SQLi"}, "SELECT * FROM x")

    assert result is None


@pytest.mark.asyncio
async def test_generate_fix_skips_oversized_files():
    fixer = CodeFixer(config={"auto_remediation": {"enabled": True}})
    huge_content = "x" * 100_000

    with patch.object(fixer, "_call_ollama") as mock_call:
        result = await fixer.generate_fix({"vulnerability": "SQLi"}, huge_content)

    assert result is None
    mock_call.assert_not_called()


@pytest.mark.asyncio
async def test_generate_fix_parses_valid_llm_response():
    fixer = CodeFixer(config={"auto_remediation": {"enabled": True, "backend": "ollama"}})
    raw = json.dumps({
        "fixed_code": "def query(id):\n    return db.execute('SELECT * FROM t WHERE id = ?', (id,))\n",
        "explanation": "Switched to a parameterized query to prevent SQL injection.",
    })

    with patch.object(fixer, "_call_ollama", new=AsyncMock(return_value=raw)):
        result = await fixer.generate_fix(
            {"vulnerability": "SQLi", "line": 2},
            "def query(id):\n    return db.execute(f'SELECT * FROM t WHERE id = {id}')\n",
        )

    assert isinstance(result, CodeFixResult)
    assert "parameterized" in result.explanation
    assert "?" in result.fixed_code


@pytest.mark.asyncio
async def test_generate_fix_returns_none_on_malformed_response():
    fixer = CodeFixer(config={"auto_remediation": {"enabled": True}})

    with patch.object(fixer, "_call_ollama", new=AsyncMock(return_value="not json at all")):
        result = await fixer.generate_fix({"vulnerability": "SQLi"}, "some code\n")

    assert result is None


@pytest.mark.asyncio
async def test_generate_fix_discards_implausibly_different_length_response():
    fixer = CodeFixer(config={"auto_remediation": {"enabled": True}})
    original = "\n".join(f"line {i}" for i in range(100))
    raw = json.dumps({"fixed_code": "one line only", "explanation": "..."})

    with patch.object(fixer, "_call_ollama", new=AsyncMock(return_value=raw)):
        result = await fixer.generate_fix({"vulnerability": "SQLi"}, original)

    assert result is None


@pytest.mark.asyncio
async def test_generate_fix_returns_none_when_backend_raises():
    fixer = CodeFixer(config={"auto_remediation": {"enabled": True}})

    with patch.object(fixer, "_call_ollama", new=AsyncMock(side_effect=ConnectionError("unreachable"))):
        result = await fixer.generate_fix({"vulnerability": "SQLi"}, "code\n")

    assert result is None


def test_build_prompt_includes_finding_details_and_file_content():
    fixer = CodeFixer()
    prompt = fixer._build_prompt(
        {"vulnerability": "SQLi", "cwe": "CWE-89", "line": 5, "snippet": "f'...{x}'"},
        "full file content here",
    )

    assert "SQLi" in prompt
    assert "CWE-89" in prompt
    assert "full file content here" in prompt


@pytest.mark.parametrize("original_lines,fixed_lines,expected", [
    (10, 10, True),
    (10, 15, True),
    (10, 20, True),
    (10, 21, False),
    (10, 4, False),
    (10, 0, False),
])
def test_is_plausible_fix_length_ratio_bounds(original_lines, fixed_lines, expected):
    fixer = CodeFixer()
    original = "\n".join(str(i) for i in range(original_lines)) or "x"
    fixed = "\n".join(str(i) for i in range(fixed_lines))

    assert fixer._is_plausible_fix(original, fixed) is expected
