"""
AST-based honesty detectors (Python only).

Works on the real syntax tree, so it can tell an abstract method from an
unfinished one, and a validator that always passes from one that delegates
to a helper. Each finding declares its own `evidence_strength`:

* proof  - a function whose name promises a check (validate_/verify_/
           check_/is_valid/authenticate/authorize) but whose entire body is
           a constant `return True` - it cannot reject anything.
* strong - a concrete (non-abstract) function that only raises
           NotImplementedError or only `pass`es, or a crypto-named function
           with no calls at all in its body.
* weak   - unused parameters (very common in callbacks/overrides; never shown).
"""

from __future__ import annotations

import ast
import re
from typing import List, Optional, Set

from siorf.code_audit.models import CodeAuditFinding
from siorf.code_audit.tree_walker import ExtractedFile
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_CRYPTO_TOKENS = {"encrypt", "decrypt", "hash", "sign", "hmac"}
_VALIDATION_PREFIXES = ("validate", "verify", "check", "is_valid", "authenticate", "authorize", "is_authorized", "has_permission")

# Decorators that legitimately mark a body as an interface/declaration.
_DECLARATION_DECORATORS = {
    "abstractmethod", "abstractproperty", "abstractclassmethod", "abstractstaticmethod",
    "overload", "property", "setter", "getter", "deleter", "cached_property",
}
# Base classes whose methods are interface declarations.
_INTERFACE_BASES = {"Protocol", "ABC", "ABCMeta", "TypedDict", "NamedTuple"}

_CAMEL_SPLIT_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def name_tokens(name: str) -> List[str]:
    """`verifySignature` / `verify_signature` -> ['verify', 'signature']."""
    parts: List[str] = []
    for chunk in name.split("_"):
        if chunk:
            parts.extend(p.lower() for p in _CAMEL_SPLIT_RE.split(chunk) if p)
    return parts


def _decorator_names(node: ast.AST) -> Set[str]:
    names: Set[str] = set()
    for dec in getattr(node, "decorator_list", []) or []:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if isinstance(target, ast.Name):
            names.add(target.id)
        elif isinstance(target, ast.Attribute):
            names.add(target.attr)
    return names


def _base_names(cls: ast.ClassDef) -> Set[str]:
    names: Set[str] = set()
    for base in cls.bases:
        target = base.value if isinstance(base, ast.Subscript) else base
        if isinstance(target, ast.Name):
            names.add(target.id)
        elif isinstance(target, ast.Attribute):
            names.add(target.attr)
    for kw in cls.keywords:
        if kw.arg == "metaclass":
            target = kw.value
            if isinstance(target, ast.Name):
                names.add(target.id)
            elif isinstance(target, ast.Attribute):
                names.add(target.attr)
    return names


def _strip_docstring(body: List[ast.stmt]) -> List[ast.stmt]:
    if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant) \
            and isinstance(body[0].value.value, str):
        return body[1:]
    return body


def _contains_call(node: ast.AST) -> bool:
    return any(isinstance(sub, ast.Call) for sub in ast.walk(node))


class ASTHonestyScanner:
    """Runs all AST-based honesty-audit detectors over one Python file."""

    def __init__(self) -> None:
        self.logger = Logger.get_logger(__name__)

    def scan_file(self, file: ExtractedFile) -> List[CodeAuditFinding]:
        try:
            tree = ast.parse(file.content, filename=file.path)
        except SyntaxError as exc:
            self.logger.debug("AST parse failed for %s: %s", file.path, exc)
            return []
        except Exception as exc:  # noqa: BLE001
            self.logger.debug("AST scan failed for %s: %s", file.path, exc)
            return []

        findings: List[CodeAuditFinding] = []
        self._visit(file, tree, enclosing_class=None, findings=findings)
        return findings

    def _visit(self, file: ExtractedFile, node: ast.AST, enclosing_class: Optional[ast.ClassDef],
               findings: List[CodeAuditFinding]) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                self._visit(file, child, enclosing_class=child, findings=findings)
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                findings.extend(self._check_function(file, child, enclosing_class))
                # Nested functions are not methods of the enclosing class.
                self._visit(file, child, enclosing_class=None, findings=findings)
            else:
                self._visit(file, child, enclosing_class=enclosing_class, findings=findings)

    def _is_declaration(self, node: ast.AST, enclosing_class: Optional[ast.ClassDef]) -> bool:
        if _decorator_names(node) & _DECLARATION_DECORATORS:
            return True
        name = getattr(node, "name", "")
        if name.startswith("__") and name.endswith("__"):
            return True
        if enclosing_class is not None and _base_names(enclosing_class) & _INTERFACE_BASES:
            return True
        return False

    def _check_function(self, file: ExtractedFile, node: "ast.FunctionDef | ast.AsyncFunctionDef",
                        enclosing_class: Optional[ast.ClassDef]) -> List[CodeAuditFinding]:
        if self._is_declaration(node, enclosing_class):
            return []
        out: List[CodeAuditFinding] = []
        body = _strip_docstring(node.body)
        tokens = name_tokens(node.name)
        lower = node.name.lower()
        is_validator = lower.startswith(_VALIDATION_PREFIXES) and not lower.startswith(("checkout", "checkpoint"))

        # 1. Validator that can never reject.
        if is_validator and len(body) == 1 and isinstance(body[0], ast.Return) \
                and isinstance(body[0].value, ast.Constant) and body[0].value.value is True:
            out.append(self._finding(
                file, node, category="possible_fabricated_verdict", rule_id="always_true_validator",
                severity="high", strength="proof",
                description=(
                    f"'{node.name}' is named as a check but its whole body is `return True`, "
                    "so it accepts every input."
                ),
                evidence={"function": node.name, "body": "return True",
                          "class": enclosing_class.name if enclosing_class is not None else ""},
            ))
            return out

        # 2. Concrete function that is only a stub.
        if len(body) == 1:
            stmt = body[0]
            reason = None
            if isinstance(stmt, ast.Pass) or (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)
                                              and stmt.value.value is Ellipsis):
                reason = "body is only 'pass' / '...'"
            elif isinstance(stmt, ast.Raise):
                exc = stmt.exc
                exc_name = exc.func.id if isinstance(exc, ast.Call) and isinstance(exc.func, ast.Name) else (
                    exc.id if isinstance(exc, ast.Name) else None)
                if exc_name == "NotImplementedError":
                    reason = "body only raises NotImplementedError"
            if reason:
                # A `pass` body is a real gap only when the name promises behaviour.
                promises = is_validator or bool(tokens and tokens[0] in _CRYPTO_TOKENS) or "NotImplementedError" in reason
                out.append(self._finding(
                    file, node, category="possible_stub", rule_id="ast_stub_function",
                    severity="medium", strength="strong" if promises else "weak",
                    description=f"Concrete function '{node.name}' is unimplemented ({reason}).",
                    evidence={"function": node.name, "detection_reason": reason},
                ))
                return out

        # 3. Crypto-named function that performs no calls at all.
        # Only when the crypto word is the leading verb (`hash_password`,
        # `encrypt`), not a noun (`get_hash`, `file_hash`).
        crypto_token = tokens[0] if tokens and tokens[0] in _CRYPTO_TOKENS else None
        if crypto_token and body and not any(_contains_call(stmt) for stmt in body):
            out.append(self._finding(
                file, node, category="possible_fabricated_verdict", rule_id="crypto_name_without_crypto",
                severity="high", strength="strong",
                description=(
                    f"'{node.name}' is named for '{crypto_token}' but its body makes no function calls, "
                    "so it cannot be using a cryptographic library."
                ),
                evidence={"function": node.name, "implied_behavior": crypto_token},
            ))

        # 4. Unused parameters - informational only.
        out.extend(self._check_unused_parameters(file, node))
        return out

    def _check_unused_parameters(self, file: ExtractedFile, node: "ast.FunctionDef | ast.AsyncFunctionDef") -> List[CodeAuditFinding]:
        args = node.args
        all_args = list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs)
        defaults = [None] * (len(args.posonlyargs) + len(args.args) - len(args.defaults)) + list(args.defaults) \
            + list(args.kw_defaults)
        params: Set[str] = set()
        for arg, default in zip(all_args, defaults):
            if arg.arg in ("self", "cls") or arg.arg.startswith("_"):
                continue
            # FastAPI-style dependency parameters exist for their side effect (auth, DB session).
            if isinstance(default, ast.Call):
                fn = default.func
                fname = fn.id if isinstance(fn, ast.Name) else (fn.attr if isinstance(fn, ast.Attribute) else "")
                if fname in {"Depends", "Security", "Header", "Cookie", "Query", "Path", "Body", "File", "Form"}:
                    continue
            params.add(arg.arg)
        if not params:
            return []
        used = {sub.id for sub in ast.walk(node) if isinstance(sub, ast.Name)}
        unused = sorted(params - used)
        if not unused:
            return []
        return [self._finding(
            file, node, category="possible_stub", rule_id="unused_parameter", severity="info", strength="weak",
            description=f"'{node.name}' never reads parameter(s): {', '.join(unused)}",
            evidence={"function": node.name, "unused_parameters": unused},
        )]

    def _finding(self, file: ExtractedFile, node: ast.AST, *, category: str, rule_id: str, severity: str,
                 strength: str, description: str, evidence: dict) -> CodeAuditFinding:
        return CodeAuditFinding(
            category=category, rule_id=rule_id, file=file.path, line=getattr(node, "lineno", 0),
            severity=severity, description=description,
            snippet=f"def {getattr(node, 'name', '?')}(...): ...",
            evidence=evidence, detection_method="ast", evidence_strength=strength,
        )
