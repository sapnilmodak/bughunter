"""
JavaScript and TypeScript: tree-sitter syntax tree -> ``ir``, and what Node,
Express/Koa/Nest, common database and HTTP libraries and the browser DOM do with
data.
"""

from __future__ import annotations

import posixpath
import re
from pathlib import PurePosixPath
from typing import Any, List, Optional

from siorf.sast.flow.interp import MAX_ITEMS, MAX_STRING, Library
from siorf.sast.flow.ir import Class, Function, Module, Node, Param
from siorf.sast.pytaint.values import Value, join_taint

LANGUAGE = "JavaScript"
SUFFIXES = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")

# ---------------------------------------------------------------------- frontend

_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "'": "'", "\\": "\\", "`": "`", "0": "\0"}
_FUNCTIONS = ("arrow_function", "function_expression", "function", "generator_function")
_TYPE_ONLY = ("interface_declaration", "type_alias_declaration", "ambient_declaration", "comment")


class _Lower:
    def __init__(self, module: Module):
        self.module = module

    @staticmethod
    def text(node) -> str:
        return node.text.decode("utf-8", "replace") if node is not None else ""

    @staticmethod
    def named(node) -> list:
        return [c for c in node.named_children if c.type != "comment"] if node is not None else []

    def program(self, root) -> None:
        self.module.body = self.statements(self.named(root))

    def statements(self, nodes) -> List[Node]:
        out: List[Node] = []
        hoisted: List[Node] = []
        for child in nodes:
            for statement in self.statement(child):
                (hoisted if statement.kind == "funcdef" else out).append(statement)
        return hoisted + out

    def block(self, node) -> List[Node]:
        if node is None:
            return []
        if node.type == "statement_block":
            return self.statements(self.named(node))
        return self.statement(node)

    # -------------------------------------------------------------- functions

    def params(self, node) -> List[Param]:
        single = node.child_by_field_name("parameter")
        if single is not None:
            return [Param(self.text(single))]
        out = []
        for index, item in enumerate(self.named(node.child_by_field_name("parameters"))):
            annotations = {}
            for child in item.children:
                if child.type == "decorator":
                    annotations[self.text(child)[1:].split("(")[0]] = self.text(child)
            pattern = item.child_by_field_name("pattern") or item
            if pattern.type == "assignment_pattern":
                pattern = pattern.child_by_field_name("left")
            variadic = pattern.type == "rest_pattern"
            if variadic:
                pattern = self.named(pattern)[0]
            if pattern.type == "identifier":
                out.append(Param(self.text(pattern), annotations=annotations, variadic=variadic))
            else:
                out.append(Param(f"<{index}>", annotations=annotations, pattern=self.pattern(pattern)))
        return out

    def function(self, node, name: Optional[str] = None, owner: Optional[Class] = None,
                 entry: bool = False) -> Function:
        body = node.child_by_field_name("body")
        line = node.start_point[0] + 1
        if body is None:
            statements: List[Node] = []
        elif body.type == "statement_block":
            statements = self.block(body)
        else:
            statements = [Node("return", body.start_point[0] + 1, value=self.expression(body))]
        name = name or self.text(node.child_by_field_name("name")) or "function"
        function = Function(name, self.params(node), statements, line, self.module, owner)
        if entry:
            self.module.functions.append(function)
        return function

    def class_(self, node) -> Class:
        name = self.text(node.child_by_field_name("name")) or f"class${node.start_point[0] + 1}"
        cls = Class(name, self.module, node.start_point[0] + 1)
        self.module.classes.append(cls)
        for member in self.named(node.child_by_field_name("body")):
            if member.type == "method_definition":
                method = self.text(member.child_by_field_name("name"))
                method = "<init>" if method == "constructor" else method
                function = self.function(member, method, cls, entry=True)
                cls.methods.setdefault(method, []).append(function)
            elif member.type in ("field_definition", "public_field_definition"):
                key = member.child_by_field_name("property") or member.child_by_field_name("name")
                value = member.child_by_field_name("value")
                cls.fields.append(Node("var", member.start_point[0] + 1, name=self.text(key),
                                       value=self.expression(value) if value is not None else None))
        return cls

    # -------------------------------------------------------------- statements

    def declare(self, node) -> List[Node]:
        out = []
        for declarator in self.named(node):
            if declarator.type != "variable_declarator":
                continue
            line = declarator.start_point[0] + 1
            name = declarator.child_by_field_name("name")
            value = declarator.child_by_field_name("value")
            lowered = self.expression(value) if value is not None else None
            if name.type == "identifier":
                out.append(Node("var", line, name=self.text(name), value=lowered))
            else:
                out.append(Node("destructure", line, target=self.pattern(name),
                                value=lowered or Node("lit", line)))
        return out

    def pattern(self, node) -> Node:
        line = node.start_point[0] + 1
        if node.type == "object_pattern":
            pairs = []
            for item in self.named(node):
                if item.type == "shorthand_property_identifier_pattern":
                    pairs.append((self.text(item), Node("name", line, id=self.text(item))))
                elif item.type == "pair_pattern":
                    pairs.append((self.text(item.child_by_field_name("key")).strip("'\""),
                                  self.pattern(item.child_by_field_name("value"))))
                elif item.type == "object_assignment_pattern":
                    left = item.child_by_field_name("left")
                    pairs.append((self.text(left), Node("name", line, id=self.text(left))))
                elif item.type == "rest_pattern":
                    pairs.append((None, self.pattern(self.named(item)[0])))
            return Node("mapping", line, pairs=pairs)
        if node.type == "array_pattern":
            return Node("seq", line, items=[self.pattern(c) for c in self.named(node)])
        if node.type == "assignment_pattern":
            return self.pattern(node.child_by_field_name("left"))
        return self.expression(node)

    def export(self, node, line: int, name: str, value: Node) -> Node:
        target = Node("field", line, obj=Node("name", line, id="exports"), name=name)
        return Node("expr", line, value=Node("assign", line, target=target, value=value, op="="))

    def statement(self, node) -> List[Node]:
        kind, line = node.type, node.start_point[0] + 1
        field = node.child_by_field_name
        if kind in _TYPE_ONLY:
            return []
        if kind in ("lexical_declaration", "variable_declaration"):
            return self.declare(node)
        if kind == "expression_statement":
            return [Node("expr", line, value=self.expression(self.named(node)[0]))]
        if kind in ("function_declaration", "generator_function_declaration"):
            return [Node("funcdef", line, function=self.function(node, entry=True))]
        if kind in ("class_declaration", "abstract_class_declaration"):
            self.class_(node)
            return []
        if kind == "import_statement":
            return self.import_(node)
        if kind == "export_statement":
            declaration = field("declaration")
            default = any(c.type == "default" for c in node.children)
            if declaration is not None:
                out = self.statement(declaration)
                for item in list(out):
                    name = item.name if item.kind == "var" else \
                        item.function.name if item.kind == "funcdef" else None
                    if name:
                        out.append(self.export(node, line, "default" if default else name,
                                               Node("name", line, id=name)))
                return out
            value = field("value")
            if value is not None:
                return [self.export(node, line, "default", self.expression(value))]
            return []
        if kind == "statement_block":
            return [Node("block", line, body=self.block(node))]
        if kind == "if_statement":
            alternative = field("alternative")
            return [Node("if", line, test=self.expression(field("condition")), body=self.block(field("consequence")),
                         orelse=self.block(self.named(alternative)[0]) if alternative is not None else [])]
        if kind == "for_statement":
            initializer, condition, update = field("initializer"), field("condition"), field("increment")
            init = self.statement(initializer) if initializer is not None and initializer.type != "empty_statement" \
                else []
            test = None
            if condition is not None and condition.type != "empty_statement":
                inner = self.named(condition)[0] if condition.type == "expression_statement" else condition
                test = self.expression(inner)
            return [Node("loop", line, init=init, test=test, body=self.block(field("body")),
                         update=[Node("expr", line, value=self.expression(update))] if update is not None else [])]
        if kind == "for_in_statement":
            operator = self.text(field("operator"))
            return [Node("foreach", line, target=self.pattern(field("left")), iterable=self.expression(field("right")),
                         body=self.block(field("body")), keys=operator == "in")]
        if kind in ("while_statement", "do_statement"):
            return [Node("loop", line, test=self.expression(field("condition")), body=self.block(field("body")),
                         post=kind == "do_statement")]
        if kind == "switch_statement":
            cases = []
            for case in self.named(field("body")):
                value = case.child_by_field_name("value")
                body = self.statements(case.children_by_field_name("body"))
                falls = True
                if body and body[-1].kind == "break":
                    body, falls = body[:-1], False
                cases.append(([self.expression(value)] if value is not None else None, body, falls))
            return [Node("switch", line, subject=self.expression(field("value")), cases=cases)]
        if kind == "try_statement":
            handlers, final = [], []
            handler, finalizer = field("handler"), field("finalizer")
            if handler is not None:
                parameter = handler.child_by_field_name("parameter")
                handlers.append((self.text(parameter) if parameter is not None else None,
                                 self.block(handler.child_by_field_name("body"))))
            if finalizer is not None:
                final = self.block(finalizer.child_by_field_name("body"))
            return [Node("try", line, body=self.block(field("body")), handlers=handlers, final=final)]
        if kind == "return_statement":
            parts = self.named(node)
            return [Node("return", line, value=self.expression(parts[0]) if parts else None)]
        if kind == "throw_statement":
            return [Node("throw", line, value=self.expression(self.named(node)[0]))]
        if kind in ("break_statement", "continue_statement"):
            return [Node(kind.split("_")[0], line)]
        if kind in ("labeled_statement", "internal_module", "module"):
            parts = self.named(node)
            return self.block(parts[-1]) if parts else []
        return []

    def import_(self, node) -> List[Node]:
        line = node.start_point[0] + 1
        source = node.child_by_field_name("source")
        clause = next((c for c in self.named(node) if c.type == "import_clause"), None)
        if source is None or clause is None:
            return []
        required = Node("call", line, func=None, name="require",
                        args=[Node("lit", line, value=self.string(source))])
        out = []
        for part in self.named(clause):
            if part.type == "identifier":
                out.append(Node("var", line, name=self.text(part), value=Node(
                    "call", line, func=None, name="<default>", args=[required])))
            elif part.type == "namespace_import":
                out.append(Node("var", line, name=self.text(self.named(part)[0]), value=required))
            elif part.type == "named_imports":
                for spec in self.named(part):
                    name = self.text(spec.child_by_field_name("name"))
                    alias = self.text(spec.child_by_field_name("alias")) or name
                    out.append(Node("var", line, name=alias,
                                    value=Node("field", line, obj=required, name=name)))
        return out

    # -------------------------------------------------------------- expressions

    def string(self, node) -> str:
        out = []
        for child in node.named_children:
            text = self.text(child)
            out.append(_ESCAPES.get(text[1:2], text) if child.type == "escape_sequence" else text)
        return "".join(out)[:MAX_STRING]

    def expressions(self, node) -> List[Node]:
        return [self.expression(c) for c in self.named(node)]

    def expression(self, node) -> Node:
        if node is None:
            return Node("lit", 0)
        kind, line = node.type, node.start_point[0] + 1
        field = node.child_by_field_name
        if kind in ("parenthesized_expression", "non_null_expression", "as_expression", "satisfies_expression"):
            parts = self.named(node)
            return self.expression(parts[0]) if parts else Node("lit", line)
        if kind == "type_assertion":
            return self.expression(self.named(node)[-1])
        if kind in ("identifier", "shorthand_property_identifier", "property_identifier"):
            return Node("name", line, id=self.text(node))
        if kind in ("this", "super"):
            return Node("this", line)
        if kind == "string":
            return Node("lit", line, value=self.string(node))
        if kind == "template_string":
            parts: List[Node] = []
            for child in node.named_children:
                if child.type == "template_substitution":
                    parts.append(self.expression(self.named(child)[0]))
                else:
                    text = self.text(child)
                    parts.append(Node("lit", line, value=_ESCAPES.get(text[1:2], text)
                                      if child.type == "escape_sequence" else text))
            return Node("concat", line, parts=parts)
        if kind == "number":
            raw = self.text(node).replace("_", "")
            try:
                return Node("lit", line, value=int(raw, 0))
            except ValueError:
                try:
                    return Node("lit", line, value=float(raw))
                except ValueError:
                    return Node("lit", line)
        if kind in ("true", "false"):
            return Node("lit", line, value=kind == "true")
        if kind in ("null", "undefined"):
            return Node("lit", line, value=None)
        if kind == "binary_expression":
            return Node("binop", line, op=self.text(field("operator")), left=self.expression(field("left")),
                        right=self.expression(field("right")))
        if kind == "unary_expression":
            return Node("unary", line, op=self.text(field("operator")), value=self.expression(field("argument")))
        if kind == "update_expression":
            return Node("unary", line, op="++", value=self.expression(field("argument")))
        if kind == "await_expression":
            return Node("unary", line, op="await", value=self.expression(self.named(node)[0]))
        if kind == "spread_element":
            return Node("unary", line, op="...", value=self.expression(self.named(node)[0]))
        if kind == "ternary_expression":
            return Node("ternary", line, test=self.expression(field("condition")),
                        then=self.expression(field("consequence")), other=self.expression(field("alternative")))
        if kind in ("assignment_expression", "augmented_assignment_expression"):
            operator = self.text(field("operator")) if kind.startswith("augmented") else "="
            left = field("left")
            target = self.pattern(left) if left.type in ("object_pattern", "array_pattern") else self.expression(left)
            return Node("assign", line, target=target, value=self.expression(field("right")), op=operator)
        if kind == "sequence_expression":
            return Node("seqx", line, items=self.expressions(node))
        if kind == "member_expression":
            name = field("property")
            return Node("field", name.start_point[0] + 1, obj=self.expression(field("object")), name=self.text(name))
        if kind == "subscript_expression":
            return Node("index", line, obj=self.expression(field("object")), key=self.expression(field("index")))
        if kind == "call_expression":
            callee, arguments = field("function"), field("arguments")
            if arguments is not None and arguments.type == "template_string":
                # Tagged templates (sql`...`) bind their substitutions as parameters.
                return Node("lit", line)
            args = self.expressions(arguments)
            if callee.type == "member_expression":
                name = callee.child_by_field_name("property")
                return Node("call", name.start_point[0] + 1, name=self.text(name), args=args,
                            func=self.expression(callee.child_by_field_name("object")))
            if callee.type == "identifier":
                return Node("call", line, func=None, name=self.text(callee), args=args)
            if callee.type == "import":
                return Node("call", line, func=None, name="require", args=args)
            return Node("invoke", line, callee=self.expression(callee), args=args)
        if kind == "new_expression":
            arguments = field("arguments")
            constructor = "".join(self.text(field("constructor")).split())
            return Node("new", line, type=constructor, args=self.expressions(arguments) if arguments else [])
        if kind == "object":
            pairs = []
            for item in self.named(node):
                if item.type == "pair":
                    key = item.child_by_field_name("key")
                    name = None if key.type == "computed_property_name" else self.text(key).strip("'\"`")
                    pairs.append((name if name is not None else "<computed>",
                                  self.expression(item.child_by_field_name("value"))))
                elif item.type == "shorthand_property_identifier":
                    pairs.append((self.text(item), self.expression(item)))
                elif item.type == "spread_element":
                    pairs.append((None, self.expression(self.named(item)[0])))
                elif item.type == "method_definition":
                    name = self.text(item.child_by_field_name("name"))
                    pairs.append((name, Node("lambda", item.start_point[0] + 1, function=self.function(item, name))))
            return Node("mapping", line, pairs=pairs)
        if kind == "array":
            return Node("seq", line, items=self.expressions(node))
        if kind in _FUNCTIONS:
            return Node("lambda", line, function=self.function(node))
        if kind == "class":
            cls = self.class_(node)
            return Node("name", line, id=cls.name)
        if kind == "jsx_attribute":
            parts = self.named(node)
            if len(parts) == 2 and self.text(parts[0]) == "dangerouslySetInnerHTML" and self.named(parts[1]):
                return Node("call", line, func=None, name="<innerHTML>",
                            args=[self.expression(self.named(parts[1])[0])])
        return Node("unknown", line, children=self.expressions(node))


def parse(path: str, source: str) -> Module:
    import tree_sitter

    suffix = PurePosixPath(path).suffix.lower()
    if suffix in (".ts", ".tsx"):
        import tree_sitter_typescript as grammar
        language = grammar.language_tsx() if suffix == ".tsx" else grammar.language_typescript()
    else:
        import tree_sitter_javascript as grammar
        language = grammar.language()
    tree = tree_sitter.Parser(tree_sitter.Language(language)).parse(source.encode("utf-8"))
    module = Module(path, source, LANGUAGE)
    module.uses_koa = "koa" in source.lower()
    module.has_errors = tree.root_node.has_error
    _Lower(module).program(tree.root_node)
    return module


# ---------------------------------------------------------------------- library

REQUEST_FIELDS = {"query", "body", "params", "headers", "cookies", "url", "originalUrl", "files", "file",
                  "hostname", "rawBody"}
REQUEST_NAMES = {"req", "request"}
RESPONSE_NAMES = {"res", "response", "reply"}
NEST_SOURCES = {"Body", "Query", "Param", "Headers", "Req", "Request", "UploadedFile", "UploadedFiles"}
BROWSER_SOURCES = {"location.search", "location.hash", "location.href", "document.URL", "document.documentURI",
                   "document.referrer", "window.name", "window.location.search", "window.location.hash",
                   "window.location.href", "document.location.search", "document.location.hash",
                   "document.location.href"}
SAFE_CALLS = {"parseInt", "parseFloat", "Number", "Boolean", "isNaN", "BigInt", "ObjectId"}
CLEAN_METHODS = {"includes", "indexOf", "lastIndexOf", "startsWith", "endsWith", "test", "localeCompare",
                 "isArray", "hasOwnProperty", "getTime", "isValid"}
# qualified or bare call name -> kinds it clears
SANITIZERS = {
    **{n: ("xss",) for n in ("escapeHtml", "escape-html", "escapeHTML", "he.encode", "he.escape", "validator.escape",
                             "DOMPurify.sanitize", "sanitizeHtml", "sanitize-html", "xss", "lodash.escape",
                             "_.escape", "encodeURIComponent", "encodeURI", "entities.encode",
                             "entities.encodeHTML")},
    "path.basename": ("path",), "sanitize-filename": ("path",),
    "mysql.escape": ("sqli",), "mysql2.escape": ("sqli",), "sqlstring.escape": ("sqli",),
    "shell-quote.quote": ("cmdi",), "shellescape": ("cmdi",), "shell-escape": ("cmdi",),
}
FS_METHODS = {"readFile", "readFileSync", "createReadStream", "createWriteStream", "writeFile", "writeFileSync",
              "appendFile", "appendFileSync", "unlink", "unlinkSync", "readdir", "readdirSync", "rm", "rmSync",
              "rmdir", "rmdirSync", "mkdir", "mkdirSync", "open", "openSync", "rename", "renameSync", "copyFile",
              "copyFileSync"}
SPAWN = {"spawn", "spawnSync", "execFile", "execFileSync"}
SHELLS = {"sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "/bin/sh", "/bin/bash"}
HTTP_MODULES = {"axios", "got", "superagent", "needle", "request", "request-promise", "node-fetch", "undici",
                "http", "https"}
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "request", "fetch"}
DB_NAME = re.compile(r"(?i)(^|_)(db|conn|connection|pool|client|sql|database|knex|sequelize|trx|mysql|pg|sqlite)"
                     r"|(db|database|pool|connection|sequelize)$")
SQL_START = re.compile(r"(?i)^\s*(select|insert|update|delete|replace|with|create|drop|alter)\b")
SQL_METHODS = {"query", "execute", "raw", "all", "get", "run", "each", "prepare", "exec", "whereRaw", "orderByRaw",
               "havingRaw", "$queryRawUnsafe", "$executeRawUnsafe", "literal"}
SQL_ALWAYS = {"$queryRawUnsafe", "$executeRawUnsafe", "whereRaw", "orderByRaw", "havingRaw"}
MONGO_METHODS = {"find", "findOne", "findOneAndUpdate", "findOneAndDelete", "updateOne", "updateMany",
                 "deleteOne", "deleteMany", "countDocuments", "aggregate"}
TEMPLATE_ENGINES = {"pug", "ejs", "handlebars", "nunjucks", "jade", "lodash", "_", "dot", "mustache"}
EXTENSIONS = ("", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", "/index.js", "/index.ts")


def _tail(node: Optional[Node]) -> str:
    """The last identifier of a receiver expression ("this.db" -> "db")."""
    if node is None:
        return ""
    return node.id if node.kind == "name" else node.name if node.kind in ("field", "call") else ""


def _leading_text(node: Optional[Node]) -> Optional[str]:
    """The literal text an expression starts with ("/user/" + id -> "/user/")."""
    while node is not None and node.kind in ("binop", "concat"):
        if node.kind == "binop":
            node = node.left
        else:  # a template literal may begin with an empty fragment
            node = next((p for p in node.parts or [] if not (p.kind == "lit" and p.value == "")), None)
    return node.value if node is not None and node.kind == "lit" and isinstance(node.value, str) else None


def _starts_like_sql(node: Optional[Node]) -> bool:
    text = _leading_text(node)
    return text is not None and bool(SQL_START.match(text))


def _local_path(node: Optional[Node]) -> bool:
    """A redirect that begins "/x" stays on this site ("//host" and "/\\host" do not)."""
    text = _leading_text(node)
    return text is not None and len(text) > 1 and text[0] == "/" and text[1] not in "/\\"


class JavaScriptLibrary(Library):
    language = LANGUAGE
    source_suffixes = SUFFIXES
    propagators = frozenset({
        "toString", "trim", "trimStart", "trimEnd", "toLowerCase", "toUpperCase", "slice", "substring", "substr",
        "split", "join", "concat", "padStart", "padEnd", "repeat", "String", "resolve", "format",
        "decodeURIComponent", "decodeURI", "unescape", "keys", "values", "entries", "pop", "shift", "at",
        "normalize",
    })

    def __init__(self):
        self.paths = {}

    def visible_functions(self, module: Module, functions):
        return [f for f in functions if f.module is module]

    # -------------------------------------------------------------- sources

    def entry_value(self, interp, function: Function, param: Param) -> Value:
        names = [p.name for p in function.params]
        decorated = set(param.annotations) & NEST_SOURCES
        if decorated:
            if decorated & {"Req", "Request"}:
                return Value(origin="Request")
            return interp.source(_SourceFrame(function.module), Node("name", function.line),
                                 f"request data bound to '{param.name}' of {function.name}()", "RequestData")
        position = names.index(param.name) if param.name in names else -1
        handler = len(names) >= 2 and names[0] in REQUEST_NAMES and names[1] in RESPONSE_NAMES
        if position == 0 and (handler or param.name == "req"):
            return Value(origin="Request")
        if position == 1 and handler:
            return Value(origin="Response")
        if param.name == "ctx" and function.module.uses_koa:
            return Value(origin="Request")
        return Value()

    def field(self, interp, frame, obj: Value, name: str, node: Node) -> Optional[Value]:
        if obj.origin == "Request":
            if name == "request":
                return Value(origin="Request")
            if name in REQUEST_FIELDS and name not in obj.attrs:
                found = interp.source(frame, node, f"client-controlled request.{name}", "RequestData")
                obj.attrs[name] = found
                return found
        if obj.qual:
            dotted = f"{obj.qual}.{name}"
            if dotted in BROWSER_SOURCES:
                found = interp.source(frame, node, f"attacker-controllable {dotted}", "String")
                # Runs in the visitor's browser: no server request or file access there.
                found.taint = found.taint.clear(("ssrf", "path", "cmdi", "sqli"))
                found.qual = dotted
                return found
        return None

    # -------------------------------------------------------------- calls

    def _require(self, interp, frame, target: str) -> Value:
        if not target.startswith("."):
            return Value(qual=target[5:] if target.startswith("node:") else target)
        if not self.paths:
            self.paths = {m.path: m for m in interp.modules}
        base = posixpath.normpath(posixpath.join(posixpath.dirname(frame.module.path), target))
        candidates = [base + ext for ext in EXTENSIONS]
        if base.endswith(".js"):
            candidates.append(base[:-3] + ".ts")
        module = next((self.paths[c] for c in candidates if c in self.paths), None)
        if module is None:
            return Value()
        env = interp.module_globals(module)
        exported = env.get("exports")
        holder = env.get("module")
        if holder is not None and "exports" in holder.attrs:
            return holder.attrs["exports"]
        return exported if exported is not None else Value()

    def global_name(self, interp, module: Module, name: str) -> Optional[Value]:
        if name in ("exports", "module"):
            env = interp.globals.setdefault(id(module), {})
            return env.setdefault(name, Value())
        return None

    def call(self, interp, frame, receiver, name, args, node):
        first = args[0] if args else None
        if receiver is None:
            if name == "require" and first is not None and isinstance(first.const, str):
                return self._require(interp, frame, first.const)
            if name == "<default>":
                found = first.attrs.get("default") if first is not None else None
                return found if found is not None else first
        qual = receiver.qual if receiver is not None else None
        dotted = f"{qual}.{name}" if qual else name
        kinds = SANITIZERS.get(dotted)
        project = receiver is not None and (isinstance(receiver.ref, Class) or name in receiver.attrs)
        if kinds is None and not project:
            kinds = SANITIZERS.get(name) if receiver is None or name in ("escapeHtml", "sanitize") else None
        if kinds is not None:
            out = interp.derived(args)
            if out.taint is not None:
                out.taint = out.taint.clear(kinds)
            return out
        if receiver is None and name in SAFE_CALLS:
            return Value()
        if receiver is not None and name == "digest" and len(args) <= 1:
            return Value()  # a hash digest (hex, base64 or bytes) carries no attacker text
        if project and not (receiver.origin in ("Request", "Response")):
            return None
        if receiver is not None:
            if receiver.origin == "Request" and name in ("get", "header", "param"):
                return interp.source(frame, node, f"client-controlled request.{name}()", "String")
            if receiver.origin == "Response":
                return self._response(interp, frame, receiver, name, args, node)
        sink = self._sink(interp, frame, receiver, qual, name, args, node)
        if sink is not None:
            return sink
        if receiver is not None:
            return self._collections(interp, frame, receiver, name, args, node)
        return None

    def _response(self, interp, frame, receiver, name, args, node) -> Value:
        first = args[0] if args else None
        if name in ("type", "contentType", "set", "setHeader", "header"):
            text = " ".join(str(a.const) for a in args if a.known and isinstance(a.const, str)).lower()
            if ("content-type" in text or name in ("type", "contentType")) and \
                    any(t in text for t in ("json", "plain", "octet", "csv", "pdf", "image")):
                frame.notes["plain_response"] = True
        elif name in ("send", "write", "end") and first is not None:
            data = first.items is not None or first.origin == "RequestData"  # objects are sent as JSON
            if not data and not frame.notes.get("plain_response"):
                interp.sink("xss", first, node, frame)
        elif name == "redirect" and args:
            if not _local_path(node.args[-1]):
                interp.sink("redirect", args[-1], node, frame)
        elif name in ("sendFile", "download", "sendfile"):
            options = args[1].items if len(args) > 1 and isinstance(args[1].items, dict) else {}
            if "root" not in options:
                interp.sink("path", first, node, frame)
        return receiver  # res.status(200).send(...) keeps the response

    def _sink(self, interp, frame, receiver, qual, name, args, node) -> Optional[Value]:
        first = args[0] if args else None
        tail = _tail(node.func)
        module = qual.split(".")[0] if qual else None
        if (module == "child_process" and name in ("exec", "execSync")) or (qual == "shelljs" and name == "exec"):
            interp.sink("cmdi", first, node, frame)
            return Value()
        if module == "child_process" and name in SPAWN:
            interp.sink("cmdi", first, node, frame)
            shell = any(isinstance(a.items, dict) and "shell" in a.items and a.items["shell"].const for a in args)
            if shell or (first is not None and str(first.const) in SHELLS):
                interp.sink("cmdi", args[1:], node, frame)
            return Value()
        if receiver is None and name == "eval" or module == "vm" and name.startswith(("runIn", "compileFunction")):
            interp.sink("code", first, node, frame)
            return interp.derived(args)
        if receiver is None and name in ("setTimeout", "setInterval") and first is not None \
                and not isinstance(first.ref, tuple):
            interp.sink("code", first, node, frame)
            return Value()
        if module in ("fs", "fs/promises", "fs-extra") and name in FS_METHODS:
            interp.sink("path", args[:2] if name in ("rename", "renameSync", "copyFile", "copyFileSync") else first,
                        node, frame)
            return Value()
        if (receiver is None and name in HTTP_MODULES | {"fetch"}) or (module in HTTP_MODULES and name in
                                                                        HTTP_METHODS):
            target = first
            if target is not None and isinstance(target.items, dict):
                target = target.items.get("url") or target.items.get("uri") or target.items.get("hostname")
            interp.sink("ssrf", target, node, frame)
            return Value()
        if name in SQL_METHODS and first is not None:
            looks_db = name in SQL_ALWAYS or DB_NAME.search(tail or "") or _starts_like_sql(
                node.args[0] if node.args else None) or (module in ("mysql", "mysql2", "pg", "sqlite3",
                                                                    "better-sqlite3", "knex", "sequelize"))
            if looks_db and not (name in ("get", "all") and not _starts_like_sql(node.args[0])
                                 and not first.known):
                statement = first
                if isinstance(first.items, dict):
                    statement = first.items.get("sql") or first.items.get("text")
                if statement is not None and statement.origin != "RequestData":
                    known = name in SQL_ALWAYS or _starts_like_sql(node.args[0]) or module in (
                        "mysql", "mysql2", "pg", "sqlite3", "better-sqlite3", "knex", "sequelize")
                    interp.sink("sqli", statement, node, frame, certain=bool(known))
                    return Value()
        if name in MONGO_METHODS and first is not None and receiver is not None:
            where = first.items.get("$where") if isinstance(first.items, dict) else None
            if where is not None:
                interp.sink("nosqli", where, node, frame)
            elif first.origin == "RequestData" and (tail[:1].isupper() or "collection" in tail.lower()):
                interp.sink("nosqli", first, node, frame, certain=False)
        if receiver is None and name == "<innerHTML>":
            html = first.items.get("__html") if first is not None and isinstance(first.items, dict) else first
            interp.sink("xss", html, node, frame)
            return Value()
        if qual in ("document",) and name in ("write", "writeln"):
            interp.sink("xss", args, node, frame)
            return Value()
        if name == "insertAdjacentHTML" and len(args) > 1:
            interp.sink("xss", args[1], node, frame)
            return Value()
        if name == "html" and receiver is not None and len(args) == 1 and tail in ("$", "jQuery"):
            interp.sink("xss", first, node, frame)
            return receiver
        if module in TEMPLATE_ENGINES and name in ("render", "compile", "template", "renderString"):
            interp.sink("ssti", first, node, frame)
            return interp.derived(args)
        if (module == "node-serialize" or qual == "serialize") and name == "unserialize":
            interp.sink("deser", first, node, frame)
            return Value()
        return None


    def _collections(self, interp, frame, receiver, name, args, node) -> Optional[Value]:
        items = receiver.items
        if name in ("push", "unshift") and isinstance(items, list) and len(items) + len(args) < MAX_ITEMS:
            items[0 if name == "unshift" else len(items):0 if name == "unshift" else len(items)] = args
            return Value()
        if name in ("shift", "pop") and isinstance(items, list) and items and not args:
            return items.pop(0 if name == "shift" else -1)
        if name == "join" and receiver.qual not in ("path",):
            out = interp.derived([receiver, *args])
            return out
        if name in ("set", "append") and len(args) == 2 and items is None and receiver.qual is None:
            receiver.taint = join_taint(receiver.taint, args[1].deep_taint())
            return receiver
        callbacks = [a for a in args if isinstance(a.ref, tuple)]
        if callbacks and name in ("forEach", "map", "filter", "some", "every", "find", "flatMap", "then", "reduce"):
            element = interp.element(receiver)
            passed = [Value(), element] if name == "reduce" else [element]
            result = interp._call_value(callbacks[0], passed, frame, node)
            if name in ("filter", "find", "some", "every"):
                return interp.derived([receiver])
            return interp.derived([result])
        if name in CLEAN_METHODS:
            return Value()
        return None

    def assigned(self, interp, frame, obj: Value, name: str, value: Value, node: Node) -> None:
        if name in ("innerHTML", "outerHTML", "srcdoc"):
            interp.sink("xss", value, node, frame)
        elif name == "href" and obj.qual and obj.qual.endswith("location") or \
                name == "location" and obj.qual in ("window", "document"):
            interp.sink("redirect", value, node, frame)

    def new(self, interp, frame, type_name, args, node):
        if type_name == "Function":
            interp.sink("code", args, node, frame)
        if type_name == "vm.Script":
            interp.sink("code", args[:1], node, frame)
        return interp.derived(args, type_name)


class _SourceFrame:
    def __init__(self, module: Module):
        self.module = module
