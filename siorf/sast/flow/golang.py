"""
Go: tree-sitter syntax tree -> ``ir``, and what net/http, Gin, Echo, Fiber,
database/sql, GORM, os/exec and the escaping packages do with data.
"""

from __future__ import annotations

import posixpath
import re
from typing import List, Optional

from siorf.sast.flow.interp import MAX_STRING, Library
from siorf.sast.flow.ir import Class, Function, Module, Node, Param
from siorf.sast.pytaint.values import Value, join_taint

LANGUAGE = "Go"

# ---------------------------------------------------------------------- frontend

_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "'": "'", "\\": "\\"}


class _Lower:
    def __init__(self, module: Module):
        self.module = module
        self.types = {}  # struct name -> Class

    @staticmethod
    def text(node) -> str:
        return node.text.decode("utf-8", "replace") if node is not None else ""

    @staticmethod
    def named(node) -> list:
        return [c for c in node.named_children if c.type != "comment"] if node is not None else []

    def type_name(self, node) -> Optional[str]:
        if node is None:
            return None
        return "".join(self.text(node).split()).lstrip("*")

    def program(self, root) -> None:
        declarations = self.named(root)
        for child in declarations:
            if child.type == "package_clause":
                self.module.package = self.text(self.named(child)[0])
            elif child.type == "import_declaration":
                stack = self.named(child)
                while stack:
                    item = stack.pop(0)
                    if item.type == "import_spec_list":
                        stack.extend(self.named(item))
                        continue
                    path = self.text(item.child_by_field_name("path")).strip('"`')
                    alias = self.text(item.child_by_field_name("name"))
                    if not alias:
                        parts = path.split("/")
                        alias = parts[-2] if re.fullmatch(r"v\d+", parts[-1]) and len(parts) > 1 else parts[-1]
                    self.module.imports[alias] = path
            elif child.type == "type_declaration":
                for spec in self.named(child):
                    kind = spec.child_by_field_name("type")
                    if kind is not None and kind.type == "struct_type":
                        self.struct(spec, kind)
        for child in declarations:
            if child.type in ("function_declaration", "method_declaration"):
                self.function(child)
            elif child.type in ("var_declaration", "const_declaration"):
                self.module.body.extend(self.statement(child))

    def struct(self, spec, kind) -> None:
        name = self.text(spec.child_by_field_name("name"))
        cls = Class(name, self.module, spec.start_point[0] + 1)
        self.types[name] = cls
        self.module.classes.append(cls)
        for listing in self.named(kind):
            for field in self.named(listing):
                declared = self.type_name(field.child_by_field_name("type"))
                for item in field.children_by_field_name("name"):
                    cls.fields.append(Node("var", field.start_point[0] + 1, name=self.text(item), type=declared))

    def params(self, node) -> List[Param]:
        out: List[Param] = []
        for item in self.named(node):
            declared = self.type_name(item.child_by_field_name("type"))
            names = item.children_by_field_name("name") or [None]
            variadic = item.type == "variadic_parameter_declaration"
            for index, name in enumerate(names):
                out.append(Param(self.text(name) if name is not None else f"<{len(out)}{index}>", declared,
                                 variadic=variadic))
        return out

    def function(self, node) -> None:
        line = node.start_point[0] + 1
        name = self.text(node.child_by_field_name("name"))
        owner = None
        prefix: List[Node] = []
        receiver = node.child_by_field_name("receiver")
        if receiver is not None:
            bound = self.params(receiver)[0]
            type_name = (bound.type or "").split("[")[0]
            owner = self.types.get(type_name)
            if owner is None:
                owner = self.types[type_name] = Class(type_name, self.module, line)
                self.module.classes.append(owner)
            prefix = [Node("var", line, name=bound.name, value=Node("this", line), type=type_name)]
        body = node.child_by_field_name("body")
        if body is None:
            return
        result = node.child_by_field_name("result")
        returns = self.type_name(result) if result is not None and result.type != "parameter_list" else None
        function = Function(name, self.params(node.child_by_field_name("parameters")), prefix + self.block(body),
                            line, self.module, owner, returns=returns)
        if owner is not None:
            owner.methods.setdefault(name, []).append(function)
        self.module.functions.append(function)

    # -------------------------------------------------------------- statements

    def block(self, node) -> List[Node]:
        if node is None:
            return []
        if node.type not in ("block", "statement_list"):
            return self.statement(node)
        out: List[Node] = []
        for child in self.named(node):
            if child.type == "statement_list":
                out.extend(self.block(child))
            else:
                out.extend(self.statement(child))
        return out

    def listing(self, node) -> list:
        if node is None:
            return []
        return self.named(node) if node.type == "expression_list" else [node]

    def bind(self, line, targets, values, declare: bool, operator: str = "=") -> List[Node]:
        lowered = [self.expression(v) for v in values]
        names = [self.expression(t) for t in targets]
        if len(names) > 1 and len(lowered) == 1:
            # x, err := f(): errors carry no attacker text worth following.
            names = [Node("name", line, id="_") if n.kind == "name" and n.id.startswith("err") else n for n in names]
            return [Node("destructure", line, target=Node("seq", line, items=names), value=lowered[0])]
        out = []
        for target, value in zip(names, lowered):
            if declare and target.kind == "name":
                out.append(Node("var", line, name=target.id, value=value))
            else:
                out.append(Node("expr", line, value=Node("assign", line, target=target, value=value, op=operator)))
        return out

    def statement(self, node) -> List[Node]:
        kind, line = node.type, node.start_point[0] + 1
        field = node.child_by_field_name
        if kind == "short_var_declaration":
            return self.bind(line, self.listing(field("left")), self.listing(field("right")), True)
        if kind == "assignment_statement":
            return self.bind(line, self.listing(field("left")), self.listing(field("right")), False,
                             self.text(field("operator")))
        if kind in ("var_declaration", "const_declaration"):
            out: List[Node] = []
            stack = self.named(node)
            while stack:
                spec = stack.pop(0)
                if spec.type.endswith("_spec_list"):
                    stack = self.named(spec) + stack
                    continue
                declared = self.type_name(spec.child_by_field_name("type"))
                names = spec.children_by_field_name("name")
                values = self.listing(spec.child_by_field_name("value"))
                if values and len(names) > 1 and len(values) == 1:
                    out.extend(self.bind(line, names, values, True))
                    continue
                for index, name in enumerate(names):
                    if index < len(values):
                        value = self.expression(values[index])
                    elif declared and declared in self.types:
                        value = Node("new", line, type=declared, args=[])
                    else:
                        value = None
                    out.append(Node("var", spec.start_point[0] + 1, name=self.text(name), type=declared, value=value))
            return out
        if kind == "expression_statement":
            return [Node("expr", line, value=self.expression(self.named(node)[0]))]
        if kind == "block":
            return [Node("block", line, body=self.block(node))]
        if kind == "if_statement":
            init = self.statement(field("initializer")) if field("initializer") is not None else []
            alternative = field("alternative")
            return init + [Node("if", line, test=self.expression(field("condition")),
                                body=self.block(field("consequence")), orelse=self.block(alternative))]
        if kind == "for_statement":
            body = self.block(field("body"))
            clause = next((c for c in self.named(node) if c.type != "block"), None)
            if clause is None:
                return [Node("loop", line, body=body)]
            if clause.type == "range_clause":
                targets = [self.expression(t) for t in self.listing(clause.child_by_field_name("left"))]
                target = targets[-1] if targets else Node("name", line, id="_")
                return [Node("foreach", line, target=target, body=body,
                             iterable=self.expression(clause.child_by_field_name("right")))]
            if clause.type == "for_clause":
                part = clause.child_by_field_name
                condition = part("condition")
                return [Node("loop", line, body=body,
                             init=self.statement(part("initializer")) if part("initializer") is not None else [],
                             test=self.expression(condition) if condition is not None else None,
                             update=self.statement(part("update")) if part("update") is not None else [])]
            return [Node("loop", line, test=self.expression(clause), body=body)]
        if kind in ("expression_switch_statement", "type_switch_statement", "select_statement"):
            init = self.statement(field("initializer")) if field("initializer") is not None else []
            cases = []
            for case in self.named(node):
                if case.type not in ("expression_case", "default_case", "type_case", "communication_case"):
                    continue
                value = case.child_by_field_name("value")
                labels = None
                if case.type == "expression_case":
                    labels = [self.expression(v) for v in self.listing(value)]
                elif case.type != "default_case":
                    labels = [Node("unknown", line, children=[])]
                body: List[Node] = []
                for child in self.named(case):
                    if child.type == "statement_list":
                        body.extend(self.block(child))
                    elif child.type.endswith("_statement") or child.type == "short_var_declaration":
                        body.extend(self.statement(child))
                falls = bool(body) and body[-1].kind == "fallthrough"
                cases.append((labels, body, falls))
            subject = field("value")
            if subject is not None:
                lowered = self.expression(subject)
            else:
                lowered = Node("lit", line, value=True) if kind == "expression_switch_statement" \
                    else Node("unknown", line, children=[])
            return init + [Node("switch", line, subject=lowered, cases=cases)]
        if kind == "return_statement":
            values = [self.expression(v) for part in self.named(node) for v in self.listing(part)]
            if not values:
                return [Node("return", line)]
            # The first result is the data; the rest are usually errors.
            return [Node("expr", line, value=v) for v in values[1:]] + [Node("return", line, value=values[0])]
        if kind in ("go_statement", "defer_statement"):
            return [Node("expr", line, value=self.expression(self.named(node)[0]))]
        if kind in ("break_statement", "continue_statement"):
            return [Node(kind.split("_")[0], line)]
        if kind == "fallthrough_statement":
            return [Node("fallthrough", line)]
        if kind == "labeled_statement":
            parts = self.named(node)
            return self.statement(parts[-1]) if len(parts) > 1 else []
        if kind == "send_statement":
            return [Node("expr", line, value=self.expression(field("value")))]
        return []

    # -------------------------------------------------------------- expressions

    def expression(self, node) -> Node:
        if node is None:
            return Node("lit", 0)
        kind, line = node.type, node.start_point[0] + 1
        field = node.child_by_field_name
        if kind == "parenthesized_expression":
            return self.expression(self.named(node)[0])
        if kind in ("identifier", "field_identifier", "package_identifier"):
            return Node("name", line, id=self.text(node))
        if kind == "interpreted_string_literal":
            out = []
            for child in node.named_children:
                text = self.text(child)
                out.append(_ESCAPES.get(text[1:2], text) if child.type == "escape_sequence" else text)
            return Node("lit", line, value="".join(out)[:MAX_STRING])
        if kind == "raw_string_literal":
            return Node("lit", line, value=self.text(node)[1:-1][:MAX_STRING])
        if kind == "rune_literal":
            return Node("lit", line, value=self.text(node)[1:-1])
        if kind == "int_literal":
            try:
                return Node("lit", line, value=int(self.text(node).replace("_", ""), 0))
            except ValueError:
                return Node("lit", line)
        if kind in ("true", "false"):
            return Node("lit", line, value=kind == "true")
        if kind == "nil":
            return Node("lit", line, value=None)
        if kind == "binary_expression":
            return Node("binop", line, op=self.text(field("operator")), left=self.expression(field("left")),
                        right=self.expression(field("right")))
        if kind == "unary_expression":
            return Node("unary", line, op=self.text(field("operator")), value=self.expression(field("operand")))
        if kind == "selector_expression":
            name = field("field")
            return Node("field", name.start_point[0] + 1, obj=self.expression(field("operand")), name=self.text(name))
        if kind == "index_expression":
            return Node("index", line, obj=self.expression(field("operand")), key=self.expression(field("index")))
        if kind == "slice_expression":
            return Node("unary", line, op="keep", value=self.expression(field("operand")))
        if kind == "type_assertion_expression":
            return Node("cast", line, type=self.type_name(field("type")), value=self.expression(field("operand")))
        if kind == "type_conversion_expression":
            return Node("call", line, func=None, name=self.type_name(field("type")),
                        args=[self.expression(field("operand"))])
        if kind == "call_expression":
            callee = field("function")
            arguments = [self.expression(a) for a in self.named(field("arguments"))]
            if callee.type == "selector_expression":
                name = callee.child_by_field_name("field")
                return Node("call", name.start_point[0] + 1, name=self.text(name), args=arguments,
                            func=self.expression(callee.child_by_field_name("operand")))
            if callee.type == "identifier":
                return Node("call", line, func=None, name=self.text(callee), args=arguments)
            if callee.type in ("slice_type", "array_type"):  # []byte(s)
                return Node("unary", line, op="keep", value=arguments[0] if arguments else Node("lit", line))
            return Node("invoke", line, callee=self.expression(callee), args=arguments)
        if kind == "composite_literal":
            declared = self.type_name(field("type"))
            body = field("body")
            pairs, items = [], []
            for element in self.named(body):
                if element.type == "keyed_element":
                    parts = self.named(element)
                    pairs.append((self.text(parts[0]).strip('"`'), self.expression(self.unwrap(parts[1]))))
                else:
                    items.append(self.expression(self.unwrap(element)))
            if pairs:
                return Node("mapping", line, pairs=pairs, type=declared)
            return Node("seq", line, items=items, type=declared)
        if kind in ("literal_element", "literal_value"):
            parts = self.named(node)
            if kind == "literal_element" and parts:
                return self.expression(parts[0])
            return Node("seq", line, items=[self.expression(self.unwrap(p)) for p in parts])
        if kind == "func_literal":
            function = Function("func", self.params(field("parameters")), self.block(field("body")), line,
                                self.module)
            return Node("lambda", line, function=function)
        return Node("unknown", line, children=[self.expression(c) for c in self.named(node)])

    def unwrap(self, node):
        return self.named(node)[0] if node.type == "literal_element" and self.named(node) else node


def parse(path: str, source: str) -> Module:
    import tree_sitter
    import tree_sitter_go

    parser = tree_sitter.Parser(tree_sitter.Language(tree_sitter_go.language()))
    tree = parser.parse(source.encode("utf-8"))
    module = Module(path, source, LANGUAGE)
    module.has_errors = tree.root_node.has_error
    _Lower(module).program(tree.root_node)
    return module


# ---------------------------------------------------------------------- library

REQUEST_CALLS = {
    "http.Request": {"FormValue", "PostFormValue", "Referer", "UserAgent", "Cookie", "Cookies", "PathValue",
                     "FormFile"},
    "gin.Context": {"Query", "DefaultQuery", "GetQuery", "QueryArray", "QueryMap", "Param", "PostForm",
                    "DefaultPostForm", "GetPostForm", "PostFormArray", "GetHeader", "Cookie", "GetRawData",
                    "FormFile"},
    "echo.Context": {"QueryParam", "QueryParams", "Param", "FormValue", "FormParams", "Cookie", "FormFile"},
    "fiber.Ctx": {"Query", "Params", "FormValue", "Body", "Cookies", "Get", "FormFile"},
}
REQUEST_FIELDS = {"URL", "Form", "PostForm", "Header", "Body", "MultipartForm", "RequestURI", "Host", "Trailer"}
BINDERS = {"ShouldBind", "ShouldBindJSON", "ShouldBindQuery", "ShouldBindUri", "ShouldBindXML", "ShouldBindYAML",
           "Bind", "BindJSON", "BindQuery", "BindUri", "BodyParser", "QueryParser"}
SAFE_PACKAGES = {"strconv": ("Atoi", "ParseInt", "ParseUint", "ParseBool", "ParseFloat", "Itoa", "FormatInt")}
SANITIZERS = {
    "html.EscapeString": ("xss",), "template.HTMLEscapeString": ("xss",), "template.HTMLEscaper": ("xss",),
    "template.JSEscapeString": ("xss",), "url.QueryEscape": ("xss",), "url.PathEscape": ("xss", "path"),
    "filepath.Base": ("path",), "path.Base": ("path",), "bluemonday.Sanitize": ("xss",),
}
CLEAN = {"len", "cap", "strings.Contains", "strings.HasPrefix", "strings.HasSuffix", "strings.EqualFold",
         "strings.Index", "uuid.Parse", "uuid.MustParse", "time.Parse", "time.ParseDuration", "errors.New"}
FILE_CALLS = {"os.Open": 0, "os.OpenFile": 0, "os.ReadFile": 0, "os.WriteFile": 0, "os.Create": 0, "os.Remove": 0,
              "os.RemoveAll": 0, "os.Mkdir": 0, "os.MkdirAll": 0, "os.ReadDir": 0, "ioutil.ReadFile": 0,
              "ioutil.WriteFile": 0, "ioutil.ReadDir": 0, "http.ServeFile": 2}
HTTP_CALLS = {"http.Get": 0, "http.Post": 0, "http.Head": 0, "http.PostForm": 0, "http.NewRequest": 1,
              "http.NewRequestWithContext": 2, "net.Dial": 1, "net.DialTimeout": 1}
SQL_METHODS = {"Query": 0, "QueryRow": 0, "Exec": 0, "Prepare": 0, "QueryContext": 1, "QueryRowContext": 1,
               "ExecContext": 1, "PrepareContext": 1, "Queryx": 0, "QueryRowx": 0, "MustExec": 0, "Raw": 0,
               "Select": 1, "Get": 1}
SQL_TYPES = {"sql.DB", "sql.Tx", "sql.Conn", "sqlx.DB", "sqlx.Tx", "gorm.DB", "pgx.Conn", "pgxpool.Pool"}
GORM_CLAUSES = {"Where", "Order", "Group", "Having", "Joins", "Or", "Not"}
DB_NAME = re.compile(r"(?i)(^|_)(db|tx|conn|pool|database|sqldb|gormdb)$|(DB|Db|Conn|Tx)$")
SHELLS = {"sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "/bin/sh", "/bin/bash"}


def _tail(node: Optional[Node]) -> str:
    if node is None:
        return ""
    return node.id if node.kind == "name" else node.name if node.kind in ("field", "call") else ""


class GoLibrary(Library):
    language = LANGUAGE
    integer_division = True
    source_suffixes = (".go",)
    propagators = frozenset({
        "Sprintf", "Sprint", "Sprintln", "Join", "Split", "TrimSpace", "Trim", "TrimLeft", "TrimRight",
        "TrimPrefix", "TrimSuffix", "ToLower", "ToUpper", "string", "Get", "String", "ReadAll", "Concat",
    })

    def visible_functions(self, module: Module, functions):
        folder = posixpath.dirname(module.path)
        return [f for f in functions if posixpath.dirname(f.module.path) == folder]

    def field(self, interp, frame, obj: Value, name: str, node: Node) -> Optional[Value]:
        if obj.origin == "http.Request" and name in REQUEST_FIELDS and name not in obj.attrs:
            origin = {"URL": "url.URL", "Header": "http.Header"}.get(name, "RequestData")
            found = interp.source(frame, node, f"client-controlled request.{name}", origin)
            obj.attrs[name] = found
            return found
        if obj.qual and obj.qual in frame.module.imports:
            return Value(qual=f"{obj.qual}.{name}")
        return None

    def global_name(self, interp, module: Module, name: str) -> Optional[Value]:
        path = module.imports.get(name)
        if path is None:
            return None
        return Value(qual=name)

    @staticmethod
    def _taint_target(receiver_taint, target: Value) -> None:
        target.attrs.clear()
        target.ref = None
        target.items = None
        target.taint = join_taint(target.taint, receiver_taint)

    def call(self, interp, frame, receiver, name, args, node):
        first = args[0] if args else None
        if receiver is None:
            if name == "template.HTML":
                interp.sink("xss", args, node, frame)
                return interp.derived(args)
            if name in ("len", "cap"):
                return Value()
            if name == "append":
                out = interp.derived(args)
                return out
            return None
        qual = receiver.qual if receiver.qual in frame.module.imports else None
        dotted = f"{qual}.{name}" if qual else None
        if dotted:
            if dotted in SANITIZERS:
                out = interp.derived(args)
                if out.taint is not None:
                    out.taint = out.taint.clear(SANITIZERS[dotted])
                return out
            if name in SAFE_PACKAGES.get(qual, ()) or dotted in CLEAN:
                return Value()
            if dotted in ("mux.Vars", "chi.URLParam"):
                return interp.source(frame, node, f"client-controlled value from {dotted}()", "RequestData")
            if dotted in FILE_CALLS and len(args) > FILE_CALLS[dotted]:
                interp.sink("path", args[FILE_CALLS[dotted]], node, frame)
                return Value()
            if dotted in HTTP_CALLS and len(args) > HTTP_CALLS[dotted]:
                interp.sink("ssrf", args[HTTP_CALLS[dotted]], node, frame)
                return Value()
            if dotted in ("exec.Command", "exec.CommandContext"):
                rest = args[1:] if name == "CommandContext" else args
                if rest:
                    interp.sink("cmdi", rest[0], node, frame)
                    if str(rest[0].const) in SHELLS:
                        interp.sink("cmdi", rest[1:], node, frame)
                return Value(origin="exec.Cmd")
            if dotted == "http.Redirect" and len(args) > 2:
                interp.sink("redirect", args[2], node, frame)
                return Value()
            if (qual == "fmt" and name.startswith("Fprint") or dotted == "io.WriteString") and first is not None \
                    and first.origin == "http.ResponseWriter":
                if not frame.notes.get("plain_response"):
                    interp.sink("xss", args[1:], node, frame)
                return Value()
            if dotted in ("json.Unmarshal", "xml.Unmarshal", "yaml.Unmarshal") and len(args) > 1:
                if first.deep_taint() is not None:
                    self._taint_target(first.deep_taint(), args[1])
                return Value()
            if name == "NewDecoder":
                return interp.derived(args, "Decoder")
            return None
        if isinstance(receiver.ref, Class) and interp.methods_for(receiver.ref, name, len(args)):
            return None
        kind = receiver.origin or ""
        if name in REQUEST_CALLS.get(kind, ()):
            return interp.source(frame, node, f"client-controlled value from {name}()", "RequestData")
        if kind.endswith((".Context", ".Ctx")) and name in BINDERS and args:
            taint = interp.source(frame, node, f"request data bound by {name}()").taint
            self._taint_target(taint, first)
            return Value()
        if name in ("Decode", "DecodeElement") and kind == "Decoder" and args:
            if receiver.taint is not None:
                self._taint_target(receiver.taint, first)
            return Value()
        tail = _tail(node.func)
        database = kind in SQL_TYPES or bool(DB_NAME.search(tail))
        if name in SQL_METHODS and database and len(args) > SQL_METHODS[name]:
            interp.sink("sqli", args[SQL_METHODS[name]], node, frame, certain=kind in SQL_TYPES)
            return Value(origin="gorm.DB" if kind == "gorm.DB" else None)
        if name in GORM_CLAUSES and database and first is not None and first.items is None:
            interp.sink("sqli", first, node, frame, certain=kind in SQL_TYPES)
            return Value(origin="gorm.DB")
        if name == "Header" and not args:
            return Value(origin="http.Header")
        if kind == "http.ResponseWriter":
            if name == "Write" and not frame.notes.get("plain_response"):
                interp.sink("xss", args, node, frame)
            return Value()
        if kind == "http.Header" and name in ("Set", "Add"):
            text = " ".join(str(a.const) for a in args if a.known and isinstance(a.const, str)).lower()
            if "content-type" in text and any(t in text for t in ("json", "plain", "octet", "csv", "pdf")):
                frame.notes["plain_response"] = True
            return Value()
        if kind.endswith((".Context", ".Ctx")):
            if name == "Redirect" and args:
                interp.sink("redirect", args[-1], node, frame)
                return Value()
            if name in ("File", "FileAttachment", "SendFile") and args:
                interp.sink("path", first, node, frame)
                return Value()
        if name == "Parse" and tail.lower() in ("template", "tmpl", "t") and len(args) == 1 \
                and "template" in frame.module.imports:
            interp.sink("ssti", first, node, frame)
            return Value()
        if kind == "url.URL" and name == "Query":
            return interp.derived([receiver], "RequestData")
        if name in ("WriteString", "WriteByte", "WriteRune") and receiver.qual is None and args:
            receiver.taint = join_taint(receiver.taint, interp.derived(args).taint)
            return Value()
        return None
