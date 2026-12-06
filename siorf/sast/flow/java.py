"""
Java: tree-sitter syntax tree -> ``ir``, and what the JDK, the Servlet API,
Spring, JAX-RS and common escaping libraries do with data.

Receivers are matched by simple type name when the declared type is known and by
distinctive method names when it is not.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from siorf.sast.flow.interp import MAX_ITEMS, MAX_STRING, Library
from siorf.sast.flow.ir import Class, Function, Module, Node, Param
from siorf.sast.pytaint.values import Value, join, join_taint

LANGUAGE = "Java"

# ---------------------------------------------------------------------- frontend

_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "'": "'", "\\": "\\", "0": "\0"}


class _Lower:
    def __init__(self, module: Module):
        self.module = module

    @staticmethod
    def text(node) -> str:
        return node.text.decode("utf-8", "replace") if node is not None else ""

    @staticmethod
    def named(node) -> list:
        return [c for c in node.named_children if c.type not in ("line_comment", "block_comment")] \
            if node is not None else []

    def type_name(self, node) -> Optional[str]:
        """The simple name of a type ("java.util.List<String>" -> "List", "String[]" -> "String[]")."""
        if node is None:
            return None
        kind = node.type
        if kind == "generic_type":
            return self.type_name(self.named(node)[0])
        if kind == "array_type":
            return f"{self.type_name(node.child_by_field_name('element'))}[]"
        text = self.text(node)
        if "." in text and kind == "scoped_type_identifier":
            parts = text.split("<")[0].split(".")
            self.module.imports.setdefault(parts[-1], ".".join(parts))
            return parts[-1]
        return None if text == "var" else text

    # -------------------------------------------------------------- declarations

    def program(self, root) -> None:
        for child in self.named(root):
            if child.type == "package_declaration":
                self.module.package = self.text(self.named(child)[-1])
            elif child.type == "import_declaration":
                qualified = self.text(self.named(child)[0])
                if any(c.type == "asterisk" for c in child.children):
                    self.module.wildcards.append(qualified)
                else:
                    self.module.imports[qualified.split(".")[-1]] = qualified
            else:
                self.declaration(child)

    def declaration(self, node) -> None:
        if node.type in ("class_declaration", "interface_declaration", "enum_declaration", "record_declaration"):
            self.class_(node)

    def annotations(self, node) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for child in node.children:
            if child.type == "modifiers":
                for item in child.named_children:
                    if item.type in ("marker_annotation", "annotation"):
                        name = self.text(item.child_by_field_name("name")).split(".")[-1]
                        out[name] = self.text(item.child_by_field_name("arguments"))
        return out

    def is_static(self, node) -> bool:
        return any(c.type == "modifiers" and any(m.type == "static" for m in c.children) for c in node.children)

    def class_(self, node, anonymous_base: Optional[str] = None, body=None) -> Class:
        name = self.text(node.child_by_field_name("name")) if anonymous_base is None \
            else f"{anonymous_base}${node.start_point[0] + 1}"
        bases: List[str] = [anonymous_base] if anonymous_base else []
        if anonymous_base is None:
            for field in ("superclass", "interfaces"):
                holder = node.child_by_field_name(field)
                if holder is not None:
                    stack = self.named(holder)
                    while stack:
                        item = stack.pop(0)
                        if item.type == "type_list":
                            stack = self.named(item) + stack
                        else:
                            bases.append(self.type_name(item) or "")
        cls = Class(name, self.module, node.start_point[0] + 1, bases,
                    self.annotations(node) if anonymous_base is None else {},
                    interface=node.type == "interface_declaration")
        self.module.classes.append(cls)
        body = body if body is not None else node.child_by_field_name("body")
        members = self.named(body)
        for member in list(members):
            if member.type == "enum_body_declarations":
                members.extend(self.named(member))
        for member in members:
            if member.type in ("method_declaration", "constructor_declaration"):
                self.method(member, cls)
            elif member.type == "field_declaration":
                cls.fields.extend(self.variables(member))
            else:
                self.declaration(member)
        return cls

    def method(self, node, cls: Class) -> None:
        constructor = node.type == "constructor_declaration"
        name = "<init>" if constructor else self.text(node.child_by_field_name("name"))
        params: List[Param] = []
        for item in self.named(node.child_by_field_name("parameters")):
            if item.type == "formal_parameter":
                params.append(Param(self.text(item.child_by_field_name("name")),
                                    self.type_name(item.child_by_field_name("type")), self.annotations(item)))
            elif item.type == "spread_parameter":
                parts = self.named(item)
                declarator = parts[-1]
                params.append(Param(self.text(declarator.child_by_field_name("name") or declarator),
                                    None, variadic=True))
        body = node.child_by_field_name("body")
        function = Function(name, params, self.block(body) if body is not None else None,
                            node.start_point[0] + 1, self.module, cls, self.annotations(node),
                            self.is_static(node), self.type_name(node.child_by_field_name("type")))
        cls.methods.setdefault(name, []).append(function)
        if function.body is not None:
            self.module.functions.append(function)

    def variables(self, node) -> List[Node]:
        type_name = self.type_name(node.child_by_field_name("type"))
        out = []
        for declarator in node.children_by_field_name("declarator"):
            value = declarator.child_by_field_name("value")
            name = self.text(declarator.child_by_field_name("name"))
            declared = type_name
            if declarator.child_by_field_name("dimensions") is not None:
                declared = f"{type_name}[]"
            out.append(Node("var", declarator.start_point[0] + 1, name=name, type=declared,
                            value=self.expression(value) if value is not None else None))
        return out

    # -------------------------------------------------------------- statements

    def block(self, node) -> List[Node]:
        if node is None:
            return []
        if node.type not in ("block", "constructor_body"):
            return self.statement(node)
        out: List[Node] = []
        for child in self.named(node):
            out.extend(self.statement(child))
        return out

    def statement(self, node) -> List[Node]:
        kind, line = node.type, node.start_point[0] + 1
        field = node.child_by_field_name
        if kind in ("local_variable_declaration",):
            return self.variables(node)
        if kind == "expression_statement":
            return [Node("expr", line, value=self.expression(self.named(node)[0]))]
        if kind in ("block", "constructor_body"):
            return self.block(node)
        if kind == "if_statement":
            return [Node("if", line, test=self.expression(field("condition")), body=self.block(field("consequence")),
                         orelse=self.block(field("alternative")))]
        if kind in ("while_statement", "do_statement"):
            return [Node("loop", line, test=self.expression(field("condition")), body=self.block(field("body")),
                         post=kind == "do_statement")]
        if kind == "for_statement":
            init: List[Node] = []
            for item in node.children_by_field_name("init"):
                if item.type == "local_variable_declaration":
                    init.extend(self.variables(item))
                else:
                    init.append(Node("expr", line, value=self.expression(item)))
            update = [Node("expr", line, value=self.expression(u)) for u in node.children_by_field_name("update")]
            condition = field("condition")
            return [Node("loop", line, init=init, update=update, body=self.block(field("body")),
                         test=self.expression(condition) if condition is not None else None)]
        if kind == "enhanced_for_statement":
            return [Node("foreach", line, target=Node("name", line, id=self.text(field("name"))),
                         iterable=self.expression(field("value")), body=self.block(field("body")))]
        if kind in ("switch_expression", "switch_statement"):
            return [self.switch(node)]
        if kind == "return_statement":
            parts = self.named(node)
            return [Node("return", line, value=self.expression(parts[0]) if parts else None)]
        if kind == "yield_statement":
            return [Node("expr", line, value=self.expression(self.named(node)[0]))]
        if kind == "throw_statement":
            return [Node("throw", line, value=self.expression(self.named(node)[0]))]
        if kind in ("break_statement", "continue_statement"):
            return [Node(kind.split("_")[0], line)]
        if kind in ("try_statement", "try_with_resources_statement"):
            return [self.try_(node)]
        if kind in ("synchronized_statement", "labeled_statement"):
            return self.block(self.named(node)[-1])
        if kind in ("class_declaration", "record_declaration", "interface_declaration", "enum_declaration"):
            self.class_(node)
        if kind == "explicit_constructor_invocation":
            return [Node("expr", line, value=Node("unknown", line, children=[
                self.expression(a) for a in self.named(field("arguments"))]))]
        return []

    def switch(self, node) -> Node:
        line = node.start_point[0] + 1
        cases = []
        for group in self.named(node.child_by_field_name("body")):
            labels: Optional[list] = []
            body: List[Node] = []
            for child in self.named(group):
                if child.type == "switch_label":
                    values = self.named(child)
                    if not values:
                        labels = None
                    elif labels is not None:
                        labels.extend(self.expression(v) for v in values)
                else:
                    body.extend(self.statement(child))
            falls = group.type == "switch_block_statement_group"
            if falls and body and body[-1].kind == "break":
                body, falls = body[:-1], False
            cases.append((labels, body, falls))
        return Node("switch", line, subject=self.expression(node.child_by_field_name("condition")), cases=cases)

    def try_(self, node) -> Node:
        line = node.start_point[0] + 1
        body: List[Node] = []
        resources = node.child_by_field_name("resources")
        for resource in self.named(resources):
            value = resource.child_by_field_name("value")
            if value is not None:
                body.append(Node("var", line, name=self.text(resource.child_by_field_name("name")),
                                 type=self.type_name(resource.child_by_field_name("type")),
                                 value=self.expression(value)))
        body.extend(self.block(node.child_by_field_name("body")))
        handlers, final = [], []
        for child in self.named(node):
            if child.type == "catch_clause":
                parameter = next((c for c in self.named(child) if c.type == "catch_formal_parameter"), None)
                handlers.append((self.text(parameter.child_by_field_name("name")) if parameter else None,
                                 self.block(child.child_by_field_name("body"))))
            elif child.type == "finally_clause":
                final = self.block(self.named(child)[0])
        return Node("try", line, body=body, handlers=handlers, final=final)

    # -------------------------------------------------------------- expressions

    def string(self, node) -> str:
        out = []
        for child in node.named_children:
            text = self.text(child)
            if child.type == "escape_sequence":
                out.append(_ESCAPES.get(text[1:2], text))
            else:
                out.append(text)
        return "".join(out)[:MAX_STRING]

    def expression(self, node) -> Node:
        if node is None:
            return Node("lit", 0)
        kind, line = node.type, node.start_point[0] + 1
        field = node.child_by_field_name
        if kind == "parenthesized_expression":
            return self.expression(self.named(node)[0])
        if kind == "identifier":
            return Node("name", line, id=self.text(node))
        if kind == "this":
            return Node("this", line)
        if kind == "string_literal":
            return Node("lit", line, value=self.string(node), type="String")
        if kind == "character_literal":
            text = self.text(node)[1:-1]
            return Node("lit", line, value=_ESCAPES.get(text[1:2], text) if text.startswith("\\") else text,
                        type="char")
        if kind.endswith("integer_literal"):
            raw = self.text(node).rstrip("lL").replace("_", "")
            try:
                value = int(raw, 8) if len(raw) > 1 and raw[0] == "0" and raw[1].isdigit() else int(raw, 0)
            except ValueError:
                return Node("lit", line)
            return Node("lit", line, value=value)
        if kind in ("true", "false"):
            return Node("lit", line, value=kind == "true")
        if kind == "null_literal":
            return Node("lit", line, value=None)
        if kind == "binary_expression":
            return Node("binop", line, op=self.text(field("operator")), left=self.expression(field("left")),
                        right=self.expression(field("right")))
        if kind == "unary_expression":
            return Node("unary", line, op=self.text(field("operator")), value=self.expression(field("operand")))
        if kind == "update_expression":
            return Node("unary", line, op="++", value=self.expression(self.named(node)[0]))
        if kind == "ternary_expression":
            return Node("ternary", line, test=self.expression(field("condition")),
                        then=self.expression(field("consequence")), other=self.expression(field("alternative")))
        if kind == "assignment_expression":
            return Node("assign", line, target=self.expression(field("left")),
                        value=self.expression(field("right")), op=self.text(field("operator")))
        if kind == "field_access":
            text = self.text(node)
            obj = field("object")
            # A fully qualified type name such as java.io.File or org.owasp.esapi.ESAPI.
            parts = "".join(text.split()).split(".")
            if len(parts) > 2 and parts[-1][:1].isupper() and all(p[:1].islower() for p in parts[:-1]):
                self.module.imports.setdefault(parts[-1], ".".join(parts))
                return Node("name", line, id=parts[-1])
            return Node("field", line, obj=self.expression(obj), name=self.text(field("field")))
        if kind == "array_access":
            return Node("index", line, obj=self.expression(field("array")), key=self.expression(field("index")))
        if kind == "method_invocation":
            obj = field("object")
            name = field("name")
            return Node("call", name.start_point[0] + 1 if obj is None else line,
                        func=self.expression(obj) if obj is not None else None, name=self.text(name),
                        args=[self.expression(a) for a in self.named(field("arguments"))])
        if kind == "object_creation_expression":
            type_name = self.type_name(field("type"))
            arguments = [self.expression(a) for a in self.named(field("arguments"))]
            anonymous = next((c for c in self.named(node) if c.type == "class_body"), None)
            if anonymous is not None:
                cls = self.class_(node, anonymous_base=type_name, body=anonymous)
                return Node("new", line, type=cls.name, args=arguments)
            return Node("new", line, type=type_name, args=arguments)
        if kind == "array_creation_expression":
            value = field("value")
            type_name = f"{self.type_name(field('type'))}[]"
            if value is not None:
                inner = self.expression(value)
                inner.f["type"] = type_name
                return inner
            return Node("seq", line, items=[], type=type_name)
        if kind == "array_initializer":
            return Node("seq", line, items=[self.expression(c) for c in self.named(node)])
        if kind == "cast_expression":
            return Node("cast", line, type=self.type_name(field("type")), value=self.expression(field("value")))
        if kind == "instanceof_expression":
            return Node("unknown", line, children=[])
        if kind == "lambda_expression":
            parameters = field("parameters")
            if parameters.type == "identifier":
                params = [Param(self.text(parameters))]
            else:
                params = [Param(self.text(p.child_by_field_name("name") or p),
                                self.type_name(p.child_by_field_name("type"))) for p in self.named(parameters)]
            body = field("body")
            statements = self.block(body) if body.type == "block" \
                else [Node("return", line, value=self.expression(body))]
            return Node("lambda", line, function=Function("lambda", params, statements, line, self.module))
        if kind == "switch_expression":
            switch = self.switch(node)
            children = [switch.subject]
            for _labels, body, _falls in switch.cases:
                children.extend(s.value for s in body if s.kind in ("expr", "return") and s.value is not None)
            return Node("unknown", line, children=children)
        if kind in ("class_literal", "method_reference"):
            return Node("lit", line)
        return Node("unknown", line, children=[self.expression(c) for c in self.named(node)])


def parse(path: str, source: str) -> Module:
    import tree_sitter
    import tree_sitter_java

    parser = tree_sitter.Parser(tree_sitter.Language(tree_sitter_java.language()))
    tree = parser.parse(source.encode("utf-8"))
    module = Module(path, source, LANGUAGE)
    module.has_errors = tree.root_node.has_error
    _Lower(module).program(tree.root_node)
    return module


# ---------------------------------------------------------------------- library

REQUEST_TYPES = {"HttpServletRequest", "ServletRequest", "HttpServletRequestWrapper", "MultipartHttpServletRequest",
                 "ServerHttpRequest", "HttpRequest", "WebRequest", "NativeWebRequest"}
# Request methods whose result the client controls.
REQUEST_METHODS = {
    "getParameter", "getParameterValues", "getParameterMap", "getParameterNames", "getHeader", "getHeaders",
    "getHeaderNames", "getCookies", "getQueryString", "getPathInfo", "getPathTranslated", "getRequestURI",
    "getRequestURL", "getInputStream", "getReader", "getPart", "getParts",
}
# Names distinctive enough to count even when the receiver's type is unknown.
REQUEST_ONLY_METHODS = {"getParameter", "getParameterValues", "getParameterMap", "getQueryString", "getCookies"}
# Parameter annotations that bind client data.
BINDING_ANNOTATIONS = {
    "RequestParam", "PathVariable", "RequestBody", "RequestHeader", "CookieValue", "ModelAttribute", "MatrixVariable",
    "RequestPart", "QueryParam", "PathParam", "FormParam", "HeaderParam", "CookieParam", "MatrixParam",
}
MAPPING_ANNOTATIONS = {"RequestMapping", "GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping"}
SAFE_TYPES = {"int", "long", "short", "byte", "boolean", "double", "float", "Integer", "Long", "Short", "Boolean",
              "Double", "Float", "UUID", "BigDecimal", "BigInteger", "LocalDate", "LocalDateTime", "Instant"}

# method name -> kinds it makes the data safe for; "*" means all.
SANITIZERS = {
    **{n: ("xss",) for n in (
        "encodeForHTML", "encodeForHTMLAttribute", "encodeForJavaScript", "encodeForCSS", "escapeHtml",
        "escapeHtml3", "escapeHtml4", "htmlEscape", "escapeXml", "escapeXml10", "escapeXml11", "forHtml",
        "forHtmlContent", "forHtmlAttribute", "forJavaScript", "forUriComponent", "escapeEcmaScript",
        "escapeJavaScript", "forXml", "encodeForXML", "encodeForXMLAttribute")},
    "encodeForSQL": ("sqli",), "escapeSql": ("sqli",),
    "encodeForLDAP": ("ldapi",), "encodeForDN": ("ldapi",), "filterEncode": ("ldapi",), "escapeDN": ("ldapi",),
    "encodeForXPath": ("xpathi",),
    "encodeForOS": ("cmdi",),
}
# Results that cannot carry an injection string, whatever went in.
CLEAN_RESULTS = {
    "length", "size", "equals", "equalsIgnoreCase", "hashCode", "isEmpty", "isBlank", "indexOf", "lastIndexOf",
    "compareTo", "compareToIgnoreCase", "startsWith", "endsWith", "matches", "contains", "containsKey",
    "containsValue", "parseInt", "parseLong", "parseDouble", "parseFloat", "parseBoolean", "parseShort",
    "parseByte", "exists", "isFile", "isDirectory", "canRead",
}
SQL_ALWAYS = {"executeQuery", "executeUpdate", "executeLargeUpdate", "addBatch", "prepareStatement", "prepareCall",
              "nativeSQL", "createNativeQuery", "createSQLQuery"}
SQL_BY_TYPE = {
    "Statement": {"execute"}, "PreparedStatement": {"execute"}, "CallableStatement": {"execute"},
    "JdbcTemplate": {"query", "queryForObject", "queryForList", "queryForMap", "queryForRowSet", "queryForInt",
                     "queryForLong", "update", "execute", "batchUpdate", "queryForStream"},
    "NamedParameterJdbcTemplate": {"query", "queryForObject", "queryForList", "queryForMap", "queryForRowSet",
                                   "update", "execute", "batchUpdate"},
    "EntityManager": {"createQuery"}, "Session": {"createQuery"},
}
FILE_TYPES = {"File", "FileInputStream", "FileOutputStream", "FileReader", "FileWriter", "RandomAccessFile",
              "ZipFile", "PrintStream", "PrintWriter"}
FILES_METHODS = {"readAllBytes", "readAllLines", "readString", "lines", "newInputStream", "newOutputStream",
                 "newBufferedReader", "newBufferedWriter", "write", "writeString", "delete", "deleteIfExists",
                 "copy", "move", "createFile", "createDirectory", "createDirectories", "list", "walk"}
HTTP_CLIENT_METHODS = {"getForObject", "getForEntity", "postForObject", "postForEntity", "exchange"}
PRINT_METHODS = {"println", "print", "write", "printf", "format", "append"}
# Library types whose constructor simply wraps its argument.
WRAPPERS = FILE_TYPES | {"String", "URL", "URI", "ByteArrayInputStream", "InputStreamReader", "BufferedReader",
                         "BufferedInputStream", "ObjectInputStream", "StringReader", "ProcessBuilder"}
LIST_TYPES = {"List", "ArrayList", "LinkedList", "Vector", "Stack", "Deque", "ArrayDeque", "Queue", "Set",
              "HashSet", "LinkedHashSet", "TreeSet", "Collection"}
MAP_TYPES = {"Map", "HashMap", "LinkedHashMap", "TreeMap", "Hashtable", "ConcurrentHashMap", "Properties"}
BUILDERS = {"StringBuilder", "StringBuffer"}
# Static factory / getter results whose type later calls depend on.
RESULT_TYPES = {
    "getWriter": "ResponseWriter", "getOutputStream": "ResponseWriter", "getRuntime": "Runtime",
    "getSession": "HttpSession", "createStatement": "Statement", "prepareStatement": "PreparedStatement",
    "prepareCall": "CallableStatement", "getConnection": "Connection", "newXPath": "XPath",
    "getDirContext": "DirContext", "openConnection": "URLConnection",
}


class JavaLibrary(Library):
    language = LANGUAGE
    integer_division = True
    source_suffixes = (".java",)
    propagators = frozenset({
        "trim", "toString", "substring", "toLowerCase", "toUpperCase", "intern", "strip", "concat", "split", "join",
        "format", "valueOf", "copyValueOf", "getBytes", "toCharArray", "charAt", "decode", "decodeBase64",
        "encodeBase64", "getValue", "getName", "nextElement", "next", "iterator", "asList", "of", "toArray",
        "copyOf", "getOriginalFilename", "toPath", "toFile", "resolve", "getPath", "getAbsolutePath", "toURI",
    })

    def entry_value(self, interp, function: Function, param: Param) -> Value:
        bound = set(param.annotations) & BINDING_ANNOTATIONS
        mapped = set(function.annotations) & MAPPING_ANNOTATIONS
        # A Spring mapping method binds an unannotated String parameter from the query string.
        implicit = mapped and not param.annotations and param.type in ("String", "String[]")
        if (bound or implicit) and param.type not in SAFE_TYPES:
            node = Node("name", function.line)
            frame = _SourceFrame(function.module)
            return interp.source(frame, node, f"request parameter '{param.name}' of {function.name}()", param.type)
        return Value(origin=param.type)

    # -------------------------------------------------------------- calls

    def call(self, interp, frame, receiver, name, args, node):
        if receiver is None:
            return None
        project = isinstance(receiver.ref, Class)
        kind = (receiver.origin or (receiver.qual or "").split(".")[-1] or "")
        if name in SANITIZERS and (not project or not interp.methods_for(receiver.ref, name, len(args))):
            out = interp.derived(args or [receiver], "String")
            if out.taint is not None:
                out.taint = out.taint.clear(SANITIZERS[name])
            return out
        if project:
            return None
        # sources
        if name in REQUEST_METHODS and (kind in REQUEST_TYPES or (not receiver.origin and name in
                                                                  REQUEST_ONLY_METHODS)):
            return interp.source(frame, node, f"client-controlled data from {name}()", self._source_type(name))
        sink = self._sink(interp, frame, receiver, kind, name, args, node)
        if sink is not None:
            return sink
        modelled = self._model(interp, frame, receiver, kind, name, args, node)
        if modelled is not None:
            return modelled
        if name in CLEAN_RESULTS:
            return Value()
        if name in RESULT_TYPES:
            return interp.derived([receiver, *args], RESULT_TYPES[name])
        return None

    @staticmethod
    def _source_type(name: str) -> Optional[str]:
        return {"getCookies": "Cookie[]", "getHeader": "String", "getParameter": "String",
                "getParameterValues": "String[]", "getQueryString": "String"}.get(name)

    def _sink(self, interp, frame, receiver, kind, name, args, node) -> Optional[Value]:
        """Report dangerous uses; returns the call's result when the call is fully described here."""
        first = args[0] if args else None
        typed = bool(receiver.origin)  # an unknown receiver is judged by the method name only
        if name in SQL_ALWAYS or name in SQL_BY_TYPE.get(kind, ()) or (
                not receiver.origin and receiver.qual is None and name in ("batchUpdate", "queryForObject",
                                                                          "queryForList", "queryForMap")):
            interp.sink("sqli", first, node, frame, certain=typed)
            return Value(origin=RESULT_TYPES.get(name))
        if kind == "Runtime" and name == "exec" or (not receiver.origin and name == "exec" and args):
            interp.sink("cmdi", args, node, frame, certain=typed)
            return Value(origin="Process")
        if kind == "ProcessBuilder" and name in ("command", "directory"):
            interp.sink("cmdi", args, node, frame)
            return receiver
        if name == "search" and (kind.endswith("DirContext") or kind.endswith("LdapContext")
                                 or kind in ("Context", "LdapTemplate", "LDAPConnection")
                                 or (not receiver.origin and len(args) >= 3)):
            interp.sink("ldapi", args[:3], node, frame, certain=typed)
            return Value()
        if name in ("evaluate", "compile", "evaluateExpression") and kind == "XPath":
            interp.sink("xpathi", first, node, frame)
            return interp.derived([], "XPathExpression") if name == "compile" else Value()
        if kind == "HttpSession" and name in ("setAttribute", "putValue"):
            interp.sink("trustbound", args, node, frame)
            return Value()
        if kind == "ResponseWriter" and name in PRINT_METHODS:
            if not frame.notes.get("plain_response"):
                interp.sink("xss", args, node, frame)
            return receiver
        if name == "setContentType" and first is not None and first.known and isinstance(first.const, str):
            frame.notes["plain_response"] = not any(t in first.const.lower() for t in ("html", "xml", "svg"))
            return Value()
        if name == "sendRedirect":
            interp.sink("redirect", first, node, frame)
            return Value()
        if kind == "Files" and name in FILES_METHODS:
            interp.sink("path", args[:2] if name in ("copy", "move") else first, node, frame)
            return interp.derived([first])
        if (kind == "Paths" and name == "get") or (kind == "Path" and name == "of"):
            interp.sink("path", args, node, frame)
            return interp.derived(args, "Path")
        if kind in ("URL", "URLConnection") and name in ("openConnection", "openStream", "getContent"):
            interp.sink("ssrf", receiver, node, frame)
            return Value(origin=RESULT_TYPES.get(name))
        if kind in ("RestTemplate",) and name in HTTP_CLIENT_METHODS:
            interp.sink("ssrf", first, node, frame)
            return Value()
        if kind in ("ObjectInputStream", "XMLDecoder") and name in ("readObject", "readUnshared"):
            interp.sink("deser", receiver, node, frame)
            return Value()
        if kind in ("ScriptEngine",) and name == "eval":
            interp.sink("code", first, node, frame)
            return Value()
        if kind in ("SpelExpressionParser", "ExpressionParser") and name in ("parseExpression", "parseRaw"):
            interp.sink("code", first, node, frame)
            return interp.derived(args)
        return None

    def _model(self, interp, frame, receiver, kind, name, args, node) -> Optional[Value]:
        """Strings, builders and collections precisely enough to keep safe and unsafe parts apart."""
        if kind in BUILDERS:
            if name in ("append", "insert", "replace"):
                piece = args[-1] if args else Value()
                if receiver.known and piece.known and name == "append" and piece.taint is None:
                    receiver.const = (str(receiver.const) + str(piece.const))[:MAX_STRING]
                else:
                    receiver.const = Value().const
                receiver.taint = join_taint(receiver.taint, piece.deep_taint())
                return receiver
            if name == "toString":
                out = Value(receiver.taint, const=receiver.const, origin="String")
                return out
            return None
        if kind in LIST_TYPES:
            items = receiver.items
            if name in ("add", "addElement", "push", "offer", "addLast"):
                if isinstance(items, list) and len(args) == 1 and len(items) < MAX_ITEMS:
                    items.append(args[0])
                elif isinstance(items, list) and len(args) == 2 and self._position(args[0], items, end=True):
                    items.insert(args[0].const, args[1])
                else:
                    self._blur(interp, receiver, args)
                return Value(const=True)
            if name in ("get", "elementAt", "remove") and len(args) == 1:
                if isinstance(items, list) and self._position(args[0], items):
                    return items.pop(args[0].const) if name == "remove" else items[args[0].const]
                if items is not None:
                    return interp.element(receiver)
                return interp.derived([receiver])
            if name in ("addAll",):
                self._blur(interp, receiver, args)
                return Value()
            return None
        if kind in MAP_TYPES:
            items = receiver.items
            if name in ("put", "setProperty", "putIfAbsent") and len(args) == 2:
                if isinstance(items, dict) and args[0].known and len(items) < MAX_ITEMS:
                    items[args[0].const] = args[1]
                else:
                    self._blur(interp, receiver, args)
                return Value()
            if name in ("get", "getProperty", "getOrDefault", "remove") and args:
                if isinstance(items, dict) and args[0].known:
                    found = items.get(args[0].const)
                    if found is not None:
                        return found
                    return args[1] if len(args) > 1 else Value(const=None)
                if items is not None:
                    found = interp.element(receiver)
                else:
                    found = interp.derived([receiver])
                return join(found, args[1]) if len(args) > 1 else found
            return None
        # Constant string operations, so that conditions built from them can be decided.
        if receiver.known and receiver.taint is None and isinstance(receiver.const, str) \
                and all(a.known and a.taint is None for a in args):
            text, values = receiver.const, [a.const for a in args]
            try:
                if name == "charAt":
                    return Value(const=text[values[0]], origin="char")
                if name == "substring" and all(isinstance(v, int) and 0 <= v <= len(text) for v in values):
                    return Value(const=text[values[0]:values[1]] if len(values) > 1 else text[values[0]:],
                                 origin="String")
                if name == "length":
                    return Value(const=len(text))
                if name == "equals":
                    return Value(const=text == values[0])
            except (IndexError, TypeError, ValueError):
                return Value()
        if kind == "Cookie" and name in ("getValue", "getName"):
            return interp.derived([receiver], "String")
        return None

    @staticmethod
    def _position(value: Value, items: list, end: bool = False) -> bool:
        limit = len(items) + (1 if end else 0)
        return value.known and isinstance(value.const, int) and 0 <= value.const < limit

    @staticmethod
    def _blur(interp, receiver: Value, args: List[Value]) -> None:
        receiver.taint = join_taint(receiver.taint, interp.derived(args).taint)

    # -------------------------------------------------------------- construction

    def new(self, interp, frame, type_name, args, node):
        first = args[0] if args else None
        if type_name in BUILDERS:
            out = interp.derived(args, type_name)
            if not args or (first.known and isinstance(first.const, int)):
                out.const = ""
            elif first.known and first.taint is None:
                out.const = first.const
            return out
        if type_name in LIST_TYPES:
            out = Value(origin=type_name)
            out.items = []
            if args and not (first.known and isinstance(first.const, int)):
                out.items, out.taint = None, interp.derived(args).taint
            return out
        if type_name in MAP_TYPES and type_name != "Properties":
            out = Value(origin=type_name)
            out.items = {}
            return out
        if type_name in FILE_TYPES:
            # PrintWriter/PrintStream take a path only in their String and File forms.
            if type_name not in ("PrintWriter", "PrintStream") or (first is not None and first.origin in
                                                                   ("String", "File")):
                interp.sink("path", args[:2] if type_name == "File" else first, node, frame)
        if type_name == "ProcessBuilder":
            interp.sink("cmdi", args, node, frame)
        out = interp.derived(args, type_name)
        if type_name not in WRAPPERS:
            interp.unsure(out)
        return out


class _SourceFrame:
    """The part of a frame that ``source`` needs, for parameters bound before a frame exists."""

    def __init__(self, module: Module):
        self.module = module
