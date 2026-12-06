"""
What the Python taint engine knows about libraries: where untrusted data enters,
where it becomes dangerous and what makes it safe. Names are the dotted names a
call resolves to after imports ("import os.path as p; p.basename" is
"os.path.basename").
"""

from __future__ import annotations

ALL = "*"

# kind -> (CWE, category, severity, description)
KINDS = {
    "sqli": ("CWE-89", "sql_injection", "critical",
             "Untrusted input is built into an SQL statement. Use bound parameters."),
    "cmdi": ("CWE-78", "command_injection", "critical",
             "Untrusted input reaches an operating-system command. Pass a fixed program and an argument list."),
    "code": ("CWE-94", "code_injection", "critical",
             "Untrusted input is evaluated as code. Remove eval/exec on external data."),
    "ssti": ("CWE-1336", "template_injection", "critical",
             "Untrusted input becomes part of a template source. Pass it as a template variable instead."),
    "deser": ("CWE-502", "insecure_deserialization", "critical",
              "Untrusted input is deserialized by a format that can run code. Use JSON or a safe loader."),
    "path": ("CWE-22", "path_traversal", "high",
             "Untrusted input chooses a file path. Reduce it to a file name or check it stays inside a base folder."),
    "ssrf": ("CWE-918", "ssrf", "high",
             "Untrusted input chooses the address the server requests. Allow only known hosts."),
    "redirect": ("CWE-601", "open_redirect", "medium",
                 "Untrusted input chooses a redirect destination. Allow only known destinations."),
    "xss": ("CWE-79", "xss", "high",
            "Untrusted input is returned in an HTML response without escaping."),
    "ldapi": ("CWE-90", "ldap_injection", "high",
              "Untrusted input is built into an LDAP filter. Escape filter characters."),
    "xpathi": ("CWE-643", "xpath_injection", "high",
               "Untrusted input is built into an XPath expression. Use XPath variables."),
    "xxe": ("CWE-611", "xxe", "high",
            "Untrusted XML is parsed with external entities enabled."),
    "trustbound": ("CWE-501", "trust_boundary", "medium",
                   "Untrusted input is stored in the session, which later code is likely to trust."),
    "weakhash": ("CWE-328", "weak_hash", "medium",
                 "MD5/SHA-1 are broken for security use. Use SHA-256 or a password hash."),
    "weakrand": ("CWE-330", "weak_randomness", "low",
                 "The random module is predictable. Use the secrets module for security values."),
    "cookie": ("CWE-614", "insecure_cookie", "medium",
               "A cookie is set with secure=False, so it can travel over plain HTTP."),
}

# Attributes of a web request object that carry client-controlled data.
REQUEST_ATTRS = {
    "args", "form", "values", "headers", "cookies", "json", "data", "files", "query_string",
    "get_json", "get_data", "full_path", "referrer", "host", "stream", "view_args",
    "GET", "POST", "META", "body", "COOKIES", "FILES", "query_params", "path_params",
}
REQUEST_NAMES = {"flask.request", "bottle.request"}
REQUEST_ANNOTATIONS = {
    "flask.Request", "django.http.HttpRequest", "fastapi.Request", "starlette.requests.Request",
    "werkzeug.wrappers.Request",
}
# Local input (sys.argv, input()) is deliberately not a source: whoever types it
# already controls the process, and counting it buries the remote findings.
ROUTE_DECORATORS = {"route", "get", "post", "put", "patch", "delete", "websocket", "api_route"}

# Parameter annotations that cannot carry an injection string.
SAFE_ANNOTATIONS = {"int", "float", "bool", "uuid.UUID", "datetime.date", "datetime.datetime", "decimal.Decimal"}

# Calls whose result is safe: ALL kinds, or the listed ones.
SANITIZERS = {
    **{name: ALL for name in (
        "int", "float", "bool", "len", "ord", "hash", "abs", "round", "isinstance", "type", "id",
        "uuid.UUID", "decimal.Decimal", "hmac.new", "hmac.compare_digest",
    )},
    "html.escape": ("xss",), "markupsafe.escape": ("xss",), "flask.escape": ("xss",),
    "cgi.escape": ("xss",),
    # JSON responses, and templates rendered with auto-escaping, do not turn data into markup.
    "flask.jsonify": ("xss",), "flask.json.jsonify": ("xss",), "flask.render_template": ("xss",),
    "django.http.JsonResponse": ("xss",), "django.shortcuts.render": ("xss",),
    "django.template.loader.render_to_string": ("xss",), "bleach.clean": ("xss",), "django.utils.html.escape": ("xss",),
    "xml.sax.saxutils.escape": ("xss",), "urllib.parse.quote": ("xss",),
    "urllib.parse.quote_plus": ("xss",),
    "shlex.quote": ("cmdi",), "pipes.quote": ("cmdi",),
    "os.path.basename": ("path",), "werkzeug.utils.secure_filename": ("path",),
    "ldap.filter.escape_filter_chars": ("ldapi",), "ldap3.utils.conv.escape_filter_chars": ("ldapi",),
    "ldap.dn.escape_dn_chars": ("ldapi",), "ldap3.utils.dn.escape_rdn": ("ldapi",),
}
# Calls known to hand their input on unchanged enough that a path through them
# stays proven. ("replace" is left out: it is often a home-made sanitiser.)
PROPAGATORS = {
    "str", "bytes", "format", "format_map", "strip", "lstrip", "rstrip", "lower", "upper", "title", "capitalize",
    "casefold", "join", "split", "rsplit", "splitlines", "partition", "rpartition", "encode", "decode", "get",
    "getlist", "get_json", "get_data", "pop", "keys", "values", "items", "unquote", "unquote_plus", "b64decode",
    "b64encode", "urlsafe_b64decode", "loads", "dumps", "list", "dict", "tuple", "set", "sorted", "reversed",
    "next", "iter", "copy", "deepcopy", "read", "readline", "expandtabs", "zfill", "ljust", "rjust", "center",
}
NORMALIZERS = {"os.path.realpath", "os.path.abspath", "os.path.normpath"}

# Dotted call name -> (kind, positional index, keyword names) of the dangerous argument.
SINK_CALLS = {
    "os.system": ("cmdi", 0, ("command",)), "os.popen": ("cmdi", 0, ("cmd",)),
    "subprocess.getoutput": ("cmdi", 0, ("cmd",)), "subprocess.getstatusoutput": ("cmdi", 0, ("cmd",)),
    "commands.getoutput": ("cmdi", 0, ()), "commands.getstatusoutput": ("cmdi", 0, ()),
    "asyncio.create_subprocess_shell": ("cmdi", 0, ("cmd",)),
    "eval": ("code", 0, ()), "exec": ("code", 0, ()),
    "pickle.loads": ("deser", 0, ("data",)), "pickle.load": ("deser", 0, ("file",)),
    "cPickle.loads": ("deser", 0, ()), "dill.loads": ("deser", 0, ()), "dill.load": ("deser", 0, ()),
    "marshal.loads": ("deser", 0, ()), "jsonpickle.decode": ("deser", 0, ("string",)),
    "yaml.unsafe_load": ("deser", 0, ("stream",)), "yaml.full_load": ("deser", 0, ("stream",)),
    "open": ("path", 0, ("file",)), "io.open": ("path", 0, ("file",)), "codecs.open": ("path", 0, ("filename",)),
    "os.open": ("path", 0, ("path",)), "os.remove": ("path", 0, ("path",)), "os.unlink": ("path", 0, ("path",)),
    "os.rmdir": ("path", 0, ("path",)), "os.mkdir": ("path", 0, ("path",)),
    "os.makedirs": ("path", 0, ("name",)), "os.listdir": ("path", 0, ("path",)),
    "os.scandir": ("path", 0, ("path",)), "os.rename": ("path", 0, ("src",)),
    "shutil.rmtree": ("path", 0, ("path",)), "shutil.copy": ("path", 0, ("src",)),
    "shutil.copyfile": ("path", 0, ("src",)), "shutil.move": ("path", 0, ("src",)),
    "flask.send_file": ("path", 0, ("path_or_file", "filename_or_fp")),
    "requests.get": ("ssrf", 0, ("url",)), "requests.post": ("ssrf", 0, ("url",)),
    "requests.put": ("ssrf", 0, ("url",)), "requests.delete": ("ssrf", 0, ("url",)),
    "requests.head": ("ssrf", 0, ("url",)), "requests.patch": ("ssrf", 0, ("url",)),
    "requests.request": ("ssrf", 1, ("url",)),
    "httpx.get": ("ssrf", 0, ("url",)), "httpx.post": ("ssrf", 0, ("url",)),
    "httpx.request": ("ssrf", 1, ("url",)),
    "urllib.request.urlopen": ("ssrf", 0, ("url",)), "urllib.request.Request": ("ssrf", 0, ("url",)),
    "urllib2.urlopen": ("ssrf", 0, ("url",)),
    "flask.redirect": ("redirect", 0, ("location",)), "werkzeug.utils.redirect": ("redirect", 0, ("location",)),
    "django.shortcuts.redirect": ("redirect", 0, ("to",)),
    "django.http.HttpResponseRedirect": ("redirect", 0, ("redirect_to",)),
    "django.http.HttpResponsePermanentRedirect": ("redirect", 0, ("redirect_to",)),
    "starlette.responses.RedirectResponse": ("redirect", 0, ("url",)),
    "fastapi.responses.RedirectResponse": ("redirect", 0, ("url",)),
    "flask.render_template_string": ("ssti", 0, ("source",)), "jinja2.Template": ("ssti", 0, ("source",)),
    "flask.make_response": ("xss", 0, ()), "django.http.HttpResponse": ("xss", 0, ("content",)),
    "markupsafe.Markup": ("xss", 0, ()), "flask.Markup": ("xss", 0, ()),
    "django.utils.safestring.mark_safe": ("xss", 0, ("s",)),
    "fastapi.responses.HTMLResponse": ("xss", 0, ("content",)),
    "starlette.responses.HTMLResponse": ("xss", 0, ("content",)),
    "sqlalchemy.text": ("sqli", 0, ("text",)), "sqlalchemy.sql.text": ("sqli", 0, ("text",)),
    "lxml.etree.XPath": ("xpathi", 0, ("path",)), "elementpath.select": ("xpathi", 1, ("path",)),
    "elementpath.iter_select": ("xpathi", 1, ("path",)),
}

# subprocess functions: dangerous only through a shell or a tainted program name.
SUBPROCESS_CALLS = {
    "subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.Popen",
}
EXEC_CALLS = {f"os.{base}{suffix}" for base in ("exec", "spawn") for suffix in
              ("l", "le", "lp", "lpe", "v", "ve", "vp", "vpe")}
SHELLS = {"sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}

# Database reads return stored rows, not the arguments they were looked up with.
DB_RESULT_METHODS = {"execute", "executemany", "fetchone", "fetchall", "fetchmany", "fetchrow", "fetch",
                     "fetchval", "find_one", "scalar", "scalar_one", "scalar_one_or_none"}

# Method name -> kind, for receivers whose type is usually unknown statically.
SINK_METHODS = {
    "execute": "sqli", "executemany": "sqli", "executescript": "sqli",
    "search_s": "ldapi", "search_ext_s": "ldapi", "search_st": "ldapi",
    "xpath": "xpathi",
}
# Method name -> (kind, receiver origin prefixes, positional index).
TYPED_SINK_METHODS = {
    "search": ("ldapi", ("ldap",), 1),
    "find": ("xpathi", ("xml.", "lxml.", "elementpath", "defusedxml."), 0),
    "findall": ("xpathi", ("xml.", "lxml.", "elementpath", "defusedxml."), 0),
    "findtext": ("xpathi", ("xml.", "lxml.", "elementpath", "defusedxml."), 0),
    "iterfind": ("xpathi", ("xml.", "lxml.", "elementpath", "defusedxml."), 0),
    "raw": ("sqli", ("django.",), 0),
}
# Path-object methods that touch the file system.
PATH_METHODS = {
    "open", "read_text", "read_bytes", "write_text", "write_bytes", "unlink", "rmdir", "mkdir", "iterdir", "touch",
    "exists", "is_file", "is_dir", "stat", "glob", "rglob",
}
PATH_CONSTRUCTORS = {"pathlib.Path", "pathlib.PurePath", "pathlib.PosixPath", "pathlib.PurePosixPath"}

XML_PARSE_CALLS = {
    "xml.dom.minidom.parseString", "xml.dom.minidom.parse", "xml.dom.pulldom.parseString",
    "xml.dom.pulldom.parse", "xml.sax.parseString", "xml.sax.parse", "lxml.etree.fromstring",
    "lxml.etree.parse", "lxml.etree.XML", "xml.etree.ElementTree.fromstring", "xml.etree.ElementTree.parse",
}
EXTERNAL_ENTITY_FEATURES = {
    "xml.sax.handler.feature_external_ges", "xml.sax.handler.feature_external_pes",
    "xml.sax.saxutils.feature_external_ges",
}

WEAK_HASH_CALLS = {"hashlib.md5", "hashlib.sha1", "Crypto.Hash.MD5.new", "Crypto.Hash.SHA1.new",
                   "Cryptodome.Hash.MD5.new", "Cryptodome.Hash.SHA1.new"}
WEAK_HASH_NAMES = {"md5", "sha1", "sha-1", "md4"}
# Words around a random.* call that suggest the value guards something.
SECURITY_WORDS = (r"token|secret|passw|passcode|otp|nonce|salt|session|cookie|auth|csrf|api_?key|"
                  r"private_?key|reset|verif|remember|credential|captcha|signature")
WEAK_RANDOM_CALLS = {f"random.{name}" for name in (
    "random", "randint", "randrange", "choice", "choices", "getrandbits", "randbytes", "uniform",
    "sample", "normalvariate", "gauss", "triangular", "betavariate", "expovariate",
)}
