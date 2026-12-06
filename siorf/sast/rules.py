"""
SAST Rules - real vulnerability-class pattern matching, per language.

Every rule is line-based regex matching on file content, mirroring
siorf/code_audit/detectors.py's rule-per-method shape. This is static
pattern matching, not dataflow/taint proof - findings carry a `confidence`
level and are phrased as "possible X", since a regex cannot prove a value
actually flows from an untrusted source to the flagged sink.

Rule coverage (CWE-mapped): SQL injection (CWE-89), command injection
(CWE-78), path traversal (CWE-22), SSRF (CWE-918), insecure deserialization
(CWE-502), XSS sinks (CWE-79), hardcoded cryptographic keys/weak crypto
(CWE-321/CWE-327), insecure random for security purposes (CWE-330),
integer overflow (CWE-190), unchecked buffer/array bounds (CWE-120/787/129),
use-after-free-adjacent resource reuse (CWE-416/CWE-672), TOCTOU race
conditions (CWE-367), tainted-flow-to-dangerous-sink (CWE-20/CWE-94).

The last five categories above are inherently cross-line bug classes (a
"first" event - free/check/taint-source - followed by a "second" event -
reuse/use/sink - a few lines later). Plain single-line regex can't see
that relationship, so those categories use `WindowRule` / `scan_lines`'s
lookback pass instead of a single-line `Rule`. This is identifier-name
matching within a short window, not real scope/liveness/dataflow
analysis: it will miss cases separated by a conditional branch or
reassignment, and can false-positive when a name is reused for something
unrelated a few lines later. Confidence is kept low for these rules
accordingly.
"""

import re
from typing import Callable, List, NamedTuple, Optional

from siorf.sast.models import SASTFinding


class Rule(NamedTuple):
    rule_id: str
    cwe: str
    category: str
    severity: str
    confidence: str
    pattern: "re.Pattern[str]"
    description: str
    languages: frozenset  # empty frozenset = applies to all languages


def _rule(rule_id, cwe, category, severity, confidence, regex, description, languages=()):
    return Rule(
        rule_id=rule_id, cwe=cwe, category=category, severity=severity,
        confidence=confidence, pattern=re.compile(regex), description=description,
        languages=frozenset(languages),
    )


class WindowRule(NamedTuple):
    """A two-part rule: `first_pattern` anchors a "first" event (free/check/
    taint-source) with one capture group (the identifier), `second_template`
    is a format string (with a `{name}` placeholder) searched for in the
    following `lookback_lines` lines. See module docstring for the
    precision caveats of this approach."""
    rule_id: str
    cwe: str
    category: str
    severity: str
    confidence: str
    first_pattern: "re.Pattern[str]"
    second_template: str
    description: str
    languages: frozenset
    lookback_lines: int = 3


def _window_rule(
    rule_id, cwe, category, severity, confidence,
    first_regex, second_regex_template, description, languages=(), lookback_lines=3,
):
    return WindowRule(
        rule_id=rule_id, cwe=cwe, category=category, severity=severity,
        confidence=confidence, first_pattern=re.compile(first_regex),
        second_template=second_regex_template, description=description,
        languages=frozenset(languages), lookback_lines=lookback_lines,
    )


# Absence-of-sanitizer gate for window rules: if any line between the first
# and second match contains one of these hints, the window rule does not
# fire. This is a denylist-negation, not real sanitizer tracking - it only
# suppresses the finding when a sanitizer-looking call is textually present
# in between, it does not confirm the sanitizer actually applies to the
# tainted value.
_SANITIZER_HINTS = re.compile(
    r"\b(?:escape|sanitize|validate|quote|shlex\.quote|html\.escape|"
    r"parameteriz|whitelist|allow[_-]?list|re\.match|isinstance)\b",
    re.IGNORECASE,
)


# --- SQL injection (CWE-89) ---------------------------------------------
_SQL_INJECTION_RULES = [
    _rule(
        "python_string_format_sql", "CWE-89", "sql_injection", "high", "medium",
        # Negated character classes ([^"']*, [^{}"']*) instead of '.*...​.*' on
        # the same branch - bounds each span to non-quote/non-brace content so
        # the engine can't backtrack across overlapping positions on long lines.
        r"(?:execute|executemany|raw)\s*\(\s*(?:f[\"']|"
        r"[\"'][^\"']*%s[^\"']*[\"']\s*%|"
        r"[\"'][^{}\"']*\{[^{}\"']*\}[\"']\.format)",
        "SQL query built via string formatting/f-string/%-interpolation instead of parameterized "
        "query placeholders - if any interpolated value is user-controlled, this is SQL injection.",
        languages=("Python",),
    ),
    _rule(
        "python_string_concat_sql", "CWE-89", "sql_injection", "high", "medium",
        r"(?:execute|executemany)\s*\(\s*[\"'].*[\"']\s*\+",
        "SQL query built via string concatenation instead of parameterized query placeholders.",
        languages=("Python",),
    ),
    _rule(
        "js_template_literal_sql", "CWE-89", "sql_injection", "high", "medium",
        r"(?:query|execute)\s*\(\s*`[^`]*\$\{[^}]+\}[^`]*`",
        "SQL query built via a template literal with interpolation instead of a parameterized "
        "query - if the interpolated value is user-controlled, this is SQL injection.",
        languages=("JavaScript", "TypeScript"),
    ),
    _rule(
        "java_string_concat_sql", "CWE-89", "sql_injection", "high", "medium",
        r"(?:createStatement|executeQuery|executeUpdate)\s*\([^)]*\+",
        "SQL query built via string concatenation - use PreparedStatement with bound parameters.",
        languages=("Java",),
    ),
    _rule(
        "php_string_interp_sql", "CWE-89", "sql_injection", "high", "medium",
        r"(?:mysqli?_query|->query|->exec)\s*\(\s*[\"'].*\$\w+",
        "SQL query with a directly interpolated PHP variable - use prepared statements "
        "(mysqli/PDO bound parameters) instead.",
        languages=("PHP",),
    ),
    _rule(
        "ruby_string_interp_sql", "CWE-89", "sql_injection", "high", "medium",
        r"\.(?:where|find_by_sql|execute)\s*\(\s*[\"'].*#\{",
        "SQL/ActiveRecord query with string interpolation - use parameterized "
        "`where(\"col = ?\", value)` form instead of interpolating into the query string.",
        languages=("Ruby",),
    ),
    _rule(
        "go_sprintf_sql", "CWE-89", "sql_injection", "high", "medium",
        r"(?:db\.(?:Query|Exec|QueryRow))\s*\(\s*fmt\.Sprintf",
        "SQL query built via fmt.Sprintf instead of placeholder args - use db.Query(query, args...) "
        "with '?'/'$1' placeholders instead of formatting values into the query string.",
        languages=("Go",),
    ),
]

# --- Command injection (CWE-78) -----------------------------------------
_COMMAND_INJECTION_RULES = [
    _rule(
        "python_shell_true", "CWE-78", "command_injection", "critical", "medium",
        r"subprocess\.(?:call|run|Popen|check_call|check_output)\s*\([^)]*shell\s*=\s*True",
        "subprocess invoked with shell=True - if any part of the command string is "
        "user-controlled, this allows arbitrary shell command injection.",
        languages=("Python",),
    ),
    _rule(
        "python_os_system", "CWE-78", "command_injection", "critical", "medium",
        r"os\.(?:system|popen)\s*\(\s*(?:f[\"']|[\"'].*\+|[\"'].*%\s*\()",
        "os.system/os.popen called with a dynamically built command string - user-controlled "
        "input reaching this sink allows arbitrary command execution.",
        languages=("Python",),
    ),
    _rule(
        "js_child_process_exec", "CWE-78", "command_injection", "critical", "medium",
        r"require\(['\"]child_process['\"]\)|child_process\.(?:exec|execSync)\s*\(\s*(?:`|[\"'].*\+|[\"'].*\$\{)",
        "child_process.exec/execSync called with a dynamically built command string - prefer "
        "execFile/spawn with an argument array, which does not invoke a shell.",
        languages=("JavaScript", "TypeScript"),
    ),
    _rule(
        "php_shell_exec", "CWE-78", "command_injection", "critical", "medium",
        r"(?:shell_exec|exec|system|passthru|popen)\s*\(\s*[\"'].*\$\w+",
        "Shell execution function called with a directly interpolated PHP variable.",
        languages=("PHP",),
    ),
    _rule(
        "ruby_backtick_interp", "CWE-78", "command_injection", "critical", "medium",
        r"`[^`]*#\{[^}]+\}[^`]*`|(?:system|exec|IO\.popen)\s*\(\s*[\"'].*#\{",
        "Shell command (backtick or system/exec) with string interpolation - if the "
        "interpolated value is user-controlled, this is command injection.",
        languages=("Ruby",),
    ),
    _rule(
        "go_exec_command_sh", "CWE-78", "command_injection", "high", "low",
        r"exec\.Command\s*\(\s*[\"'](?:/bin/)?(?:sh|bash)[\"']\s*,\s*[\"']-c[\"']",
        "exec.Command invokes a shell with -c - if the command string passed to it is "
        "built from user input, this is command injection.",
        languages=("Go",),
    ),
    _rule(
        "java_runtime_exec", "CWE-78", "command_injection", "high", "medium",
        r"Runtime\.getRuntime\(\)\.exec\s*\(\s*(?:\"[^\"]*\"\s*\+|[a-zA-Z_]\w*\s*\))",
        "Runtime.exec() called with a dynamically built command string - prefer "
        "ProcessBuilder with a fixed argument list instead of a single concatenated string.",
        languages=("Java",),
    ),
]

# --- Path traversal (CWE-22) ---------------------------------------------
_PATH_TRAVERSAL_RULES = [
    _rule(
        "python_open_path_concat", "CWE-22", "path_traversal", "medium", "low",
        r"open\s*\(\s*(?:os\.path\.join\([^)]*request\.|[\w.]*\+\s*request\.)",
        "File opened using a path built by concatenating/joining a request-derived value - "
        "without validation this allows reading/writing outside the intended directory "
        "(e.g. via '../' segments).",
        languages=("Python",),
    ),
    _rule(
        "js_fs_readfile_req", "CWE-22", "path_traversal", "medium", "low",
        r"fs\.(?:readFile|readFileSync|createReadStream)\s*\([^)]*req\.(?:query|params|body)",
        "File read using a path built directly from request input - without normalization/"
        "allow-listing this permits path traversal outside the intended directory.",
        languages=("JavaScript", "TypeScript"),
    ),
    _rule(
        "java_file_concat", "CWE-22", "path_traversal", "medium", "low",
        r"new\s+File\s*\([^)]*getParameter\s*\(",
        "java.io.File constructed directly from an HTTP request parameter - validate/"
        "canonicalize the path and check it stays within the intended base directory.",
        languages=("Java",),
    ),
    _rule(
        "php_include_var", "CWE-22", "path_traversal", "high", "medium",
        r"(?:include|include_once|require|require_once)\s*\(\s*\$_(?:GET|POST|REQUEST)",
        "File included directly from user-controlled superglobal input - this is both path "
        "traversal and potential remote/local file inclusion (RFI/LFI).",
        languages=("PHP",),
    ),
]

# --- SSRF (CWE-918) -------------------------------------------------------
_SSRF_RULES = [
    _rule(
        "python_requests_user_url", "CWE-918", "ssrf", "medium", "low",
        r"requests\.(?:get|post|put|delete|head)\s*\(\s*(?:f[\"']|request\.|url\s*=\s*request\.)",
        "HTTP request made to a URL built from request-derived input - without an allow-list "
        "this permits server-side request forgery against internal services.",
        languages=("Python",),
    ),
    _rule(
        "js_fetch_user_url", "CWE-918", "ssrf", "medium", "low",
        r"(?:fetch|axios\.(?:get|post))\s*\(\s*(?:`[^`]*\$\{|req\.(?:query|params|body))",
        "Outbound HTTP request made to a URL derived from request input - validate/allow-list "
        "the target host to prevent server-side request forgery.",
        languages=("JavaScript", "TypeScript"),
    ),
]

# --- Insecure deserialization (CWE-502) -----------------------------------
_DESERIALIZATION_RULES = [
    _rule(
        "python_pickle_loads", "CWE-502", "insecure_deserialization", "critical", "medium",
        r"pickle\.(?:loads?|Unpickler)\s*\(",
        "pickle.load(s) deserializes arbitrary Python objects - deserializing untrusted/"
        "network-derived data with pickle allows arbitrary code execution.",
        languages=("Python",),
    ),
    _rule(
        "python_yaml_unsafe_load", "CWE-502", "insecure_deserialization", "high", "high",
        r"yaml\.load\s*\((?!.*Loader\s*=\s*yaml\.SafeLoader)",
        "yaml.load() without an explicit SafeLoader deserializes arbitrary Python tags "
        "from the YAML document - use yaml.safe_load() for untrusted input.",
        languages=("Python",),
    ),
    _rule(
        "java_object_input_stream", "CWE-502", "insecure_deserialization", "critical", "medium",
        r"new\s+ObjectInputStream\s*\(",
        "ObjectInputStream deserializes arbitrary Java objects - deserializing untrusted "
        "data this way is a well-known remote code execution vector (see CVE class "
        "'Java deserialization gadget chains').",
        languages=("Java",),
    ),
    _rule(
        "php_unserialize", "CWE-502", "insecure_deserialization", "critical", "medium",
        r"unserialize\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)",
        "unserialize() called directly on user-controlled superglobal input - PHP object "
        "injection via crafted serialized payloads can lead to code execution via gadget chains.",
        languages=("PHP",),
    ),
    _rule(
        "ruby_marshal_load", "CWE-502", "insecure_deserialization", "critical", "medium",
        r"Marshal\.load\s*\(",
        "Marshal.load deserializes arbitrary Ruby objects - deserializing untrusted data "
        "this way allows arbitrary code execution via crafted payloads.",
        languages=("Ruby",),
    ),
]

# --- XSS sinks (CWE-79) ---------------------------------------------------
_XSS_RULES = [
    _rule(
        "js_innerhtml_assign", "CWE-79", "xss", "medium", "low",
        r"\.innerHTML\s*=\s*(?!['\"`]\s*['\"`])",
        "innerHTML assigned a non-empty-literal value - if it includes user-controlled "
        "content without sanitization/escaping, this is a DOM-based XSS sink.",
        languages=("JavaScript", "TypeScript"),
    ),
    _rule(
        "js_dangerously_set_innerhtml", "CWE-79", "xss", "medium", "low",
        r"dangerouslySetInnerHTML\s*=\s*\{\{",
        "React dangerouslySetInnerHTML used - confirm the HTML source is sanitized "
        "(e.g. DOMPurify) before rendering, since this bypasses React's normal escaping.",
        languages=("JavaScript", "TypeScript"),
    ),
    _rule(
        "python_mark_safe", "CWE-79", "xss", "medium", "low",
        r"mark_safe\s*\(|format_html\s*\([^)]*%\s",
        "Django mark_safe()/unescaped format_html() used - content passed through this "
        "bypasses Django's auto-escaping; ensure the value is not user-controlled.",
        languages=("Python",),
    ),
    _rule(
        "php_echo_superglobal", "CWE-79", "xss", "medium", "low",
        r"echo\s+\$_(?:GET|POST|REQUEST)\[",
        "Superglobal value echoed directly without htmlspecialchars()/escaping - reflected "
        "XSS if this output reaches an HTML response.",
        languages=("PHP",),
    ),
]

# --- Hardcoded cryptography / weak crypto (CWE-321 / CWE-327 / CWE-330) --
_CRYPTO_RULES = [
    _rule(
        "weak_hash_md5_sha1", "CWE-327", "weak_cryptography", "low", "medium",
        # No trailing \b: the MessageDigest.getInstance("MD5") alternative ends
        # on a closing-quote character, and the next input char (a closing
        # paren) is also non-word - a trailing \b there would require a
        # word/non-word transition that never occurs, silently never matching
        # this alternative. Each alternative's own content already bounds the
        # match; a shared trailing \b is unnecessary and actively wrong here.
        r"\b(?:hashlib\.md5|hashlib\.sha1|MD5\.new|MessageDigest\.getInstance\s*\(\s*[\"']MD5[\"']|DigestUtils\.md5)",
        "MD5/SHA1 used - both are cryptographically broken for security-sensitive hashing "
        "(password hashing, signatures, integrity checks). Use SHA-256+ or a dedicated "
        "password-hashing KDF (bcrypt/scrypt/argon2) for passwords.",
        languages=(),
    ),
    _rule(
        "insecure_random_security", "CWE-330", "insecure_randomness", "medium", "low",
        r"\b(?:random\.random|random\.randint|Math\.random)\s*\(",
        "Non-cryptographic random number generator used - if this value is used for a "
        "token, session ID, password reset code, or other security-sensitive purpose, use "
        "a CSPRNG (secrets module / crypto.randomBytes / SecureRandom) instead.",
        languages=("Python", "JavaScript", "TypeScript"),
    ),
    _rule(
        "hardcoded_aes_key", "CWE-321", "hardcoded_crypto_key", "critical", "medium",
        # Deliberately does NOT match Cipher.getInstance(...) - its argument is
        # a transformation string (e.g. "AES/CBC/PKCS5Padding": algorithm/mode/
        # padding, not key material), a standard safe idiom that would
        # otherwise false-positive on nearly every correct Java AES usage.
        # AES.new(key, ...) and SecretKeySpec(key, "AES") take actual key
        # bytes as their first argument, which is the real hardcoded-key risk.
        r"AES\.new\s*\(\s*[\"'][A-Za-z0-9+/=]{16,}[\"']"
        r"|new\s+SecretKeySpec\s*\(\s*[\"'][A-Za-z0-9+/=]{16,}[\"']",
        "Cryptographic key material passed as a literal string - hardcoded keys are "
        "recoverable from source/binary and defeat the purpose of encryption.",
        languages=(),
    ),
    _rule(
        "disabled_tls_verification", "CWE-295", "disabled_cert_verification", "high", "medium",
        r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|ALLOW_ALL_HOSTNAME_VERIFIER",
        "TLS/SSL certificate verification explicitly disabled - this allows man-in-the-middle "
        "attacks against any HTTPS connection made through this client.",
        languages=(),
    ),
]

# --- Hardcoded credentials (CWE-798) --------------------------------------
_SECRET_RULES = [
    _rule(
        "hardcoded_credential", "CWE-798", "hardcoded_credential", "critical", "medium",
        r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?key|auth[_-]?token|"
        r"password|passwd|db[_-]?pass)\b\s*[:=]\s*[\"'][A-Za-z0-9_\-/+=.]{8,}[\"']",
        "Variable/field name suggests a credential and its value is a literal string, not an "
        "environment/config reference - secrets committed to source are recoverable from "
        "version control history even after being removed from the current revision.",
        languages=(),
    ),
    _rule(
        # Lengths pinned to the real key formats so short test placeholders
        # (e.g. "sk-abcdefghijklm") do not match. Severity is "high" (not
        # "critical") and confidence "medium" because a shape match alone
        # cannot prove the key is live or server-side secret.
        "llm_api_key_shape", "CWE-798", "hardcoded_credential", "high", "medium",
        r"\b(?:sk-(?:proj-)?[A-Za-z0-9]{32,}|sk-ant-[A-Za-z0-9\-]{32,}|AIza[0-9A-Za-z_\-]{35,})\b",
        "Literal value matches the shape of a known LLM/cloud provider API key "
        "(OpenAI/Anthropic/Google). Verify whether it is a live server-side "
        "secret or a restricted/public key (e.g. Google Maps browser keys are "
        "public by design); rotate it only if it is a real secret credential.",
        languages=(),
    ),
]

# --- Integer overflow risk (CWE-190) --------------------------------------
_INTEGER_OVERFLOW_RULES = [
    _rule(
        "c_malloc_arith_no_check", "CWE-190", "integer_overflow", "medium", "low",
        r"\b(?:malloc|calloc|realloc|alloca)\s*\([^)]*[*+]\s*[a-zA-Z_]\w*\s*\)",
        "Allocation size computed via inline arithmetic (multiplication/addition of a variable) "
        "with no visible bounds/overflow check - if either operand is attacker-influenced, "
        "the multiplication/addition can wrap and yield a too-small allocation "
        "(classic malloc(n*size) integer-overflow-to-heap-overflow pattern).",
        languages=("C", "C++"),
    ),
    _rule(
        "python_int_from_input_no_bound", "CWE-190", "integer_overflow", "low", "low",
        r"\[\s*int\s*\(\s*(?:request\.|input\s*\()[^\]]*?\)\)\s*[*+]",
        "Integer parsed directly from request/user input and immediately used in arithmetic "
        "with no visible range/bound check - can drive an oversized allocation, slice, or "
        "loop bound if not validated.",
        languages=("Python",),
    ),
    _rule(
        "go_make_arith_no_check", "CWE-190", "integer_overflow", "medium", "low",
        r"\bmake\s*\(\s*\[\]\w+\s*,\s*[a-zA-Z_]\w*\s*[*+]\s*[a-zA-Z_]\w*\s*\)",
        "Slice length computed via inline arithmetic on two variables with no visible bounds "
        "check - if either operand is attacker-influenced, this can overflow and either panic "
        "or (on 32-bit builds) wrap to a small/negative length.",
        languages=("Go",),
    ),
]

# --- Unchecked buffer/array bounds access (CWE-120 / CWE-787 / CWE-129) --
_BUFFER_BOUNDS_RULES = [
    _rule(
        "c_strcpy_sprintf_unbounded", "CWE-120", "buffer_overflow", "high", "medium",
        r"\b(?:strcpy|strcat|sprintf|gets)\s*\(",
        "Unbounded C string function (strcpy/strcat/sprintf/gets) used - none of these take "
        "a destination-size argument, so any source longer than the destination buffer causes "
        "a buffer overflow. Use strncpy/strncat/snprintf/fgets with an explicit size bound.",
        languages=("C", "C++"),
    ),
    _rule(
        "c_array_index_from_input", "CWE-787", "buffer_overflow", "medium", "low",
        r"\[\s*(?:atoi|strtol)\s*\([^)]*\)\s*\]",
        "Array index computed directly from a parsed-from-string value (atoi/strtol) with no "
        "visible bounds check against the array size - an out-of-range value causes an "
        "out-of-bounds read/write.",
        languages=("C", "C++"),
    ),
    _rule(
        "python_list_index_from_input_no_check", "CWE-129", "buffer_overflow", "low", "low",
        r"\[\s*int\s*\(\s*(?:request\.|input\s*\()[^)]*\)\s*\]",
        "List/sequence indexed directly by an integer parsed from request/user input with no "
        "visible bounds check - an out-of-range index raises IndexError at best, or (if this "
        "wraps a C-extension buffer) can be a genuine OOB read.",
        languages=("Python",),
    ),
    _rule(
        "go_slice_index_from_input", "CWE-129", "buffer_overflow", "medium", "low",
        r"\[\s*(?:strconv\.Atoi|strconv\.ParseInt)\s*\(.*?\)\)\s*\]",
        "Slice indexed directly by a value parsed from external input with no visible bounds "
        "check - an out-of-range index panics at runtime (denial of service) if unguarded.",
        languages=("Go",),
    ),
]

# --- Use-after-free-adjacent resource reuse (CWE-416 / CWE-672) ----------
# Window rules: a free/close call on one line, and reuse of the same
# identifier within lookback_lines afterward. See module docstring and
# _SANITIZER_HINTS above for the precision caveats.
_USE_AFTER_FREE_RULES = [
    _window_rule(
        "c_free_then_use", "CWE-416", "use_after_free", "high", "low",
        first_regex=r"\bfree\s*\(\s*([a-zA-Z_]\w*)\s*\)",
        second_regex_template=r"\b{name}\s*(?:->|\.|\[|\()",
        description="Pointer freed and then apparently dereferenced/used again within a few "
        "lines - if there is no reassignment in between, this is a use-after-free.",
        languages=("C", "C++"),
    ),
    _window_rule(
        "python_file_closed_then_read", "CWE-672", "use_after_free", "medium", "low",
        first_regex=r"([a-zA-Z_]\w*)\.close\s*\(\s*\)",
        second_regex_template=r"\b{name}\.(?:read|write|seek)\s*\(",
        description="File/resource handle closed and then apparently used again within a few "
        "lines - operating on a closed handle raises ValueError at best, or on wrapped native "
        "resources can be a use-after-close condition.",
        languages=("Python",),
    ),
    _window_rule(
        "go_close_then_use", "CWE-672", "use_after_free", "medium", "low",
        first_regex=r"([a-zA-Z_]\w*)\.Close\s*\(\s*\)",
        second_regex_template=r"\b{name}\.(?:Read|Write|Seek)\s*\(",
        description="Resource Close()'d and then apparently used again within a few lines - "
        "using a closed file/connection is undefined/erroneous behavior.",
        languages=("Go",),
    ),
]

# --- TOCTOU race conditions (CWE-367) -------------------------------------
_TOCTOU_RULES = [
    _window_rule(
        "python_exists_then_open", "CWE-367", "race_condition_toctou", "medium", "low",
        first_regex=r"os\.path\.(?:exists|isfile|isdir)\s*\(\s*([a-zA-Z_][\w.\[\]'\"]*)\s*\)",
        second_regex_template=r"open\s*\(\s*{name}\b",
        description="Path existence checked and then opened separately within a few lines "
        "(check-then-use) - between the check and the open, the filesystem state can change "
        "(TOCTOU); prefer opening directly and handling the exception, or using O_EXCL/os.open "
        "with explicit flags.",
        languages=("Python",),
    ),
    _window_rule(
        "c_access_then_open", "CWE-367", "race_condition_toctou", "medium", "low",
        first_regex=r"\baccess\s*\(\s*([a-zA-Z_]\w*)\s*,",
        second_regex_template=r"\bfopen\s*\(\s*{name}\b",
        description="access() used to check a path and then fopen()'d separately - the classic "
        "TOCTOU pattern; an attacker can swap the file/symlink between the check and the open.",
        languages=("C", "C++"),
    ),
    _window_rule(
        "go_stat_then_open", "CWE-367", "race_condition_toctou", "medium", "low",
        first_regex=r"os\.Stat\s*\(\s*([a-zA-Z_][\w.]*)\s*\)",
        second_regex_template=r"os\.(?:Open|OpenFile|Remove)\s*\(\s*{name}\b",
        description="File Stat()'d and then Open()/Remove()'d separately within a few lines "
        "- check-then-use TOCTOU pattern; prefer opening directly and handling the error.",
        languages=("Go",),
    ),
]

# --- Tainted-flow-to-dangerous-sink (CWE-20 / CWE-94 / CWE-78) -----------
# Distinct from the existing command_injection/sql_injection rules above:
# those match request input already embedded directly in the sink call's
# arguments. The window rules below instead catch request input assigned
# to an intermediate variable, where *that variable* later reaches an
# eval/exec/system-family sink - a wider net for the "developer added one
# line of indirection" case. python_direct_request_eval is a same-line
# match, so it's a plain Rule alongside the window rules.
_TAINTED_FLOW_SAME_LINE_RULES = [
    _rule(
        "python_direct_request_eval", "CWE-94", "tainted_flow", "critical", "medium",
        r"\b(?:eval|exec)\s*\([^)]*request\.(?:args|form|values|json|GET|POST)\b",
        "request input passed directly into eval()/exec() - arbitrary code execution if "
        "reachable with attacker-controlled content.",
        languages=("Python",),
    ),
]

_TAINTED_FLOW_WINDOW_RULES = [
    _window_rule(
        "python_request_var_then_eval", "CWE-94", "tainted_flow", "critical", "low",
        first_regex=r"([a-zA-Z_]\w*)\s*=\s*request\.(?:args|form|values|json|GET|POST)\b",
        second_regex_template=r"\b(?:eval|exec|os\.system|subprocess\.\w+)\s*\([^)]*\b{name}\b",
        description="A variable assigned directly from request input is later passed into "
        "eval/exec/os.system/subprocess without any visible sanitization call in between - "
        "untrusted input reaching a code-execution sink.",
        languages=("Python",),
    ),
    _window_rule(
        "js_req_var_then_eval", "CWE-94", "tainted_flow", "critical", "low",
        first_regex=r"(?:const|let|var)\s+([a-zA-Z_]\w*)\s*=\s*req\.(?:query|params|body)\b",
        second_regex_template=r"\beval\s*\([^)]*\b{name}\b",
        description="A variable assigned directly from request input is later passed into "
        "eval() without any visible sanitization in between.",
        languages=("JavaScript", "TypeScript"),
    ),
    _window_rule(
        "go_req_var_then_exec_command", "CWE-78", "tainted_flow", "high", "low",
        first_regex=r"([a-zA-Z_]\w*)\s*:?=\s*r\.(?:URL\.Query\(\)\.Get|FormValue)\s*\(",
        second_regex_template=r"exec\.Command\s*\([^)]*\b{name}\b",
        description="A variable assigned directly from an HTTP request parameter is later "
        "passed into exec.Command without any visible sanitization in between.",
        languages=("Go",),
    ),
]

ALL_RULES: List[Rule] = (
    _SQL_INJECTION_RULES + _COMMAND_INJECTION_RULES + _PATH_TRAVERSAL_RULES
    + _SSRF_RULES + _DESERIALIZATION_RULES + _XSS_RULES + _CRYPTO_RULES + _SECRET_RULES
    + _INTEGER_OVERFLOW_RULES + _BUFFER_BOUNDS_RULES + _TAINTED_FLOW_SAME_LINE_RULES
)

ALL_WINDOW_RULES: List[WindowRule] = (
    _USE_AFTER_FREE_RULES + _TOCTOU_RULES + _TAINTED_FLOW_WINDOW_RULES
)


def rules_for_language(language: str) -> List[Rule]:
    return [r for r in ALL_RULES if not r.languages or language in r.languages]


def window_rules_for_language(language: str) -> List[WindowRule]:
    return [r for r in ALL_WINDOW_RULES if not r.languages or language in r.languages]


# Markers that make a credential-rule match an obvious placeholder / env
# reference rather than a real committed secret (mirrors the code_audit
# detectors' placeholder policy, kept local to avoid a cross-module import).
_CRED_PLACEHOLDER_RE = re.compile(
    r"(your[-_ ]?|change[-_ ]?me|replace[-_ ]?me|replace[-_ ]?with|example|placeholder|"
    r"dummy|sample|redacted|insert[-_ ]?here|xxx+|\*\*\*|<[^>]+>|\$\{|\{\{|%\(|%s|"
    r"process\.env|os\.environ|getenv|os\.getenv|secret_manager|vault:)",
    re.IGNORECASE,
)


def scan_lines(file_path: str, language: str, lines: List[str]) -> List[SASTFinding]:
    findings: List[SASTFinding] = []
    applicable = rules_for_language(language)
    for i, line in enumerate(lines):
        for rule in applicable:
            if rule.pattern.search(line):
                # A credential-shaped match that is clearly a placeholder or an
                # env/secret-manager reference is not a committed secret.
                if rule.category == "hardcoded_credential" and _CRED_PLACEHOLDER_RE.search(line):
                    continue
                findings.append(SASTFinding(
                    rule_id=rule.rule_id, cwe=rule.cwe, category=rule.category,
                    file=file_path, line=i + 1, language=language, severity=rule.severity,
                    description=rule.description, snippet=line.strip()[:200],
                    confidence=rule.confidence,
                ))

    applicable_windows = window_rules_for_language(language)
    for wr in applicable_windows:
        for i, line in enumerate(lines):
            match = wr.first_pattern.search(line)
            if not match:
                continue
            name = re.escape(match.group(1))
            second_pattern = re.compile(wr.second_template.format(name=name))
            window_end = min(len(lines), i + 1 + wr.lookback_lines)
            for j in range(i + 1, window_end):
                if not second_pattern.search(lines[j]):
                    continue
                between = lines[i + 1:j]
                if any(_SANITIZER_HINTS.search(b) for b in between):
                    break
                findings.append(SASTFinding(
                    rule_id=wr.rule_id, cwe=wr.cwe, category=wr.category,
                    file=file_path, line=j + 1, language=language, severity=wr.severity,
                    description=wr.description, snippet=lines[j].strip()[:200],
                    confidence=wr.confidence,
                ))
                break

    return findings
