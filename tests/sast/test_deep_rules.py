"""
Tests for the "deep" SAST bug-class rules added on top of the original 8
categories: integer_overflow, buffer_overflow, use_after_free,
race_condition_toctou, tainted_flow. Covers both the single-line Rule
matches and the WindowRule lookback-pass matches in scan_lines(), plus
negative cases confirming the sanitizer-hint gate and safe-usage patterns
don't false-positive.
"""

from siorf.sast.rules import scan_lines


def _categories(findings):
    return {f.category for f in findings}


def _rule_ids(findings):
    return {f.rule_id for f in findings}


# --- integer_overflow (CWE-190) -------------------------------------------

def test_c_malloc_arith_no_check_fires():
    lines = ["void f() {", "  char *p = malloc(n * size);", "}"]
    findings = scan_lines("test.c", "C", lines)
    assert "c_malloc_arith_no_check" in _rule_ids(findings)
    hit = next(f for f in findings if f.rule_id == "c_malloc_arith_no_check")
    assert hit.category == "integer_overflow"
    assert hit.line == 2


def test_go_make_arith_no_check_fires():
    lines = ["buf := make([]byte, count*itemSize)"]
    findings = scan_lines("test.go", "Go", lines)
    assert "go_make_arith_no_check" in _rule_ids(findings)


def test_python_int_from_input_no_bound_fires():
    lines = ["buf = [int(request.args.get('n')) * 8]"]
    findings = scan_lines("test.py", "Python", lines)
    assert "python_int_from_input_no_bound" in _rule_ids(findings)


# --- buffer_overflow (CWE-120/787/129) -------------------------------------

def test_c_strcpy_unbounded_fires():
    lines = ["strcpy(dst, src);"]
    findings = scan_lines("test.c", "C", lines)
    assert "c_strcpy_sprintf_unbounded" in _rule_ids(findings)


def test_c_strncpy_does_not_fire():
    lines = ["strncpy(dst, src, sizeof(dst));"]
    findings = scan_lines("test.c", "C", lines)
    assert "buffer_overflow" not in _categories(findings)


def test_go_slice_index_from_input_fires():
    lines = ["v := data[strconv.Atoi(r.FormValue(\"idx\"))]"]
    findings = scan_lines("test.go", "Go", lines)
    assert "go_slice_index_from_input" in _rule_ids(findings)


# --- use_after_free (CWE-416/672) - window rules ---------------------------

def test_c_free_then_use_fires_within_window():
    lines = ["free(ptr);", "log_debug();", "ptr->field = 1;"]
    findings = scan_lines("test.c", "C", lines)
    assert "c_free_then_use" in _rule_ids(findings)
    hit = next(f for f in findings if f.rule_id == "c_free_then_use")
    assert hit.line == 3


def test_c_free_then_use_does_not_fire_outside_window():
    lines = ["free(ptr);", "a();", "b();", "c();", "ptr->field = 1;"]
    findings = scan_lines("test.c", "C", lines)
    assert "c_free_then_use" not in _rule_ids(findings)


def test_python_file_closed_then_read_fires():
    lines = ["f.close()", "do_other_thing()", "f.read()"]
    findings = scan_lines("test.py", "Python", lines)
    assert "python_file_closed_then_read" in _rule_ids(findings)


def test_go_close_then_use_fires():
    lines = ["f.Close()", "log.Info(\"done\")", "f.Read(buf)"]
    findings = scan_lines("test.go", "Go", lines)
    assert "go_close_then_use" in _rule_ids(findings)


# --- race_condition_toctou (CWE-367) - window rules -------------------------

def test_python_exists_then_open_fires():
    lines = ["if os.path.exists(path):", "    print(1)", "    open(path)"]
    findings = scan_lines("test.py", "Python", lines)
    assert "python_exists_then_open" in _rule_ids(findings)


def test_c_access_then_open_fires():
    lines = ["access(path, F_OK);", "log_it();", "fopen(path, \"r\");"]
    findings = scan_lines("test.c", "C", lines)
    assert "c_access_then_open" in _rule_ids(findings)


def test_go_stat_then_open_fires():
    lines = ["fi, _ := os.Stat(path)", "_ = fi", "f, _ := os.Open(path)"]
    findings = scan_lines("test.go", "Go", lines)
    assert "go_stat_then_open" in _rule_ids(findings)


# --- tainted_flow (CWE-20/94/78) --------------------------------------------

def test_python_direct_request_eval_fires_same_line():
    lines = ["eval(request.args.get('cmd'))"]
    findings = scan_lines("test.py", "Python", lines)
    assert "python_direct_request_eval" in _rule_ids(findings)


def test_python_request_var_then_eval_fires():
    lines = ["x = request.args.get('cmd')", "y = 1", "eval(x)"]
    findings = scan_lines("test.py", "Python", lines)
    assert "python_request_var_then_eval" in _rule_ids(findings)


def test_python_request_var_then_eval_suppressed_by_sanitizer():
    lines = ["x = request.args.get('cmd')", "x = shlex.quote(x)", "eval(x)"]
    findings = scan_lines("test.py", "Python", lines)
    assert "python_request_var_then_eval" not in _rule_ids(findings)


def test_js_req_var_then_eval_fires():
    lines = ["const x = req.query.cmd", "doSomethingElse()", "eval(x)"]
    findings = scan_lines("test.js", "JavaScript", lines)
    assert "js_req_var_then_eval" in _rule_ids(findings)


def test_go_req_var_then_exec_command_fires():
    lines = ["cmd := r.URL.Query().Get(\"cmd\")", "log.Info(cmd)", "exec.Command(cmd)"]
    findings = scan_lines("test.go", "Go", lines)
    assert "go_req_var_then_exec_command" in _rule_ids(findings)


# --- existing-category regression spot checks -------------------------------

def test_existing_sql_injection_rule_still_fires():
    lines = ["cursor.execute(f\"SELECT * FROM t WHERE id={user_id}\")"]
    findings = scan_lines("test.py", "Python", lines)
    assert "sql_injection" in _categories(findings)


def test_existing_command_injection_rule_still_fires():
    lines = ["subprocess.run(cmd, shell=True)"]
    findings = scan_lines("test.py", "Python", lines)
    assert "command_injection" in _categories(findings)
