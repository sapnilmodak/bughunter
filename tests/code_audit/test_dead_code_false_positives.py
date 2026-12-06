"""JavaScript "unused" findings are reported as proof, so they must not guess."""

from siorf.code_audit.dead_code import _unused_js_declarations, _unused_js_imports


def _names(findings):
    return [(f.evidence["name"], f.line) for f in findings]


def test_global_function_in_a_browser_script_is_not_reported():
    script = "function submitCredentials() {\n  return 1;\n}\n"
    assert _unused_js_declarations("static/js/credentials.js", script) == []


def test_word_import_in_a_comment_is_not_an_import():
    source = "// inlined to avoid import problems from 'cypress'\nexport const a = 1\n"
    assert _unused_js_imports("lib/is-docker.ts", source) == []


def test_unused_declaration_in_a_module_is_reported_on_its_line():
    source = "import x from 'y'\nx()\n\nconst forgotten = 1\n"
    assert _names(_unused_js_declarations("src/a.ts", source)) == [("forgotten", 4)]


def test_name_inside_a_longer_identifier_is_not_a_use():
    source = "const app = require('./server')\nconst appName = 'x'\nconsole.log(appName)\n"
    assert _names(_unused_js_declarations("src/b.js", source)) == [("app", 1)]


def test_used_declaration_and_escaped_text_are_not_reported():
    source = "export {}\nfunction build() {}\nconst text = 'line\\n' + build()\nconsole.log(text)\n"
    assert _unused_js_declarations("src/c.ts", source) == []


def test_unused_import_is_still_reported():
    source = "import { used, unused } from './m'\nused()\n"
    assert _names(_unused_js_imports("src/d.ts", source)) == [("unused", 1)]
