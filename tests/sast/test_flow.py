"""Hand-written vulnerable and safe programs for the Java, JavaScript/TypeScript and Go data-flow engine."""

import asyncio
import io
import zipfile

import pytest

pytest.importorskip("tree_sitter")

from siorf.sast.engine import SASTEngine  # noqa: E402
from siorf.sast.flow import analyze_flow  # noqa: E402


def kinds(path, source, extra=()):
    result = analyze_flow([(path, source), *extra])
    assert not result["incomplete"] and not result["parse_errors"] and not result["unavailable"], result
    return sorted({f["rule_id"].rsplit(".", 1)[-1] for f in result["findings"]})


# ------------------------------------------------------------------ Java


def java(body, extra=""):
    return f"""
import java.sql.*; import java.io.*; import java.util.*; import javax.servlet.http.*;
public class Orders extends HttpServlet {{
  public void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {{
    {body}
  }}
  {extra}
}}"""


@pytest.mark.parametrize("body,kind", [
    ('String id = request.getParameter("id"); Statement s = null; s.executeQuery("select * from t where id=" + id);',
     "sqli"),
    ('Connection c = null; c.prepareStatement("select * from t order by " + request.getParameter("o"));', "sqli"),
    ('Runtime.getRuntime().exec("ping " + request.getHeader("host"));', "cmdi"),
    ('new FileInputStream("/data/" + request.getParameter("f"));', "path"),
    ('response.getWriter().println("<p>" + request.getParameter("q"));', "xss"),
    ('response.sendRedirect(request.getParameter("next"));', "redirect"),
    ('request.getSession().setAttribute("role", request.getParameter("role"));', "trustbound"),
    ('StringBuilder b = new StringBuilder("x"); b.append(request.getParameter("f")); new File(b.toString());', "path"),
    ('Map<String,String> m = new HashMap<>(); m.put("a", request.getParameter("f")); new FileReader(m.get("a"));',
     "path"),
])
def test_java_vulnerable(body, kind):
    assert kinds("src/Orders.java", java(body)) == [kind]


@pytest.mark.parametrize("body", [
    'String id = request.getParameter("id"); Connection c = null; PreparedStatement s = '
    'c.prepareStatement("select * from t where id=?"); s.setString(1, id); s.executeQuery();',
    'int id = Integer.parseInt(request.getParameter("id")); Statement s = null; s.executeQuery("select " + id);',
    'response.getWriter().println(org.owasp.encoder.Encode.forHtml(request.getParameter("q")));',
    'response.setContentType("application/json"); response.getWriter().println(request.getParameter("q"));',
    'String v = (7 * 3 > 10) ? "fixed" : request.getParameter("f"); new File(v);',
    'List<String> l = new ArrayList<>(); l.add(request.getParameter("f")); l.add("ok"); new File(l.get(1));',
    'Map<String,String> m = new HashMap<>(); m.put("a", request.getParameter("f")); m.put("b", "ok"); '
    'new File(m.get("b"));',
    'String f = org.apache.commons.io.FilenameUtils.getName("safe"); new File(f);',
])
def test_java_safe(body):
    assert kinds("src/Orders.java", java(body)) == []


def test_java_follows_calls_across_files():
    controller = """
import org.springframework.web.bind.annotation.*;
class Api { Repo repo; @GetMapping("/u") String user(@RequestParam String name) { return repo.find(name); } }"""
    repo = """
import org.springframework.jdbc.core.JdbcTemplate;
class Repo { JdbcTemplate jdbc;
  String find(String n) { return jdbc.queryForObject("select * from u where n='" + n + "'", String.class); } }"""
    result = analyze_flow([("Api.java", controller), ("Repo.java", repo)])
    [finding] = result["findings"]
    assert finding["file"] == "Repo.java" and finding["cwe"] == "CWE-89"
    assert finding["dataflow_steps"][0]["file"] == "Api.java"


def test_java_bound_number_is_safe():
    source = """
import org.springframework.web.bind.annotation.*;
class Api { java.sql.Statement s;
  @GetMapping("/u") void user(@RequestParam int id) throws Exception { s.executeQuery("select " + id); } }"""
    assert kinds("Api.java", source) == []


# ------------------------------------------------------------------ JavaScript / TypeScript


def express(body):
    return f"""
const express = require('express'); const db = require('mysql').createConnection({{}});
const {{ exec }} = require('child_process'); const fs = require('fs'); const path = require('path');
const escapeHtml = require('escape-html'); const axios = require('axios');
const app = express();
app.get('/x', async (req, res) => {{
  {body}
}});
"""


@pytest.mark.parametrize("body,kind", [
    ("db.query(`select * from t where id=${req.query.id}`);", "sqli"),
    ("const { host } = req.body; exec('ping ' + host);", "cmdi"),
    ("fs.readFile(path.join('/data', req.params.name), () => {});", "path"),
    ("res.send('<h1>' + req.query.q + '</h1>');", "xss"),
    ("res.redirect(req.query.next);", "redirect"),
    ("res.redirect('//' + req.query.host);", "redirect"),
    ("await axios.get(req.body.url);", "ssrf"),
    ("eval(req.query.expr);", "code"),
    ("[req.query.f].forEach(name => fs.readFileSync(name));", "path"),
    ("User.find(req.body);", "nosqli"),
])
def test_javascript_vulnerable(body, kind):
    assert kinds("app.js", express(body)) == [kind]


@pytest.mark.parametrize("body", [
    "db.query('select * from t where id=?', [req.query.id]);",
    "exec('ping ' + parseInt(req.query.n, 10));",
    "fs.readFileSync(path.join('/data', path.basename(req.params.name)));",
    "res.send('<h1>' + escapeHtml(req.query.q) + '</h1>');",
    "res.json({ q: req.query.q });",
    "res.send({ q: req.query.q });",
    "const re = /a/; re.exec(req.query.q);",
    "const m = new Map(); m.get(req.query.k);",
    "User.find({ name: String(req.body.name) });",
    "res.redirect('/user/' + req.params.id);",
    "res.send('id ' + require('crypto').createHash('sha256').update(req.query.v).digest('hex'));",
])
def test_javascript_safe(body):
    assert kinds("app.js", express(body)) == []


def test_javascript_follows_imports():
    routes = "import { run } from './lib/shell';\nexport function h(req, res) { run(req.query.cmd); }"
    shell = "import cp from 'child_process';\nexport function run(c: string) { cp.execSync(c); }"
    result = analyze_flow([("routes.ts", routes), ("lib/shell.ts", shell)])
    assert [(f["file"], f["cwe"]) for f in result["findings"]] == [("lib/shell.ts", "CWE-78")]


def test_nest_and_dom():
    nest = """
@Controller() class A { constructor(private db: any) {}
  @Get() find(@Query('q') q: string) { return this.db.query("select * from t where a='" + q + "'"); } }"""
    assert kinds("a.ts", nest) == ["sqli"]
    assert kinds("w.js", "document.getElementById('x').innerHTML = location.hash.slice(1);") == ["xss"]
    assert kinds("w.js", "document.getElementById('x').textContent = location.hash;") == []


# ------------------------------------------------------------------ Go


def go(body):
    return f"""package main
import (
  "database/sql"; "fmt"; "net/http"; "os"; "os/exec"; "path/filepath"; "strconv"; "html"; "encoding/json"
)
type Input struct {{ Name string }}
func handler(w http.ResponseWriter, r *http.Request, db *sql.DB) {{
  {body}
}}
"""


@pytest.mark.parametrize("body,kind", [
    ('id := r.URL.Query().Get("id"); db.Query("select * from t where id=" + id)', "sqli"),
    ('q := fmt.Sprintf("select %s", r.FormValue("a")); db.QueryRow(q)', "sqli"),
    ('exec.Command("sh", "-c", "ping "+r.FormValue("h")).Run()', "cmdi"),
    ('os.ReadFile("/data/" + r.FormValue("f"))', "path"),
    ('fmt.Fprintf(w, "<p>%s</p>", r.FormValue("q"))', "xss"),
    ('http.Redirect(w, r, r.FormValue("next"), 302)', "redirect"),
    ('http.Get(r.Header.Get("X-Url"))', "ssrf"),
    ('var in Input; json.NewDecoder(r.Body).Decode(&in); db.Exec("delete from t where n=\'" + in.Name + "\'")', "sqli"),
])
def test_go_vulnerable(body, kind):
    assert kinds("main.go", go(body)) == [kind]


@pytest.mark.parametrize("body", [
    'db.Query("select * from t where id=$1", r.FormValue("id"))',
    'n, err := strconv.Atoi(r.FormValue("id")); _ = err; db.Query(fmt.Sprintf("select %d", n))',
    'exec.Command("ping", r.FormValue("h")).Run()',
    'os.ReadFile(filepath.Join("/data", filepath.Base(r.FormValue("f"))))',
    'fmt.Fprintf(w, "<p>%s</p>", html.EscapeString(r.FormValue("q")))',
    'w.Header().Set("Content-Type", "application/json"); fmt.Fprint(w, r.FormValue("q"))',
    'q := r.URL.Query(); _ = q; os.ReadFile("fixed")',
])
def test_go_safe(body):
    assert kinds("main.go", go(body)) == []


def test_go_methods_across_files():
    handler = 'package a\nimport "net/http"\ntype S struct{ r *Repo }\n' \
              'func (s *S) Get(w http.ResponseWriter, r *http.Request) { s.r.Find(r.FormValue("n")) }'
    repo = 'package a\nimport "database/sql"\ntype Repo struct{ db *sql.DB }\n' \
           'func (x *Repo) Find(n string) { x.db.Query("select " + n) }'
    result = analyze_flow([("a/h.go", handler), ("a/r.go", repo)])
    assert [(f["file"], f["cwe"]) for f in result["findings"]] == [("a/r.go", "CWE-89")]


# ------------------------------------------------------------------ limits and integration


def test_broken_and_unsupported_files_are_reported_not_fatal():
    result = analyze_flow([("A.java", "class A { void f( {{{"), ("x.rb", "puts 1"), ("node_modules/a/b.js", "eval(x)")])
    assert result["parse_errors"] == ["A.java"] and result["findings"] == []


def test_deeply_nested_input_does_not_crash():
    source = "const a = " + "(" * 3000 + "1" + ")" * 3000 + ";"
    result = analyze_flow([("deep.js", source)])
    assert result["findings"] == []


def test_engine_reports_confirmed_findings():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("src/app.js", express("exec(req.query.c);"))
    result = asyncio.run(SASTEngine(config={"enable_reachability": False}).analyze_upload(buffer.getvalue(), "a.zip"))
    found = [f for f in result["findings"] if f["rule_id"] == "anaveshak.javascript.cmdi"]
    assert [f["confidence_tier"] for f in found] == ["confirmed"]
    assert found[0]["dataflow_steps"][0]["role"] == "taint_source"
    assert result["flow"]["available"]


# ------------------------------------------------------------------ confirmed needs a resolved path


@pytest.mark.parametrize("path,source,confirmed", [
    ("a.js", express("exec('ping ' + req.query.h.trim());"), True),
    ("a.js", express("exec(mystery(req.query.h));"), False),
    ("a.js", express("if (!isAllowed(req.query.h)) return; exec(req.query.h);"), False),
    ("a.js", express("const h = req.query.h.replace(/;/g, ''); exec(h);"), False),
    ("A.java", java('Runtime.getRuntime().exec(request.getParameter("c").trim());'), True),
    ("A.java", java('String c = request.getParameter("c"); if (!c.matches("[a-z]+")) return; '
                    'Runtime.getRuntime().exec(c);'), False),
    ("A.java", java('Runtime.getRuntime().exec(Cleaner.clean(request.getParameter("c")));'), False),
    ("A.java", java('mystery.executeQuery(request.getParameter("c"));'), False),
    ("m.go", go('exec.Command("sh", "-c", mystery(r.FormValue("h")))'), False),
    ("m.go", go('exec.Command("sh", "-c", r.FormValue("h"))'), True),
])
def test_only_fully_resolved_paths_are_unmarked(path, source, confirmed):
    [finding] = analyze_flow([(path, source)])["findings"]
    assert bool(finding.get("unresolved_hop")) is not confirmed


def test_unresolved_path_is_tiered_needs_review():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("src/app.js", express("exec(mystery(req.query.c));"))
    result = asyncio.run(SASTEngine(config={"enable_reachability": False}).analyze_upload(buffer.getvalue(), "a.zip"))
    found = [f for f in result["findings"] if f["rule_id"] == "anaveshak.javascript.cmdi"]
    assert [f["confidence_tier"] for f in found] == ["needs_review"]