"""Behaviour of the built-in Python data-flow engine on small hand-written programs."""

import textwrap

import pytest

from siorf.sast import SASTEngine
from siorf.sast.pytaint import analyze_python
from siorf.sast.pytaint.compat import parse_python

FLASK = "from flask import Flask, request, redirect, session\napp = Flask(__name__)\n"


def run(source, **others):
    files = [("app.py", textwrap.dedent(source))]
    files += [(name.replace("__", "/") + ".py", textwrap.dedent(body)) for name, body in others.items()]
    return analyze_python(files)["findings"]


def kinds(source, **others):
    return sorted({f["rule_id"].rsplit(".", 1)[1] for f in run(source, **others)})


def flask_view(body):
    return FLASK + "@app.route('/x')\ndef view():\n" + textwrap.indent(textwrap.dedent(body), "    ")


@pytest.mark.parametrize("body,expected", [
    ("import os\nos.system('ping ' + request.args['h'])", "cmdi"),
    ("import subprocess\nsubprocess.run(f\"ping {request.args['h']}\", shell=True)", "cmdi"),
    ("import subprocess\nsubprocess.run(['sh', '-c', request.args['c']])", "cmdi"),
    ("db.execute(\"select * from t where a='%s'\" % request.args['a'])", "sqli"),
    ("open('/data/' + request.args['f']).read()", "path"),
    ("import pickle\npickle.loads(request.data)", "deser"),
    ("import requests\nrequests.get(request.args['u'])", "ssrf"),
    ("eval(request.form.get('e'))", "code"),
    ("return redirect(request.args.get('next'))", "redirect"),
    ("return '<h1>' + request.args['n'] + '</h1>'", "xss"),
    ("session['role'] = request.form['role']", "trustbound"),
])
def test_input_reaching_a_sink_is_reported(body, expected):
    assert expected in kinds(flask_view(body))


@pytest.mark.parametrize("body", [
    "db.execute('select * from t where a=?', (request.args['a'],))",
    "import os\nos.system('ping ' + str(int(request.args['n'])))",
    "import shlex, os\nos.system('ping ' + shlex.quote(request.args['h']))",
    "import subprocess\nsubprocess.run(['ping', request.args['h']])",
    "import os\nopen('/data/' + os.path.basename(request.args['f']))",
    "from markupsafe import escape\nreturn '<h1>' + escape(request.args['n']) + '</h1>'",
    "return {'echo': request.args['n']}",
    "n = request.args['n']\nif not n.isalnum():\n    return 'bad'\ndb.execute('select ' + n)",
    "f = request.args['f']\nif '..' in f:\n    return 'bad'\nopen('/data/' + f)",
    "c = request.args['c']\nif c not in ('a', 'b'):\n    return 'bad'\ndb.execute('select ' + c)",
    "x = request.args['x']\nx = 'fixed'\ndb.execute('select ' + x)",
    "x = request.args['x']\nif 1 > 2:\n    db.execute('select ' + x)",
    "d = {'a': request.args['x'], 'b': 'safe'}\ndb.execute('select ' + d['b'])",
    "row = db.fetchone('select * from f where id=?', (request.args['id'],))\nopen(row['path'])",
    "base = {'a': request.args['a']}\nrow = {**base, 'b': 1}\ndb.execute('insert ' + ','.join(list(row)))",
    "import subprocess\nextra = ['x']\nsubprocess.run(['git', *extra, request.args['url']])",
    "import subprocess\nsubprocess.run([tool, '-c', 'a=b', 'clone', request.args['url']])",
    "from pathlib import Path\np = (Path('/srv') / request.args['f']).resolve()\n"
    "if Path('/srv') not in p.parents:\n    return 'no'\np.read_text()",
])
def test_safe_handling_is_not_reported(body):
    assert kinds(flask_view(body)) == []


def test_flow_through_another_file_carries_the_path():
    findings = run(flask_view("from store.users import find\nfind(request.args['name'])"),
                   store__users="""
                       def find(name):
                           query = "select * from users where name = '" + name + "'"
                           cursor.execute(query)
                   """)
    (finding,) = [f for f in findings if f["rule_id"].endswith("sqli")]
    assert finding["file"] == "store/users.py" and finding["line"] == 4
    steps = finding["dataflow_steps"]
    assert steps[0]["file"] == "app.py" and steps[0]["role"] == "taint_source"
    assert steps[-1]["file"] == "store/users.py" and steps[-1]["role"] == "taint_sink"


def test_class_attributes_carry_taint():
    source = flask_view("""
        class Wrapper:
            def __init__(self, req):
                self.req = req
            def name(self):
                return self.req.args.get('name')
        db.execute('select ' + Wrapper(request).name())
    """)
    assert kinds(source) == ["sqli"]


def test_fastapi_parameters_are_sources_but_numbers_and_dependencies_are_not():
    source = """
        from fastapi import FastAPI, Depends
        import os
        app = FastAPI()

        @app.get('/a')
        def a(host: str):
            os.system('ping ' + host)

        @app.get('/b')
        def b(count: int, db=Depends(get_db)):
            os.system('ping -c %s localhost' % count)
            db.execute(query)
    """
    assert [(f["rule_id"].rsplit(".", 1)[1], f["line"]) for f in run(source)] == [("cmdi", 8)]


def test_plain_function_parameters_are_not_assumed_hostile():
    assert kinds("import os\ndef helper(path):\n    os.system('ls ' + path)\n") == []


def test_weak_hash_random_and_cookie_checks():
    source = """
        import hashlib, random, secrets
        hashlib.md5(b'x')
        hashlib.md5(b'x', usedforsecurity=False)
        hashlib.sha256(b'x')
        token = random.randint(0, 9)
        good = secrets.token_hex()
        also = random.SystemRandom().randint(0, 9)
        response.set_cookie('a', 'b', secure=False)
    """
    assert [(f["rule_id"].rsplit(".", 1)[1], f["line"]) for f in run(source)] == [
        ("weakhash", 3), ("weakrand", 6), ("cookie", 9)]
    assert run(source)[1]["confidence"] == "high"  # assigned to "token"


def test_newer_fstring_syntax_is_parsed_with_line_numbers_kept():
    source = "x = 1\ny = f'{row['name']} and {other}'\n# a comment with f' in it\nz = 3\n"
    tree = parse_python(source)
    assert [node.lineno for node in tree.body] == [1, 2, 4]


def test_imported_class_and_standard_library_names_resolve_correctly():
    findings = run(flask_view("from helpers import Box\nimport os\nos.system(Box(request.args['x']).get())"),
                   helpers="""
                       class Box:
                           def __init__(self, value):
                               self.value = value
                           def get(self):
                               return self.value
                   """,
                   vendor__os="def system(command):\n    return None\n")
    assert [f["rule_id"].rsplit(".", 1)[1] for f in findings] == ["cmdi"]


def test_random_is_only_shown_near_security_words():
    findings = run("import random\n\n\n\n\n\ndelay = random.random()\n\n\n\n\n\nreset_token = random.random()\n")
    assert [(f["line"], f["confidence"]) for f in findings] == [(7, "low"), (13, "high")]


def test_recursion_and_broken_files_do_not_stop_the_analysis():
    result = analyze_python([
        ("bad.py", "def (:\n"),
        ("loop.py", "def f(a):\n    while a:\n        a = f(a) + f(a)\n    return a\n"),
    ])
    assert result["parse_errors"] == ["bad.py"]


@pytest.mark.asyncio
async def test_sast_engine_confirms_a_traced_flow():
    import io
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("app.py", flask_view("import os\nos.system(request.args['c'])"))
    result = await SASTEngine().analyze_upload(buffer.getvalue(), "x.zip")
    traced = [f for f in result["findings"] if f["engine"] == "taint" and f["confidence_tier"] == "confirmed"]
    assert traced and traced[0]["cwe"] == "CWE-78" and traced[0]["dataflow_steps"]
    assert result["dataflow"]["available"] is True


@pytest.mark.parametrize("returned,flagged", [
    ('jsonify({"name": request.args["n"]})', False),
    ('jsonify(result=request.args["n"])', False),
    ('render_template("view.html", name=request.args["n"])', False),
    ('"<p>" + request.args["n"]', True),
])
def test_flask_json_and_autoescaped_templates_are_not_xss(returned, flagged):
    source = ("from flask import Flask, request, jsonify, render_template\napp = Flask(__name__)\n"
              f"@app.route('/x')\ndef view():\n    return {returned}\n")
    findings = analyze_python([("app.py", source)])["findings"]
    assert [f["cwe"] for f in findings] == (["CWE-79"] if flagged else [])