"""The device shell must receive caller values as single literal words."""

import asyncio
import shlex

import pytest

from siorf.android_exploiter import intent_runner


@pytest.fixture
def sent(monkeypatch):
    calls = []

    async def fake_run_shell(args, timeout=30.0):
        calls.append(args)
        return {"ok": True}

    monkeypatch.setattr(intent_runner, "run_shell", fake_run_shell)
    return calls


def device_words(args):
    """What the device shell sees: adb joins everything after `shell` with spaces."""
    assert args[0] == "shell"
    lexer = shlex.shlex(" ".join(args[1:]), posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    return list(lexer)


@pytest.mark.parametrize(
    "uri",
    ["app://x?a=1&reboot", "app://x;id", "app://$(id)", "app://`id`", "app://x|sh", "app://'quoted"],
)
def test_deep_link_metacharacters_stay_literal(sent, uri):
    assert asyncio.run(intent_runner.send_deep_link(uri))["ok"]
    assert device_words(sent[0])[-1] == uri


def test_extras_stay_literal(sent):
    extras = ["--es", "key", "a b; rm -rf /sdcard $(id)"]
    asyncio.run(intent_runner.start_exported_activity("com.example.app", ".Main$Inner", extras))
    assert device_words(sent[0]) == ["am", "start", "-n", "com.example.app/.Main$Inner", *extras]


@pytest.mark.parametrize(
    "package,activity,extras",
    [
        ("com.a;id", ".Main", None),
        ("-x", ".Main", None),
        ("com.example.app", ".Main;id", None),
        ("com.example.app", ".Main", ["a\nid"]),
        ("com.example.app\n", ".Main", None),
    ],
)
def test_bad_activity_input_never_reaches_adb(sent, package, activity, extras):
    result = asyncio.run(intent_runner.start_exported_activity(package, activity, extras))
    assert not result["ok"] and not sent


@pytest.mark.parametrize("uri", ["", "no-scheme", "app://a b", "app://a\nid"])
def test_bad_uri_never_reaches_adb(sent, uri):
    assert not asyncio.run(intent_runner.send_deep_link(uri))["ok"]
    assert not sent
