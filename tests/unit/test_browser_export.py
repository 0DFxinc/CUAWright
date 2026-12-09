import ast
import asyncio
import json
import re
from copy import deepcopy

import pytest

from cuawright.webwright import browser_replay, browser_export
from cuawright.webwright._browser_targets import recorded_frame

HOME = "https://shop.example.test"
CHILD = "https://widget.example.test"


def program(script_bytes):
    # Read the exported data and syntax without executing the downloaded Python.
    module = ast.parse(script_bytes)
    data = next(
        statement.value.args[0]
        for statement in module.body
        if isinstance(statement, ast.Assign) and statement.targets[0].id == "PROGRAM"
    )
    return json.loads(ast.literal_eval(data))


def target(tag="input", **attributes):
    return {
        "node_name": tag, "ax_name": "", "attributes": attributes,
        "frame_binding": {"kind": "top", "origin": HOME},
    }


def test_stable_bytes_preserve_literal_symbol_and_file_bindings(tmp_path):
    writer = browser_export.CuawrightScript()
    writer.record("navigate", {"url": HOME + "/catalog"})
    writer.record("input", {"text": "Café", "clear": True}, target(id="search"))
    writer.record("input", {"text": "<secret>Access label</secret>"}, target(id="pin", type="password"),
                  credential_reference="Access label")
    writer.record("upload_file", {"path": str(tmp_path / "photo.png"), "owned_file_id": "photo"},
                  target(id="upload", type="file"))
    copy = writer.actions
    copy[0]["params"]["url"] = CHILD
    immutable_requirement = "cuawright @ git+https://github.com/example/browser.git@" + "1" * 40
    kwargs = dict(allowed_domains=[HOME], allowed_placeholder_names=["Access label"],
                  inputs_env="EXAMPLE_INPUTS", files_env="EXAMPLE_FILES", install_requirement=immutable_requirement)
    output, report = writer.render(**kwargs)
    assert (output, report) == writer.render(**kwargs)
    data = program(output)
    assert data["actions"][0]["params"]["url"] == HOME + "/catalog"
    assert data["actions"][1]["params"]["text"] == "Café"
    assert data["actions"][2]["params"]["text"] == "<secret>Access label</secret>"
    assert data["actions"][3]["params"] == {"path": "photo.png", "owned_file_id": "photo"}
    assert str(tmp_path).encode() not in output
    assert immutable_requirement.encode() in output
    assert report.required_secrets == ("Access label",)
    assert report.required_uploads == ("photo",)
    assert data["inputs_env"] == "EXAMPLE_INPUTS" and data["files_env"] == "EXAMPLE_FILES"
    with pytest.raises(ValueError, match="immutable"):
        writer.render(**(kwargs | {"install_requirement": immutable_requirement + "\nextra"}))


@pytest.mark.parametrize("failure", ["failed operation", "unbound input", "partial recording"])
def test_incomplete_history_cannot_export_a_runnable_prefix(failure):
    script = browser_export.CuawrightScript()
    script.record("navigate", {"url": HOME})
    if failure == "failed operation":
        script.record("click", {}, target("button", id="submit"), completed=False)
    elif failure == "unbound input":
        script.record("input", {"text": "<secret>Access label</secret>"}, target(id="pin"))
    else:
        script.invalidate()
    script.record("navigate", {"url": HOME})
    assert not script.complete and script.actions == []
    with pytest.raises(ValueError, match="incomplete"):
        script.render(allowed_domains=[HOME])


@pytest.mark.parametrize("name,params", [
    ("set_dialog_policy", {"accept": True}), ("arbitrary_command", {}),
])
def test_unsupported_operation_produces_only_manual_review_bytes(name, params):
    script = browser_export.CuawrightScript()
    script.record("navigate", {"url": HOME})
    script.record(name, params)
    output, report = script.render(allowed_domains=[HOME])
    assert output == browser_export.render_unavailable()
    assert report.unsupported_actions == (name,)
    assert b"manual review is required" in output
    assert HOME.encode() not in output
    ast.parse(output)


def test_destination_grants_and_native_rules_fail_closed():
    script = browser_export.CuawrightScript()
    script.record("navigate", {"url": HOME + "/docs"})
    with pytest.raises(ValueError, match="destination"):
        script.render(allowed_domains=[CHILD])
    output, report = script.render(allowed_domains=[])
    assert report.allowed_domains == (HOME + ":443",)
    assert program(output)["allowed_domains"] == [HOME + ":443"]
    allows = browser_export.destination_authorizer(report.allowed_domains)
    assert allows(HOME + "/docs")
    for url in (HOME + ":8443/docs", "https://shop.example.test.attacker.test/", "https://user@shop.example.test/", "file:///private.txt"):
        assert not allows(url)
    rules = browser_export.native_destination_rules(report.allowed_domains)
    assert rules[0]["action"]["type"] == "block"
    regex = re.compile(rules[1]["condition"]["regexFilter"])
    assert regex.match("wss://shop.example.test/socket")
    assert not regex.match("wss://shop.example.test:8443/socket")


def test_incompatible_program_or_missing_material_never_touches_a_browser(tmp_path):
    script = browser_export.CuawrightScript()
    script.record("navigate", {"url": HOME})
    script.record("input", {"text": "<secret>Current input</secret>"}, target(id="field"),
                  credential_reference="Current input")
    script.record("upload_file", {"path": "report.txt", "owned_file_id": "report"}, target(id="upload", type="file"))
    data = program(script.render(allowed_domains=[HOME], allowed_placeholder_names=["Current input"])[0])
    with pytest.raises(ValueError, match="declared replay input"):
        asyncio.run(browser_replay.replay(data, None, None, inputs={}, files={}))
    tampered = deepcopy(data)
    tampered["actions"][0]["params"]["url"] = CHILD
    with pytest.raises(ValueError, match="approved destination"):
        asyncio.run(browser_replay.replay(tampered, None, None, inputs={"Current input": "fresh"}, files={}))
    regular = tmp_path / "report.txt"
    regular.write_bytes(b"inert data")
    _, uploads = browser_replay._material(data["actions"], {"Current input": "fresh"}, {"report": str(regular)})
    assert uploads["report"] == {"name": "report.txt", "mimeType": "text/plain", "buffer": b"inert data"}
    other = tmp_path / "other"
    other.mkdir()
    link = other / "report.txt"
    link.symlink_to(regular)
    with pytest.raises(ValueError, match="Cannot read"):
        asyncio.run(browser_replay.replay(data, None, None, inputs={"Current input": "fresh"}, files={"report": str(link)}))


@pytest.mark.parametrize("opaque", [None, "root", "child"])
def test_frame_requires_root_and_leaf_effective_origin(opaque):
    binding = {
        "kind": "frames", "origin": HOME,
        "hops": [{"attribute": "id", "value": "panel", "origin": CHILD}],
    }
    native = {
        "frame": {"id": "root", "url": HOME + "/doc"},
        "childFrames": [{"frame": {"id": "child", "url": CHILD + "/panel", "name": "panel"}}],
    }
    calls = []

    class Session:
        async def send(self, command, body=None):
            if command == "Page.getFrameTree":
                return {"frameTree": native}
            if command == "Page.createIsolatedWorld":
                return {"executionContextId": body["frameId"]}
            if command == "Runtime.evaluate":
                frame_id = body["contextId"]
                calls.append(frame_id)
                origin = HOME if frame_id == "root" else CHILD
                return {"result": {"value": "null" if frame_id == opaque else origin}}
            if command == "DOM.getFrameOwner":
                return {"backendNodeId": 1}
            if command == "DOM.describeNode":
                return {"node": {"attributes": ["id", "panel"]}}
            raise AssertionError(command)

        async def detach(self):
            calls.append("detached")

    class Child:
        url = CHILD + "/panel"
        name = "panel"

    leaf = Child()

    class Frame:
        url = HOME + "/doc"

        def locator(self, selector):
            assert selector == ':is(iframe,frame)[id="panel"]'
            return self

        async def count(self):
            return 1

        async def element_handle(self, **_):
            return self

        async def content_frame(self):
            return leaf

    class Page:
        main_frame = Frame()

        @property
        def context(self):
            return self

        async def new_cdp_session(self, page):
            assert page is self
            return Session()

    allowed = browser_export.destination_authorizer([HOME, CHILD])
    if opaque is None:
        assert asyncio.run(recorded_frame(Page(), binding, allowed)) is leaf
    else:
        with pytest.raises(PermissionError, match="effective document"):
            asyncio.run(recorded_frame(Page(), binding, allowed))
    assert calls == (["root", "detached"] if opaque == "root" else ["root", "child", "detached"])


@pytest.mark.parametrize("failing", [False, True])
def test_replay_uses_one_shot_dialog_scope_and_releases_it(monkeypatch, failing):
    script = browser_export.CuawrightScript()
    script.record("navigate", {"url": HOME})
    script.record("set_dialog_policy", {"accept": False})
    script.record("scroll", {"amount": -72})
    script.record("scroll", {"amount": 8})
    data = program(script.render(allowed_domains=[HOME])[0])
    events = []

    class Browser:
        url = "about:blank"
        listener = None

        async def goto(self, url, **_):
            events.append("navigate")
            self.url = url

        def once(self, name, listener):
            assert name == "dialog" and self.listener is None
            self.listener = listener
            events.append("armed")

        def remove_listener(self, name, listener):
            assert name == "dialog" and listener is not None
            self.listener = None
            events.append("disarmed")

        async def dismiss(self):
            events.append("dismissed")

        async def evaluate(self, expression, amount):
            assert "behavior: 'instant'" in expression
            events.append(amount)
            if self.listener is not None:
                await self.listener(self)
            if failing:
                raise ValueError("synthetic failure")

        async def route(self, pattern, guard):
            assert pattern == "**/*"
            events.append("guarded")

        async def unroute(self, pattern, guard):
            assert pattern == "**/*"
            events.append("released")

    browser = Browser()

    async def verify_policy(context, rules):
        assert context is browser and rules == browser_export.native_destination_rules([HOME])
        events.append("policy")

    monkeypatch.setattr(browser_replay.destinations, "require_destination_rules", verify_policy)
    coroutine = browser_replay.replay(data, browser, browser, inputs={}, files={})
    if failing:
        with pytest.raises(RuntimeError, match="operation 3"):
            asyncio.run(coroutine)
    else:
        asyncio.run(coroutine)
    expected = ["policy", "guarded", "navigate", "armed", -72, "dismissed", "disarmed"]
    if not failing:
        expected.append(8)
    assert events == expected + ["released"]


def test_maximum_normal_batch_records_complete_program():
    script = browser_export.CuawrightScript()
    script.record("navigate", {"url": HOME})
    for _ in range(2500):
        script.record("scroll", {"amount": 40})
    script.record("done", {"success": True})
    output, report = script.render(allowed_domains=[HOME])
    assert report.action_count == 2502 and not report.unsupported_actions
    assert len(program(output)["actions"]) == report.action_count


def test_control_changed_after_effective_origin_read_denies(monkeypatch):
    from cuawright.webwright import _browser_targets as targets

    class Element:
        checked = 0

        async def is_enabled(self):
            return True

        async def is_visible(self):
            return True

        async def owner_frame(self):
            return frame

        async def evaluate(self, _expression, _target):
            self.checked += 1
            return self.checked == 1

    element = Element()

    class Frame:
        def locator(self, selector):
            assert selector == 'input[id="edit"]'
            return self

        async def count(self):
            return 1

        def nth(self, index):
            assert index == 0
            return self

        async def element_handle(self, **_):
            return element

    frame = Frame()

    async def current(_page, _binding, _allows):
        return frame

    monkeypatch.setattr(targets, "recorded_frame", current)
    with pytest.raises(ValueError, match="left its document"):
        asyncio.run(targets.control_for(None, target(id="edit"), None))
    assert element.checked == 2


@pytest.mark.parametrize("confirmed", [True, False])
def test_native_select_rechecks_the_current_label(monkeypatch, confirmed):
    operations = []

    class Select:
        async def select_option(self, *, label, timeout):
            operations.append(label)

        async def evaluate(self, expression, label):
            assert "selectedOptions" in expression and label == "In stock"
            return confirmed

    async def held_control(_page, _target, _allows):
        return Select(), None

    monkeypatch.setattr(browser_replay, "control_for", held_control)
    script = browser_export.CuawrightScript()
    script.record("select_dropdown", {"text": "In stock"}, target("select", id="availability"))
    data = program(script.render(allowed_domains=[HOME])[0])
    page = type("Page", (), {"url": HOME})()
    action = browser_replay._apply(None, page, data["actions"][0], lambda _: True, {}, {})
    if confirmed:
        assert asyncio.run(action) is page
    else:
        with pytest.raises(ValueError, match="selection did not remain"):
            asyncio.run(action)
    assert operations == ["In stock"]


def test_unconfigured_destination_deduplicates_completed_navigation():
    script = browser_export.CuawrightScript()
    for _ in range(110):
        script.record("navigate", {"url": HOME + "/docs"})
    assert script.render(allowed_domains=[])[1].allowed_domains == (HOME + ":443",)
