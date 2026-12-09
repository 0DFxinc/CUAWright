"""Validated data model for restricted browser replay artifacts."""

from __future__ import annotations

import re
from pathlib import PurePosixPath, PureWindowsPath

from ._browser_destinations import browser_origin

MAX_ACTIONS = 10_002
MAX_PROGRAM_BYTES = 96 * 1024 * 1024
TARGETED = frozenset({"click", "double_click_element", "input", "select_dropdown", "upload_file", "send_keys"})
BODY_KEYS = frozenset({"Tab", "Escape", "ArrowDown", "ArrowLeft", "ArrowRight", "ArrowUp", "Home", "End", "PageDown", "PageUp"})
OBSERVATIONS = frozenset({
    "done", "observe", "dropdown_options", "extract", "find_elements",
    "find_text", "retrieve_2fa_email", "search_page", "screenshot",
})
ALIASES = {
    "click_element": "click",
    "dbl_click_element_by_index": "double_click_element",
    "go_to_url": "navigate",
}
ATTRIBUTES = frozenset({"data-testid", "data-test", "data-cy", "id", "name", "aria-label", "aria-labelledby", "placeholder", "role", "type"})
FRAME_ATTRIBUTES = frozenset({"id", "name", "data-testid"})
_ENV_NAME = re.compile(r"[A-Z][A-Z0-9_]{0,95}")
_ACTION_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")
_TAG = re.compile(r"[a-z][a-z0-9-]{0,63}")
_SECRET = re.compile(r"<secret>([^<>]+)</secret>")
_KEY = re.compile(
    r"(?:(?:Alt|Control|Meta|Shift)\+){0,4}"
    r"(?:[a-zA-Z0-9]|Arrow(?:Down|Left|Right|Up)|Tab|Enter|Escape|Backspace|Delete|End|Home|PageDown|PageUp|Space)"
)

class UnsupportedOperation(ValueError):
    """The complete original program cannot be replayed as restricted operations."""

def text(value, *, limit: int = 240, empty: bool = False, multiline: bool = False) -> str:
    if (
        not isinstance(value, str)
        or len(value) > limit
        or not empty and not value
        or any(not char.isprintable() and not (multiline and char in "\n\t\r") for char in value)
        or any(marker in value.casefold() for marker in ("<redacted", "[redacted]", "<secret", "</secret"))
    ):
        raise ValueError("Invalid or redacted browser operation value")
    return value

def input_reference(value) -> str | None:
    match = _SECRET.fullmatch(value) if isinstance(value, str) else None
    return text(match.group(1), limit=512) if match else None

def env_name(value) -> str:
    if not isinstance(value, str) or not _ENV_NAME.fullmatch(value):
        raise ValueError("Invalid replay input environment name")
    return value

def operation_name(value) -> str:
    if not isinstance(value, str) or not _ACTION_NAME.fullmatch(value):
        raise ValueError("Invalid browser operation")
    return ALIASES.get(value, value)

def _authority_origin(value) -> str:
    if not isinstance(value, str) or browser_origin(value) != value:
        raise ValueError("Recorded frame origin is unavailable")
    return value

def _frame(value) -> dict:
    if not isinstance(value, dict):
        raise ValueError("Recorded frame identity is unavailable")
    kind = value.get("kind")
    origin = _authority_origin(value.get("origin"))
    if kind == "top" and value.keys() == {"kind", "origin"}:
        return {"kind": kind, "origin": origin}
    hops = value.get("hops")
    if kind != "frames" or value.keys() != {"kind", "origin", "hops"} or not isinstance(hops, list) or not 1 <= len(hops) <= 8:
        raise ValueError("Recorded frame identity is unavailable")
    encoded = []
    for hop in hops:
        if not isinstance(hop, dict) or hop.keys() != {"attribute", "value", "origin"} or hop["attribute"] not in FRAME_ATTRIBUTES:
            raise ValueError("Recorded frame identity is unavailable")
        encoded.append({
            "attribute": hop["attribute"], "value": text(hop["value"]), "origin": _authority_origin(hop["origin"]),
        })
    return {"kind": kind, "origin": origin, "hops": encoded}

def _target(value, *, body: bool = False) -> dict:
    if not isinstance(value, dict):
        raise ValueError("Recorded control identity is unavailable")
    tag = value.get("node_name")
    if isinstance(tag, str):
        tag = tag.lower()
    name = text(value.get("ax_name", ""), empty=True)
    raw = value.get("attributes", {})
    if not isinstance(tag, str) or not _TAG.fullmatch(tag) or not isinstance(raw, dict):
        raise ValueError("Recorded control identity is unavailable")
    attrs = {key: text(raw[key], empty=True) for key in sorted(ATTRIBUTES & raw.keys())}
    frame = _frame(value.get("frame_binding"))
    if not attrs and not name and not (body and tag == "body" and frame["kind"] == "top"):
        raise ValueError("Recorded control is not uniquely describable")
    return {"node_name": tag, "ax_name": name, "attributes": attrs, "frame_binding": frame}

def file_input(target: dict) -> bool:
    return target["node_name"] == "input" and target["attributes"].get("type", "").lower() == "file"

def file_basename(value) -> str:
    value = text(value, limit=255)
    if value in {".", ".."} or value != PurePosixPath(value).name or value != PureWindowsPath(value).name or ":" in value:
        raise ValueError("Invalid replay file name")
    return value

def _recorded_file(value) -> str:
    value = text(value, limit=4096)
    return file_basename(PureWindowsPath(PurePosixPath(value).name).name)

def _number(value, *, minimum: int, maximum: int, integer: bool = True):
    kinds = (int,) if integer else (int, float)
    if type(value) not in kinds or not minimum <= value <= maximum:
        raise ValueError("Invalid browser operation numeric argument")
    return value

def _boolean(value) -> bool:
    if type(value) is not bool:
        raise ValueError("Invalid browser operation flag")
    return value

def operation(name, params, target) -> dict:
    """Project only supported parameters. Raw element indices and paths are discarded."""
    name = operation_name(name)
    if not isinstance(params, dict):
        raise ValueError("Invalid browser operation parameters")
    if name == "send_keys" and target is None:
        raise UnsupportedOperation(name)
    expected_target = _target(target, body=name == "send_keys") if name in TARGETED else None
    args = {}
    if name in {"navigate", "open_tab"}:
        url = text(params.get("url"), limit=4096)
        browser_origin(url)
        args = {"url": url, "new_tab": _boolean(params.get("new_tab", name == "open_tab"))}
        name = "navigate"
    elif name in {"click", "double_click_element"}:
        if {"coordinate_x", "coordinate_y", "x", "y"} & params.keys():
            raise ValueError("Replay requires a recorded control")
    elif name == "input":
        value = params.get("text")
        reference = input_reference(value)
        if reference is None:
            value = text(value, limit=6000, empty=True, multiline=True)
            if expected_target["attributes"].get("type", "").casefold() == "password":
                raise ValueError("Password replay requires a declared input")
        if not _boolean(params.get("clear", True)):
            raise UnsupportedOperation(name)
        if expected_target["node_name"] not in {"input", "textarea"}:
            raise UnsupportedOperation(name)
        args = {"text": value, "clear": True}
    elif name == "upload_file":
        args = {"path": _recorded_file(params.get("path")), "owned_file_id": text(params.get("owned_file_id"), limit=512)}
        if not file_input(expected_target):
            if "chooser_input" not in params:
                raise UnsupportedOperation(name)
            chooser = _target(params["chooser_input"])
            if not file_input(chooser) or chooser["frame_binding"] != expected_target["frame_binding"]:
                raise UnsupportedOperation(name)
            args["chooser_input"] = chooser
    elif name == "select_dropdown":
        if expected_target["node_name"] != "select":
            raise UnsupportedOperation(name)
        args["text"] = text(params.get("text"), limit=6000)
    elif name == "scroll":
        args["amount"] = _number(params.get("amount"), minimum=-2400, maximum=2400)
    elif name == "wait":
        args["seconds"] = _number(params.get("seconds", 1), minimum=0, maximum=10, integer=False)
    elif name == "send_keys":
        value = text(params.get("keys", params.get("text")), limit=128)
        if not _KEY.fullmatch(value):
            raise UnsupportedOperation(name)
        if expected_target["node_name"] == "body" and (
            expected_target["attributes"] or expected_target["ax_name"]
            or expected_target["frame_binding"]["kind"] != "top" or value not in BODY_KEYS
        ):
            raise UnsupportedOperation(name)
        args["keys"] = value
    elif name == "set_dialog_policy":
        if _boolean(params.get("accept", False)):
            raise UnsupportedOperation(name)
        args["accept"] = False
    elif name == "find_text":
        args["text"] = text(params.get("text"), limit=6000)
    elif name == "screenshot" and (params.get("file_name") or params.get("path")):
        raise UnsupportedOperation(name)
    elif name not in OBSERVATIONS | {"go_back"}:
        raise UnsupportedOperation(name)
    raw_fields = args.keys() | ({"control", "index", "element_index"} if name in TARGETED else set())
    if name not in OBSERVATIONS and params.keys() - raw_fields - ({"text"} if name == "send_keys" else set()):
        raise UnsupportedOperation(name)
    return {"name": name, "params": args, "target": expected_target}

def destination_urls(step: dict) -> list[str]:
    urls = [step["params"]["url"]] if step["name"] == "navigate" else []
    target = step["target"]
    if target is not None:
        frame = target["frame_binding"]
        urls.extend([frame["origin"], *(hop["origin"] for hop in frame.get("hops", []))])
    return urls

def requirements(steps) -> tuple[tuple[str, ...], tuple[str, ...]]:
    inputs, files = set(), set()
    for step in steps:
        params = step["params"]
        if step["name"] == "input" and (reference := input_reference(params["text"])):
            inputs.add(reference)
        if step["name"] == "upload_file":
            files.add(params["owned_file_id"])
    return tuple(sorted(inputs)), tuple(sorted(files))
