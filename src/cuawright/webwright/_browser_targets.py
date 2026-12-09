"""Resolve a recorded semantic control inside its original effective origins."""

from __future__ import annotations

import json
import re

import yaml

from ._browser_destinations import browser_origin
from ._browser_program import ATTRIBUTES, file_input

_DESCRIBE = """(node, attributes) => {
    if (!node.isConnected || node.ownerDocument !== document) return null;
    const path = [];
    for (let ancestor = node; ancestor !== document.documentElement; ancestor = ancestor.parentElement) {
        if (!ancestor?.parentElement || path.length >= 80) return null;
        path.push(' > :nth-child(' + (Array.from(ancestor.parentElement.children).indexOf(ancestor) + 1) + ')');
    }
    const attrs = Object.fromEntries(attributes.filter(key => node.hasAttribute(key))
        .map(key => [key, node.getAttribute(key)]));
    const fallback = node.getAttribute("aria-label") || node.labels?.[0]?.innerText ||
        node.innerText || node.getAttribute("placeholder") || node.getAttribute("title") || "";
    return {node_name:node.localName, attributes:attrs, fallback, pointer:':root' + path.reverse().join('')};
}"""
_ROLE_AND_NAME = re.compile(r'([a-z][a-z0-9_-]*)(?: ("(?:[^"\\]|\\.)*"))?(?: \[[^\]]*\])*')

def _attribute(name, value):
    return f"[{name}={json.dumps(value, ensure_ascii=False)}]"

async def _assert_origin(cdp, node, frame, expected, allows):
    native = node["frame"]
    if native.get("url") != frame.url or not allows(frame.url) or browser_origin(frame.url) != expected:
        raise PermissionError("Recorded document changed")
    world = await cdp.send("Page.createIsolatedWorld", {"frameId": native["id"], "worldName": "cuawright-replay-origin"})
    result = await cdp.send("Runtime.evaluate", {
        "contextId": world["executionContextId"], "expression": "globalThis.origin", "returnByValue": True,
    })
    if result.get("result", {}).get("value") != expected or frame.url != native["url"]:
        raise PermissionError("Recorded effective document origin changed")

async def _child(cdp, parent, frame, hop):
    matches = []
    for child in parent.get("childFrames", ()):
        native = child["frame"]
        if native.get("url") == frame.url and native.get("name", "") == frame.name:
            owner = await cdp.send("DOM.getFrameOwner", {"frameId": native["id"]})
            element = await cdp.send("DOM.describeNode", {"backendNodeId": owner["backendNodeId"]})
            attributes = iter(element["node"].get("attributes", ()))
            if dict(zip(attributes, attributes)).get(hop["attribute"]) == hop["value"]:
                matches.append(child)
    if len(matches) != 1:
        raise ValueError("Recorded native frame is missing or ambiguous")
    return matches[0]

async def recorded_frame(page, binding, allows):
    cdp = await page.context.new_cdp_session(page)
    try:
        tree = (await cdp.send("Page.getFrameTree"))["frameTree"]
        frame = page.main_frame
        await _assert_origin(cdp, tree, frame, binding["origin"], allows)
        for hop in binding.get("hops", ()):
            owners = frame.locator(":is(iframe,frame)" + _attribute(hop["attribute"], hop["value"]))
            if await owners.count() != 1:
                raise ValueError("Recorded frame owner is missing or ambiguous")
            element = await owners.element_handle(timeout=5000)
            frame = await element.content_frame() if element is not None else None
            if frame is None:
                raise ValueError("Recorded frame owner has no document")
            tree = await _child(cdp, tree, frame, hop)
            await _assert_origin(cdp, tree, frame, hop["origin"], allows)
        return frame
    finally:
        await cdp.detach()

async def same_control(first, second) -> bool:
    return await first.evaluate("(node, other) => node.isConnected && node === other", second) is True

def _native_name(snapshot: str) -> str | None:
    if not snapshot or len(snapshot) > 8192:
        return None
    # Read just the root accessibility key, without parsing its children or values.
    value = yaml.safe_load(snapshot.splitlines()[0])
    if not isinstance(value, list) or len(value) != 1:
        return None
    root = value[0]
    key = next(iter(root), None) if isinstance(root, dict) and len(root) == 1 else root
    match = _ROLE_AND_NAME.fullmatch(key) if isinstance(key, str) else None
    if match and match[1] != "text" and match[2] is not None:
        return json.loads(match[2])
    return None

async def describe_control(element) -> dict:
    """Return the held control's semantic identity without its input value."""
    view = await element.evaluate(_DESCRIBE, sorted(ATTRIBUTES))
    frame = await element.owner_frame()
    if not view or frame is None:
        raise ValueError("Recorded control left its document")
    locator = frame.locator(view["pointer"])
    candidate = await locator.element_handle(timeout=5000)
    if candidate is None or not await same_control(element, candidate):
        raise ValueError("Recorded control changed during description")
    # Chromium's accessibility snapshot resolves aria-labelledby precedence.
    name = _native_name(await locator.aria_snapshot(timeout=5000, depth=1))
    if name is None and "aria-labelledby" in view["attributes"]:
        raise ValueError("Recorded accessible name is unavailable")
    current = await locator.element_handle(timeout=5000)
    if (
        current is None or not await same_control(element, current)
        or await element.evaluate(_DESCRIBE, sorted(ATTRIBUTES)) != view
    ):
        raise ValueError("Recorded control changed during description")
    return {
        "node_name": view["node_name"], "attributes": view["attributes"],
        "ax_name": name if name is not None else " ".join(view["fallback"].split()),
    }

async def _unique_control(frame, target):
    query = target["node_name"] + "".join(_attribute(k, v) for k, v in target["attributes"].items())
    candidates = frame.locator(query)
    count = await candidates.count()
    if not 1 <= count <= 128:
        raise ValueError("Recorded control is missing or ambiguous")
    matches = []
    for i in range(count):
        candidate = await candidates.nth(i).element_handle(timeout=5000)
        if candidate is None or not await candidate.is_enabled():
            continue
        if not file_input(target) and not await candidate.is_visible():
            continue
        if target["node_name"] != "body":
            try:
                description = await describe_control(candidate)
            except ValueError:
                continue
            attrs = description["attributes"]
            name = " ".join(target["ax_name"].split())
            if (
                description["node_name"] != target["node_name"]
                or any(attrs.get(key) != value for key, value in target["attributes"].items())
                or (name and description["ax_name"] != name)
                or (not name and "aria-labelledby" in attrs)
            ):
                continue
        matches.append(candidate)
    if len(matches) != 1 or await candidates.count() != count:
        raise ValueError("Recorded control is missing or ambiguous")
    return matches[0]

async def control_for(page, target, allows):
    binding = target["frame_binding"]
    frame = await recorded_frame(page, binding, allows)
    held = await _unique_control(frame, target)
    if frame is not await recorded_frame(page, binding, allows):
        raise ValueError("Recorded control left its document")
    current = await _unique_control(frame, target)
    if await current.owner_frame() is not frame or not await same_control(held, current):
        raise ValueError("Recorded control left its document")
    return held, frame
