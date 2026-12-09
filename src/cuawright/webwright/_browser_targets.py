"""Resolve a recorded semantic control inside its original effective origins."""

from __future__ import annotations

import json

from ._browser_destinations import browser_origin

_MATCH = """(node, target) => {
    if (!node.isConnected || node.ownerDocument !== document || node.localName !== target.node_name ||
        Object.entries(target.attributes).some(([k, v]) => node.getAttribute(k) !== v)) return false;
    const label = node.getAttribute("aria-label") || node.labels?.[0]?.innerText ||
        node.innerText || node.getAttribute("placeholder") || node.getAttribute("title") || "";
    return !target.ax_name || label.trim() === target.ax_name;
}"""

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

async def control_for(page, target, allows):
    binding = target["frame_binding"]
    frame = await recorded_frame(page, binding, allows)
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
        if target["attributes"].get("type") != "file" and not await candidate.is_visible():
            continue
        if await candidate.evaluate(_MATCH, target):
            matches.append(candidate)
    if len(matches) != 1 or frame is not await recorded_frame(page, binding, allows):
        raise ValueError("Recorded control is missing, ambiguous or stale")
    control = matches[0]
    if await control.owner_frame() is not frame or not await control.evaluate(_MATCH, target):
        raise ValueError("Recorded control left its document")
    return control, frame
