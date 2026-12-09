"""Restricted Playwright effects for a host-admitted Webwright browser context."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from enum import Enum
from urllib.parse import urlsplit

from playwright.async_api import Error as BrowserError

from .typed_browser import _begin_native, _complete_native


class Operation(Enum):
    NAVIGATE = "navigate"
    OPEN_TAB = "open_tab"
    CLOSE_TAB = "close_tab"
    SWITCH_TAB = "switch_tab"
    GO_BACK = "go_back"
    CLICK = "click"
    DOUBLE_CLICK = "double_click"
    FILL = "fill"
    SELECT = "select"
    UPLOAD = "upload"
    CHOOSER_CLICK = "chooser_click"
    CHOOSER_FILES = "chooser_files"
    SEND_KEYS = "send_keys"
    SCROLL = "scroll"
    HOVER = "hover"


_TARGETED = {
    Operation.CLICK, Operation.DOUBLE_CLICK, Operation.FILL, Operation.SELECT,
    Operation.UPLOAD, Operation.CHOOSER_CLICK, Operation.CHOOSER_FILES, Operation.HOVER,
}
_KEYS = re.compile(r"(?:[A-Za-z][A-Za-z0-9]{0,20}\+){0,3}[A-Za-z0-9]{1,20}")


@dataclass(frozen=True)
class FormField:
    name: str
    url: str
    label: str
    encoding: str


_FORM_FIELD = r"""
    (element, approved) => {
        const {form} = element;
        if (!form || element.matches(":disabled") || element.name !== approved.name ||
            element.ownerDocument !== document || !document.documentElement.contains(element) ||
            [...form.elements].filter(field => field.name === approved.name).length !== 1) return false;
        const normalize = value => (value || "").trim().replace(/\s+/g, " ").toLowerCase();
        const matches = [...document.querySelectorAll("button, input[type=submit i]")].filter(candidate => {
            if (candidate.type !== "submit" || !candidate.form || candidate.matches(":disabled") ||
                !candidate.checkVisibility({opacityProperty: true, visibilityProperty: true})) return false;
            const owner = candidate.form;
            const destination = candidate.hasAttribute("formaction") ? candidate.formAction : owner.action;
            const method = candidate.hasAttribute("formmethod") ? candidate.formMethod : owner.method;
            const encoding = candidate.hasAttribute("formenctype") ? candidate.formEnctype : owner.enctype;
            const target = candidate.getAttribute("formtarget") ?? owner.getAttribute("target") ??
                document.querySelector("base[target]")?.target;
            const label = normalize(candidate.getAttribute("aria-label") || candidate.innerText || candidate.value);
            return destination === approved.url && method === "post" && encoding === approved.encoding &&
                (!target || target.toLowerCase() === "_self") && label === approved.label;
        });
        if (matches.length !== 1 || matches[0].form !== form) return false;
        if (approved.value !== undefined) {
            const prototype = element instanceof HTMLInputElement ? HTMLInputElement.prototype :
                element instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : null;
            if (!prototype || element.readOnly || !element.checkVisibility({
                opacityProperty: true, visibilityProperty: true,
            })) return false;
            const setValue = Object.getOwnPropertyDescriptor(prototype, "value").set;
            setValue.call(element, approved.value);
            element.dispatchEvent(new InputEvent("input", {bubbles: true, inputType: "insertText"}));
        }
        return true;
    }
"""


@dataclass(frozen=True)
class VisibleList:
    identity: str
    count: int


@dataclass(frozen=True)
class DocumentObservation:
    document: str
    digest: str
    lists: tuple[VisibleList, ...]
    related_list: str | None = None


_VISIBLE_STATE = """
relatedId => {
    if (!document.body) return null;
    const visible = element => element.checkVisibility({opacityProperty: true, visibilityProperty: true});
    const all = [...document.querySelectorAll('ul, ol, [role=list]')].filter(visible);
    const text = document.body.innerText;
    if (all.length > 32 || text.length > 12000) return null;
    const ids = globalThis.cuawrightObservedLists ??= {nodes: new WeakMap(), next: 0};
    const lists = [];
    for (const list of all) {
        if (!ids.nodes.has(list)) ids.nodes.set(list, ++ids.next);
        const items = [...list.children].filter(item => (item.localName === 'li' ||
            item.getAttribute('role') === 'listitem') && visible(item));
        if (items.length > 10000) return null;
        lists.push({id: String(ids.nodes.get(list)), count: items.length});
    }
    const related = relatedId && document.querySelectorAll('#' + CSS.escape(relatedId));
    const associated = related && related.length === 1 && all.includes(related[0]) ?
        String(ids.nodes.get(related[0])) : null;
    return {origin: globalThis.origin, text, lists, associated};
}
"""


class NativeBrowser:
    """Use native effects only after current host authority and context checks."""

    def __init__(self, context, authorize, allow_document):
        self._context = context
        self._authorize = authorize
        self._allow_document = allow_document

    async def _check(self, page, frame=None, *, blank=False, current=None) -> None:
        context = self._context()
        if context is None or page.context is not context:
            raise PermissionError("browser page is outside its admitted context")
        try:
            await self._authorize()
        except (ValueError, OSError, BrowserError) as exc:
            raise PermissionError("browser owner did not permit the operation") from exc
        if context is not self._context() or page.context is not context:
            raise PermissionError("browser context changed")
        if (not (blank and page.url == "about:blank") and not self._allow_document(page.url)) or (
            frame is not None and not self._allow_document(frame.url)
        ):
            raise PermissionError("browser document is outside its admitted scope")
        if current is not None and not current():
            raise PermissionError("browser operation left its original document")

    async def _target(self, page, element, timeout):
        if element is None:
            raise ValueError("native browser control is unavailable")
        if not hasattr(element, "owner_frame"):
            element = await element.element_handle(timeout=timeout)
        frame = await element.owner_frame() if element is not None else None
        if frame is None or frame.page is not page:
            raise PermissionError("browser control is outside its admitted page")
        return element, frame

    async def execute(
        self, page, operation: Operation, *, target=None, value=None, timeout=None,
        wait_until: str = "domcontentloaded", no_wait_after: bool | None = None, current=None, before_effect=None, prove_effect=None,
    ):
        """Dispatch only one fixed operation. Values come from the host's checked intent."""
        if not isinstance(operation, Operation):
            raise ValueError("unknown browser operation")
        frame = None
        if operation in _TARGETED:
            element = target.element if operation is Operation.CHOOSER_FILES else target
            resolved, frame = await self._target(page, element, timeout)
            if operation is not Operation.CHOOSER_FILES:
                target = resolved
        await self._check(page, frame, blank=operation is Operation.NAVIGATE, current=current)
        options = {} if timeout is None else {"timeout": timeout}
        click_options = options if no_wait_after is None else {**options, "no_wait_after": no_wait_after}
        if operation is Operation.NAVIGATE:
            parts = urlsplit(value)
            if (parts.scheme not in {"https", "http"} or not parts.hostname or parts.username or parts.password
                    or not self._allow_document(value)):
                raise ValueError("invalid browser navigation")
            _begin_native(self, operation.value)
            response = await page.goto(value, wait_until=wait_until, **options)
            _complete_native(operation.value)
            return response
        if operation is Operation.SEND_KEYS and (not isinstance(value, str) or not _KEYS.fullmatch(value)):
            raise ValueError("invalid browser keyboard gesture")
        if operation is Operation.SCROLL and (type(value) is not int or abs(value) > 2400):
            raise ValueError("invalid browser scroll")
        evidence = None
        if prove_effect is not None:
            evidence = await prove_effect(target)
            await self._check(page, frame, current=current)
        identity = Operation.UPLOAD.value if operation is Operation.CHOOSER_FILES else operation.value
        _begin_native(self, identity)
        if before_effect is not None:
            before_effect()
        result = await self._execute(page, operation, target, value, options, click_options, wait_until)
        if evidence is not None and await prove_effect(target, settled=True) != evidence:
            evidence = None
        _complete_native(identity, evidence)
        return result

    @staticmethod
    async def _execute(page, operation, target, value, options, click_options, wait_until):
        match operation:
            case Operation.OPEN_TAB:
                return await page.context.new_page()
            case Operation.CLOSE_TAB:
                return await page.close()
            case Operation.SWITCH_TAB:
                return await page.bring_to_front()
            case Operation.GO_BACK:
                return await page.go_back(wait_until=wait_until, **options)
            case Operation.CLICK:
                return await target.click(**click_options)
            case Operation.DOUBLE_CLICK:
                return await target.dblclick(**options)
            case Operation.FILL:
                return await target.fill(value, **options)
            case Operation.SELECT:
                selector = {"index": value} if type(value) is int else {"label": value}
                return await target.select_option(**selector, **options)
            case Operation.UPLOAD:
                return await target.set_input_files(value, **options)
            case Operation.CHOOSER_CLICK:
                async with page.expect_file_chooser(**options) as pending:
                    await target.click(**options)
                return await pending.value
            case Operation.CHOOSER_FILES:
                return await target.set_files(value, **options)
            case Operation.SEND_KEYS:
                return await page.keyboard.press(value)
            case Operation.SCROLL:
                return await page.mouse.wheel(0, value)
            case Operation.HOVER:
                return await target.hover(**options)
            case _:
                raise ValueError("unknown browser operation")

    async def bound_form_field(self, page, control, field: FormField, *, value: str | None = None, current=None) -> bool:
        element, frame = await self._target(page, control, 2000)
        await self._check(page, frame, current=current)
        permit = {"name": field.name, "url": field.url, "label": field.label, "encoding": field.encoding}
        if value is not None:
            permit["value"] = value
            _begin_native(self, Operation.FILL.value)
        accepted = await element.evaluate(_FORM_FIELD, permit) is True
        if accepted and value is not None:
            _complete_native(Operation.FILL.value)
        return accepted

    async def observe(self, page, *, control=None) -> DocumentObservation | None:
        """Read bounded visible facts in a native isolated world."""
        related_id = None
        if control is not None:
            control, frame = await self._target(page, control, 2000)
            if frame is not page.main_frame:
                return None
            related_id = await control.get_attribute("aria-controls")
            if not related_id or len(related_id) > 120 or len(related_id.split()) != 1:
                return None
        await self._check(page)
        original_url = page.url
        cdp = await page.context.new_cdp_session(page)
        try:
            opened = (await cdp.send("Page.getFrameTree"))["frameTree"]["frame"]
            if opened.get("url") != original_url or not opened.get("loaderId"):
                return None
            world = await cdp.send("Page.createIsolatedWorld", {
                "frameId": opened["id"], "worldName": "cuawright-step-observation",
            })
            probe = {
                "contextId": world["executionContextId"], "returnByValue": True,
                "expression": f"({_VISIBLE_STATE})({json.dumps(related_id)})",
            }
            sample = (await cdp.send("Runtime.evaluate", probe)).get("result", {}).get("value")
            await self._check(page)
            if control is not None:
                if await control.owner_frame() is not page.main_frame or await control.get_attribute("aria-controls") != related_id:
                    return None
                refreshed = (await cdp.send("Runtime.evaluate", probe)).get("result", {}).get("value")
                if not isinstance(sample, dict) or not isinstance(refreshed, dict) or any(
                    sample[key] != refreshed[key] for key in ("origin", "lists", "associated")
                ):
                    return None
                sample = refreshed
            closed = (await cdp.send("Page.getFrameTree"))["frameTree"]["frame"]
            if any(opened.get(key) != closed.get(key) for key in ("id", "loaderId", "url")) or page.url != original_url:
                return None
        finally:
            await cdp.detach()
        view = sample
        if not isinstance(view, dict) or view.get("origin") in {None, "null"} or view["origin"] != opened.get("securityOrigin"):
            return None
        visible_lists = tuple(VisibleList(item["id"], item["count"]) for item in view["lists"])
        digest = hashlib.sha256(json.dumps([view["text"], view["lists"]], ensure_ascii=False).encode()).hexdigest()
        return DocumentObservation(opened["loaderId"], digest, visible_lists, view["associated"])
