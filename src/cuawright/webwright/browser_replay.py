"""Interpret CUAWright's bounded exported data in an owned Chromium context."""

from __future__ import annotations

import argparse
import asyncio
import json
import mimetypes
import os
import stat
from collections.abc import Mapping
from pathlib import Path
from tempfile import TemporaryDirectory

from . import _browser_destinations as destinations, _browser_program as grammar
from ._browser_targets import control_for, same_control

_TIMEOUT = 5000
_MAX_FILE_BYTES = 25 * 1024 * 1024
_MAX_MATERIAL_BYTES = 50 * 1024 * 1024
_PROGRAM_FIELDS = {"version", "allowed_domains", "actions", "inputs_env", "files_env"}

def _validated(program):
    if (
        not isinstance(program, dict) or program.keys() != _PROGRAM_FIELDS
        or type(program["version"]) is not int or program["version"] != 1
    ):
        raise ValueError("Unsupported browser script format")
    actions = program["actions"]
    if not isinstance(actions, list) or not 1 <= len(actions) <= grammar.MAX_ACTIONS:
        raise ValueError("Invalid browser script actions")
    if not isinstance(program["allowed_domains"], list):
        raise ValueError("Invalid browser script destinations")
    domains = destinations.normalize_domains(program["allowed_domains"])
    if not domains or list(domains) != program["allowed_domains"]:
        raise ValueError("Invalid browser script destinations")
    grammar.env_name(program["inputs_env"])
    grammar.env_name(program["files_env"])
    allows = destinations.destination_authorizer(domains)
    steps = []
    for step in actions:
        if not isinstance(step, dict) or step.keys() != {"name", "params", "target"}:
            raise ValueError("Invalid browser script action")
        projected = grammar.operation(step["name"], step["params"], step["target"])
        if projected != step or any(not allows(url) for url in grammar.destination_urls(projected)):
            raise ValueError("Browser script action leaves its approved destination or shape")
        steps.append(projected)
    if len(json.dumps(program, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()) > grammar.MAX_PROGRAM_BYTES:
        raise ValueError("Browser script exceeds the replay size limit")
    return steps, allows, destinations.native_destination_rules(domains)

def _read_file(value, expected_name: str, limit: int) -> dict:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError("Missing approved replay file")
    path = Path(value)
    if path.name != expected_name:
        raise ValueError("Replay file does not match its recorded name")
    # Hold the original descriptor from the regular-file check through the read.
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as source:
        observed = os.fstat(source.fileno())
        if not stat.S_ISREG(observed.st_mode) or observed.st_size > limit:
            raise ValueError("Replay file is not an eligible regular file")
        buffer = source.read(limit + 1)
        if len(buffer) != observed.st_size or len(buffer) > limit:
            raise ValueError("Replay file size changed")
    mime = mimetypes.guess_type(expected_name)[0] or "application/octet-stream"
    return {"name": expected_name, "mimeType": mime, "buffer": buffer}

def _material(steps, inputs, files):
    needed_inputs, needed_files = grammar.requirements(steps)
    if not isinstance(inputs, Mapping) or not isinstance(files, Mapping):
        raise ValueError("Replay inputs and files must be mappings")
    secrets = {}
    for ref in needed_inputs:
        value = inputs.get(ref)
        if not isinstance(value, str) or not value or len(value) > 6000:
            raise ValueError("Missing declared replay input")
        secrets[ref] = value
    names = {}
    for step in steps:
        if step["name"] == "upload_file":
            params = step["params"]
            ref, name = params["owned_file_id"], params["path"]
            if names.setdefault(ref, name) != name:
                raise ValueError("Replay file reference has conflicting names")
    uploads, remaining = {}, _MAX_MATERIAL_BYTES
    try:
        for ref in needed_files:
            uploads[ref] = _read_file(files.get(ref), names[ref], min(_MAX_FILE_BYTES, remaining))
            remaining -= len(uploads[ref]["buffer"])
    except OSError:
        raise ValueError("Cannot read approved replay file") from None
    return secrets, uploads

async def _select(control, label):
    chosen = await control.evaluate_handle("""(node, label) => {
        const matches = Array.from(node.options).filter(option => option.label === label);
        return matches.length === 1 && !matches[0].matches(':disabled') ? matches[0] : null;
    }""", label)
    try:
        option = chosen.as_element()
        if option is None:
            raise ValueError("Recorded dropdown option is missing or ambiguous")
        value = await option.evaluate("(option) => option.value.length <= 4096 ? option.value : null")
        if not isinstance(value, str):
            raise ValueError("Recorded dropdown value is unavailable")
        selected = await control.select_option(element=option, timeout=_TIMEOUT)
        stays_selected = await control.evaluate("""(node, expected) => {
            const {option, label, value} = expected;
            return node.selectedOptions.length === 1 && node.selectedOptions[0] === option &&
                option.label === label && option.value === value;
        }""", {"option": option, "label": label, "value": value})
        if selected != [value] or not stays_selected:
            raise ValueError("Recorded selection did not remain in place")
    finally:
        await chosen.dispose()

async def _apply(context, page, step, allows, inputs, uploads):
    name, args, target = step["name"], step["params"], step["target"]
    if name == "navigate":
        if args["new_tab"]:
            page = await context.new_page()
        await page.goto(args["url"], wait_until="domcontentloaded", timeout=_TIMEOUT)
    elif not allows(page.url):
        raise PermissionError("Browser document is outside the recorded destinations")
    elif target is not None:
        control, frame = await control_for(page, target, allows)
        if name == "click":
            await control.click(timeout=_TIMEOUT)
        elif name == "double_click_element":
            await control.dblclick(timeout=_TIMEOUT)
        elif name == "input":
            reference = grammar.input_reference(args["text"])
            if reference is None and (await control.get_attribute("type") or "").casefold() == "password":
                raise PermissionError("Password replay requires a declared input")
            await control.fill(inputs[reference] if reference else args["text"], timeout=_TIMEOUT)
        elif name == "select_dropdown":
            await _select(control, args["text"])
        elif name == "upload_file":
            payload = uploads[args["owned_file_id"]]
            if grammar.file_input(target):
                await control.set_input_files(payload, timeout=_TIMEOUT)
            else:
                async with page.expect_file_chooser(timeout=_TIMEOUT) as pending:
                    await control.click(timeout=_TIMEOUT)
                chooser = await pending.value
                selected, input_frame = await control_for(page, args["chooser_input"], allows)
                if input_frame is not frame or await chooser.element.owner_frame() is not frame or not await same_control(selected, chooser.element):
                    raise PermissionError("Recorded file chooser changed input")
                await chooser.set_files(payload, timeout=_TIMEOUT)
        elif name == "send_keys":
            if not await control.evaluate(
                """(node) => node.isConnected && node.ownerDocument.hasFocus() &&
                    node.ownerDocument.activeElement === node""",
            ):
                raise PermissionError("Recorded keyboard focus changed")
            if target["node_name"] == "body":
                await page.keyboard.press(args["keys"])
            else:
                await control.press(args["keys"], timeout=_TIMEOUT)
    elif name == "go_back":
        await page.go_back(wait_until="domcontentloaded", timeout=_TIMEOUT)
    elif name == "scroll":
        await page.evaluate("(pixels) => scrollBy({left: 0, top: pixels, behavior: 'instant'})", args["amount"])
    elif name == "wait":
        await asyncio.sleep(args["seconds"])
    if not allows(page.url):
        raise PermissionError("Browser operation left its approved destinations")
    return page

async def _dismiss(dialog):
    await dialog.dismiss()

async def _execute(page, context, steps, allows, rules, values, uploads):
    await asyncio.wait_for(destinations.require_destination_rules(context, rules), timeout=10)

    async def guard(route):
        if allows(route.request.url):
            await route.continue_()
        else:
            await route.abort("blockedbyclient")

    await context.route("**/*", guard)
    try:
        dismissal = False
        for index, step in enumerate(steps, 1):
            name = step["name"]
            if name == "set_dialog_policy":
                dismissal = True
                continue
            armed_page = page if dismissal else None
            dismissal = False
            if name in grammar.OBSERVATIONS:
                continue  # A prior observation cannot certify the new run.
            if armed_page is not None:
                armed_page.once("dialog", _dismiss)
            try:
                page = await asyncio.wait_for(_apply(context, page, step, allows, values, uploads), timeout=20)
            except Exception:
                raise RuntimeError(f"Browser replay stopped at operation {index} ({name}).") from None
            finally:
                if armed_page is not None:
                    armed_page.remove_listener("dialog", _dismiss)
    finally:
        await context.unroute("**/*", guard)

async def replay(program: dict, page, context, *, inputs: Mapping, files: Mapping) -> None:
    """Replay typed records in an exact guarded context with fresh local inputs."""
    steps, allows, rules = _validated(program)
    if context is None or getattr(page, "context", None) is not context:
        raise ValueError("Replay page does not belong to its checked context")
    values, uploads = _material(steps, inputs, files)
    await _execute(page, context, steps, allows, rules, values, uploads)

def _read_environment(name):
    raw = os.getenv(name, "{}")
    if len(raw) > 256_000:
        raise ValueError("Replay input environment exceeds its limit")
    return json.loads(raw)

async def _local(program, headed):
    from playwright.async_api import async_playwright

    steps, allows, rules = _validated(program)
    values, uploads = _material(steps, _read_environment(program["inputs_env"]), _read_environment(program["files_env"]))
    with TemporaryDirectory(prefix="cuawright-replay-") as directory:
        extension = Path(directory)
        destinations.write_native_destination_extension(extension)
        async with async_playwright() as playwright:
            browser = await playwright.chromium.launch(
                headless=not headed,
                args=[destinations.NATIVE_DESTINATION_BROWSER_ARG, "--disable-background-networking", "--disable-quic"],
                **destinations.NATIVE_DESTINATION_LAUNCH_OPTIONS,
            )
            try:
                context = await browser.new_context(service_workers="block", accept_downloads=False)
                extension_id = await asyncio.wait_for(destinations.load_native_destination_extension(browser, extension), timeout=10)
                await asyncio.wait_for(destinations.install_native_destination_rules(context, extension_id, rules), timeout=10)
                page = await context.new_page()
                await _execute(page, context, steps, allows, rules, values, uploads)
            finally:
                await browser.close()

def main(program: dict) -> None:
    parser = argparse.ArgumentParser(description="Replay a restricted CUAWright browser script")
    parser.add_argument("--headed", action="store_true")
    options = parser.parse_args()
    try:
        asyncio.run(_local(program, options.headed))
    except ModuleNotFoundError:
        parser.exit(1, "Install the matching CUAWright SDK and Playwright Chromium.\n")
    except (ValueError, OSError, RuntimeError):
        parser.exit(1, "Browser replay stopped. Check the recorded scope and current inputs.\n")
