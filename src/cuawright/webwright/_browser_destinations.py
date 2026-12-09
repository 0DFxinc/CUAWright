"""Network destinations for the restricted Chromium replay and its callers."""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

NATIVE_DESTINATION_LAUNCH_OPTIONS = {
    "channel": "chromium",
    "ignore_default_args": ["--disable-extensions"],
}
NATIVE_DESTINATION_BROWSER_ARG = "--enable-unsafe-extension-debugging"
_EXTENSION_TITLE = "CUAWright Replay Network Policy"
_EXTENSION_ID = re.compile(r"[a-p]{32}")
_DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*")
_PORTS = {"http": 80, "https": 443}
_RESOURCES = (
    "main_frame sub_frame stylesheet script image font object xmlhttprequest "
    "ping csp_report media websocket webtransport webbundle other"
).split()

@dataclass(frozen=True)
class _Host:
    scheme: str
    host: str
    port: int | None
    subdomains: bool = False

def _address(value: str, *, policy: bool = False) -> _Host:
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= 4096
        or "\\" in value
        or any(ord(char) <= 32 or ord(char) == 127 for char in value)
    ):
        raise ValueError("Invalid browser destination")
    parsed = urlsplit(value if not policy or "://" in value else "//" + value)
    scheme = parsed.scheme
    if scheme not in _PORTS and not (policy and not scheme):
        raise ValueError("Invalid browser destination scheme")
    if (
        parsed.username is not None
        or parsed.password is not None
        or not re.fullmatch(r"\[[a-fA-F0-9:.]+\](?::[0-9]+)?|[A-Za-z0-9.*-]+(?::[0-9]+)?", parsed.netloc)
        or (policy and (parsed.path not in {"", "/"} or "?" in value or "#" in value))
    ):
        raise ValueError("Invalid browser destination authority")
    port = parsed.port
    host = (parsed.hostname or "").rstrip(".").lower()
    wildcard = policy and host.startswith("*.")
    if wildcard:
        host = host[2:]
    if ":" in host:
        if wildcard or "%" in host:
            raise ValueError("Invalid browser destination host")
        host = str(ipaddress.IPv6Address(host))
    elif not host.isascii() or len(host) > 253 or not _DOMAIN.fullmatch(host):
        raise ValueError("Invalid browser destination host")
    if port == 0:
        raise ValueError("Invalid browser destination port")
    return _Host(scheme, host, port, wildcard)

def _host_text(host: str) -> str:
    return f"[{host}]" if ":" in host else host

def browser_origin(url: str, *, pin_port: bool = False) -> str:
    value = _address(url)
    port = value.port or _PORTS[value.scheme]
    suffix = f":{port}" if pin_port or port != _PORTS[value.scheme] else ""
    return f"{value.scheme}://{_host_text(value.host)}{suffix}"

def normalize_domains(domains) -> tuple[str, ...]:
    if isinstance(domains, str):
        raise ValueError("Browser domains must be a collection")
    normalized = set()
    for index, domain in enumerate(domains):
        if index >= 100:
            raise ValueError("Too many browser destinations")
        # A local file grant from a caller is not a remote request grant.
        if domain == "file:":
            continue
        grant = _address(domain, policy=True)
        prefix = f"{grant.scheme}://" if grant.scheme else ""
        host = _host_text(grant.host)
        port = f":{grant.port}" if grant.port is not None else ""
        normalized.add(prefix + ("*." if grant.subdomains else "") + host + port)
    return tuple(sorted(normalized))

def destination_authorizer(domains):
    permitted = tuple(_address(domain, policy=True) for domain in normalize_domains(domains))

    def allows(url: str) -> bool:
        try:
            address = _address(url)
        except (ValueError, TypeError):
            return False
        port = address.port or _PORTS[address.scheme]
        for grant in permitted:
            host_ok = (
                address.host.endswith("." + grant.host)
                if grant.subdomains
                else address.host == grant.host
            )
            if host_ok and grant.scheme in {"", address.scheme} and grant.port in {None, port}:
                return True
        return False

    return allows

def native_destination_rules(domains) -> list[dict]:
    """Compile a default-deny Chromium policy from the same destination grants."""
    allow_patterns = set()
    for domain in normalize_domains(domains):
        grant = _address(domain, policy=True)
        host = re.escape(_host_text(grant.host))
        if ":" not in grant.host:
            host += r"[.]*"
        if grant.subdomains:
            host = r"(?:[a-z0-9-]+[.])+" + host
        for scheme, socket in (("http", "ws"), ("https", "wss")):
            if grant.scheme not in {"", scheme}:
                continue
            if grant.port is None:
                port = r"(?::[0-9]{1,5})?"
            elif grant.port == _PORTS[scheme]:
                port = f"(?::{grant.port})?"
            else:
                port = f":{grant.port}"
            allow_patterns.add(f"^(?:{scheme}|{socket})://{host}{port}/")
    patterns = [("block", r"^(?:https?|wss?)://")]
    patterns.extend(("allow", pattern) for pattern in sorted(allow_patterns))
    return [
        {
            "id": index,
            "priority": 1 if effect == "block" else 2,
            "action": {"type": effect},
            "condition": {"regexFilter": expression, "resourceTypes": list(_RESOURCES)},
        }
        for index, (effect, expression) in enumerate(patterns, 1)
    ]

def write_native_destination_extension(directory: Path) -> None:
    manifest = {
        "manifest_version": 3,
        "name": _EXTENSION_TITLE,
        "version": "1.0",
        "incognito": "split",
        "permissions": ["declarativeNetRequest"],
    }
    for name, body in {
        "manifest.json": json.dumps(manifest, separators=(",", ":")),
        "ready.html": "<!doctype html><meta charset=utf-8><title>Browser network policy</title>",
    }.items():
        with (directory / name).open("x", encoding="utf-8") as output:
            output.write(body)

async def _extension_command(browser, operation, args=None):
    session = await browser.new_browser_cdp_session()
    try:
        return await session.send(operation, args)
    finally:
        await session.detach()

def _valid_extension_id(value) -> str:
    if not isinstance(value, str) or not _EXTENSION_ID.fullmatch(value):
        raise RuntimeError("Browser network policy is unavailable")
    return value

async def load_native_destination_extension(browser, directory: Path) -> str:
    result = await _extension_command(
        browser, "Extensions.loadUnpacked",
        {"path": str(directory.resolve()), "enableInIncognito": True},
    )
    return _valid_extension_id(result.get("id"))

async def _check_rules(context, extension_id: str, rules: list[dict], *, install: bool):
    page = await context.new_page()
    try:
        await page.goto(f"chrome-extension://{_valid_extension_id(extension_id)}/ready.html", timeout=5000)
        installed = await page.evaluate(
            """async (rules) => {
                if (!chrome.extension.inIncognitoContext) return null;
                const policy = chrome.declarativeNetRequest;
                if (rules !== null) await policy.updateSessionRules({addRules: rules});
                return await policy.getSessionRules();
            }""",
            rules if install else None,
        )
        if not isinstance(installed, list) or sorted(installed, key=lambda rule: rule["id"]) != rules:
            raise RuntimeError("Browser network policy differs from the recording")
    finally:
        await page.close()

async def install_native_destination_rules(context, extension_id: str, rules: list[dict]) -> None:
    await _check_rules(context, extension_id, rules, install=True)

async def require_destination_rules(context, rules: list[dict]) -> None:
    browser = context.browser
    if browser is None:
        raise RuntimeError("Browser network policy requires an owned Chromium context")
    result = await _extension_command(browser, "Extensions.getExtensions")
    candidates = [
        value["id"] for value in result.get("extensions", ())
        if value.get("name") == _EXTENSION_TITLE and value.get("enabled") is True
    ]
    if len(candidates) != 1:
        raise RuntimeError("Browser network policy is unavailable")
    await _check_rules(context, candidates[0], rules, install=False)
