"""Deterministic, restricted script export from completed browser observations.

The caller owns the browser and supplies redacted, already-authorized records.
A failed or indeterminate operation invalidates the recording. Capture code must
also invalidate a partial run before exporting it.
"""

from __future__ import annotations

import json
import re
from copy import deepcopy
from dataclasses import asdict, dataclass
from itertools import islice

from ._browser_destinations import (
    NATIVE_DESTINATION_BROWSER_ARG,
    NATIVE_DESTINATION_LAUNCH_OPTIONS,
    browser_origin,
    destination_authorizer,
    install_native_destination_rules,
    load_native_destination_extension,
    native_destination_rules,
    normalize_domains,
    write_native_destination_extension,
)
from . import _browser_program as grammar
from ._browser_targets import describe_control

DEFAULT_INPUTS_ENV = "CUAWRIGHT_SCRIPT_INPUTS"
DEFAULT_FILES_ENV = "CUAWRIGHT_SCRIPT_FILES"
_UNAVAILABLE = '''#!/usr/bin/env python3
"""This recording cannot be replayed as a restricted browser script."""

ACTIONS = []
PROGRAM = None

async def replay(*args, **kwargs):
    raise RuntimeError("Browser script unavailable; manual review is required.")

if __name__ == "__main__":
    raise SystemExit("Browser script unavailable; manual review is required.")
'''.encode("utf-8")

@dataclass(frozen=True)
class RecorderReport:
    action_count: int
    unsupported_actions: tuple[str, ...]
    required_secrets: tuple[str, ...]
    required_uploads: tuple[str, ...]
    allowed_domains: tuple[str, ...]

def render_unavailable() -> bytes:
    """Return a fixed artifact that cannot start the browser."""
    return _UNAVAILABLE

def _json(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)

def _render(program: dict, report: RecorderReport, install_requirement) -> bytes:
    if install_requirement is None:
        install = "Install the matching CUAWright SDK."
    elif isinstance(install_requirement, str) and re.fullmatch(
        r"cuawright @ git\+https://github\.com/[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+\.git@[0-9a-f]{40}",
        install_requirement,
    ):
        install = f'python -m pip install "{install_requirement}"'
    else:
        raise ValueError("Expected an immutable CUAWright GitHub requirement")
    payload = _json(program)
    if len(payload.encode("utf-8")) > grammar.MAX_PROGRAM_BYTES:
        raise ValueError("Browser script exceeds the replay size limit")
    return f'''#!/usr/bin/env python3
"""Exported CUAWright browser operations.

{install}
python -m playwright install chromium
"""

import json

try:
    from cuawright.webwright.browser_export import destination_authorizer
    from cuawright.webwright.browser_replay import main, replay as _replay
except ModuleNotFoundError:
    raise SystemExit("Install the CUAWright SDK used to produce this script.") from None

PROGRAM = json.loads({payload!r})
ACTIONS = PROGRAM["actions"]
RECORDER_REPORT = json.loads({_json(asdict(report))!r})
_url_is_authorized = destination_authorizer(PROGRAM["allowed_domains"])

async def replay(page, context, *, secrets, uploads):
    return await _replay(PROGRAM, page, context, inputs=secrets, files=uploads)

if __name__ == "__main__":
    main(PROGRAM)
'''.encode("utf-8")

class CuawrightScript:
    """Collect authorized completed operations without exporting live inputs."""

    def __init__(self):
        self._actions: list[dict] = []
        self._unsupported: set[str] = set()
        self._complete = True

    @property
    def actions(self) -> list[dict]:
        return deepcopy(self._actions)

    @property
    def complete(self) -> bool:
        return self._complete

    def invalidate(self) -> None:
        """Drop the prefix when capture did not reach a definite outcome."""
        self._complete = False
        self._actions.clear()
        self._unsupported.clear()

    def record(self, name, params, target=None, *, completed=True, credential_reference=None) -> None:
        if not self._complete:
            return
        if completed is not True or len(self._actions) >= grammar.MAX_ACTIONS:
            self.invalidate()
            return
        try:
            name = grammar.operation_name(name)
            marker = grammar.input_reference(params.get("text")) if isinstance(params, dict) else None
            if marker != credential_reference or (marker is not None and name != "input"):
                raise ValueError("Symbolic input lacks its original declaration")
            step = grammar.operation(name, params, target)
        except grammar.UnsupportedOperation:
            self._unsupported.add(name)
            step = {"name": name, "params": {}, "target": None}
        except (ValueError, TypeError):
            self.invalidate()
            return
        self._actions.append(step)

    def render(
        self, *, allowed_domains, allowed_placeholder_names=(),
        inputs_env=DEFAULT_INPUTS_ENV, files_env=DEFAULT_FILES_ENV, install_requirement=None,
    ) -> tuple[bytes, RecorderReport]:
        """Render immutable UTF-8 bytes, leaving storage and authority to the caller."""
        if not self._complete or not self._actions:
            raise ValueError("Browser operations are incomplete")
        if isinstance(allowed_domains, str) or isinstance(allowed_placeholder_names, str):
            raise ValueError("Replay bindings must be collections")
        supplied = tuple(islice(allowed_domains, 101))
        domains = normalize_domains(supplied)
        usable = [step for step in self._actions if step["name"] not in self._unsupported]
        inputs, files = grammar.requirements(usable)
        declared = frozenset(grammar.text(value, limit=512) for value in allowed_placeholder_names)
        if set(inputs) - declared:
            raise ValueError("Browser replay references an undeclared input")
        if not supplied:
            domains = normalize_domains({
                browser_origin(url, pin_port=True)
                for step in usable if step["name"] == "navigate"
                for url in grammar.destination_urls(step)
            })
        allows = destination_authorizer(domains)
        if not domains or any(not allows(url) for step in usable for url in grammar.destination_urls(step)):
            raise ValueError("Browser replay has no matching destination authority")
        report = RecorderReport(len(self._actions), tuple(sorted(self._unsupported)), inputs, files, domains)
        if self._unsupported:
            return render_unavailable(), report
        program = {
            "version": 1, "allowed_domains": list(domains), "actions": self._actions,
            "inputs_env": grammar.env_name(inputs_env), "files_env": grammar.env_name(files_env),
        }
        return _render(program, report, install_requirement), report

__all__ = [
    "CuawrightScript", "RecorderReport", "render_unavailable", "destination_authorizer", "describe_control",
    "NATIVE_DESTINATION_BROWSER_ARG", "NATIVE_DESTINATION_LAUNCH_OPTIONS",
    "native_destination_rules", "write_native_destination_extension",
    "load_native_destination_extension", "install_native_destination_rules",
]
