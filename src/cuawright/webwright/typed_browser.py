"""Bounded asynchronous selection, execution and step observations for Webwright."""

from __future__ import annotations

import asyncio
import json
import logging
from contextvars import ContextVar
from dataclasses import dataclass, field
from enum import Enum
from typing import Awaitable, Callable

_logger = logging.getLogger(__name__)


class BrowserLoopMode(Enum):
    RUN = "run"
    CRAFT = "craft"
    WORK = "work"


PROVIDER_RATE_LIMIT = object()


@dataclass
class BrowserState:
    n_steps: int = 0
    consecutive_failures: int = 0


@dataclass(frozen=True)
class NativeActionOperations:
    """Completed required operations distinguish a selected effect from its auxiliaries."""

    required: frozenset[str]
    auxiliary: frozenset[str] = frozenset()


@dataclass
class _Effect:
    executor: object = None
    operations: NativeActionOperations | None = None
    owner: asyncio.Task | None = None
    started: bool = False
    performed: set[str] = field(default_factory=set)
    evidence: dict | None = None


_effect: ContextVar[_Effect | None] = ContextVar("cuawright_effect", default=None)


def _begin_native(executor, operation: str) -> None:
    current = _effect.get()
    if current is None:
        return
    if current.owner is not asyncio.current_task():
        raise PermissionError("native operation left its SDK task")
    policy = current.operations
    if policy is not None and (
        executor is not current.executor or operation not in policy.required | policy.auxiliary
    ):
        raise PermissionError("native operation does not match the SDK choice")
    current.started = True


def _complete_native(operation: str, evidence: dict | None = None) -> None:
    current = _effect.get()
    if current is not None:
        current.performed.add(operation)
        if evidence is not None:
            current.evidence = evidence


class EffectUncertain(RuntimeError):
    """The original effect might have run. The scheduler must not retry it."""


def _unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate browser action field")
    return result


@dataclass(frozen=True)
class StepObservation:
    kind: str
    action: str
    sequence: int
    step: int
    evidence: dict | None = None


class StepStream:
    """One ordered source for an already admitted attempt."""

    def __init__(self, publish: Callable[[StepObservation], None], *, max_events: int = 5100, can_start=None):
        if not 2 <= max_events <= 5100:
            raise ValueError("invalid browser observation bound")
        self.max_events = max_events
        self.publish = publish
        self.can_start = can_start
        self.events: list[StepObservation] = []
        self.steps = 0
        self.complete = True

    def start(self, kind: str) -> int:
        if not self.complete or len(self.events) + 2 > self.max_events or (self.can_start and not self.can_start(kind)):
            self.complete = False
            return 0
        self.steps += 1
        self._append(self.steps, kind, "attempted")
        return self.steps

    def finish(self, step: int, action: str, kind: str, evidence: dict | None = None) -> None:
        if step:
            self._append(step, action, kind, evidence)

    def _append(self, step: int, action: str, kind: str, evidence: dict | None = None) -> None:
        event = StepObservation(kind, action, len(self.events) + 1, step, evidence)
        self.events.append(event)
        self.publish(event)


@dataclass(frozen=True)
class BrowserStop:
    """An SDK stop request with execution evidence. It is not a business verdict."""

    request: object
    observation: object
    performed: frozenset[str]


class TypedBrowserAgent:
    """Select and execute a narrow browser grammar using an injected model and authorized native effects."""

    def __init__(self, schema, *, max_actions: int, single: bool = False, end: str = "done",
                 native=None, operations: dict[str, NativeActionOperations] | None = None):
        if max_actions < 1:
            raise ValueError("invalid browser action batch bound")
        self.schema = schema
        self.max_actions = max_actions
        self.single = single
        self.end = end
        self.native = native
        self.operations = dict(operations) if operations is not None else None
        if (native is None) != (operations is None):
            raise ValueError("native agent requires a fixed operation policy")
        self.performed: set[str] = set()
        self.messages: list[dict] = []
        self.n_calls = 0

    def choose(self, reply: str) -> tuple[list, object | None]:
        """Decode only the application-declared input schema, never model-provided programs."""
        if not isinstance(reply, str) or len(reply) > 32_000:
            raise ValueError("invalid browser choice")
        payload = json.loads(reply, object_pairs_hook=_unique_object)
        if self.single:
            choices = [payload]
        else:
            if not isinstance(payload, dict) or set(payload) != {"actions"}:
                raise ValueError("invalid typed browser action batch")
            choices = payload["actions"]
        if not isinstance(choices, list) or not 1 <= len(choices) <= self.max_actions:
            raise ValueError("invalid typed browser action batch")
        actions = [self.schema.model_validate(item) for item in choices]
        terminal = next((action for action in actions if action.action == self.end), None)
        if terminal is not None:
            if len(actions) != 1:
                raise ValueError("terminal action must be separate")
            return [], terminal
        return actions, None

    async def execute(self, actions, apply, **observation):
        for action in actions:
            await self.dispatch(action, apply, **observation)

    async def dispatch(
        self, action, apply: Callable[[object], Awaitable], *,
        stream: StepStream | None = None, describe=None, observe_step=None, uncertain_errors=(), deny_errors=(PermissionError,),
    ):
        """Own the dispatch interval and distinguish observed and uncertain results."""
        label = describe(action) if stream is not None else None
        step = stream.start(label) if stream is not None else 0
        policy = self.operations.get(action.action, NativeActionOperations(frozenset())) if self.operations is not None else None
        effect = _Effect(self.native, policy, asyncio.current_task())
        active = _effect.set(effect)
        try:
            result = await apply(action)
            if policy is not None and not policy.required.issubset(effect.performed):
                raise ValueError("selected native operation did not complete")
            if effect.performed:
                self.performed.add(action.action)
            evidence = (await observe_step(action, result, step, effect.evidence)
                        if step and observe_step is not None else None)
            if stream is not None:
                facts = (evidence or {}) | ({"effect": effect.evidence} if effect.evidence is not None else {})
                stream.finish(step, label, "observed" if evidence is not None else "unavailable", facts or None)
            return result
        except BaseException as exc:
            if stream is not None:
                denied = not effect.started and isinstance(exc, deny_errors)
                stream.finish(
                    step, label, "denied" if denied else "unavailable",
                    {"effect": effect.evidence} if effect.evidence is not None else None,
                )
            if effect.started and isinstance(exc, (ValueError, TimeoutError, *uncertain_errors)):
                raise EffectUncertain("browser effect could not be reconciled") from exc
            raise
        finally:
            _effect.reset(active)

    async def drive(
        self, *, mode: BrowserLoopMode, limit: int, settings, state, observe, ask, apply,
        record_action=None, transient_errors=(), browser_error=(), stream=None, describe=None, observe_step=None,
        deny_errors=(PermissionError,),
    ):
        craft = mode is BrowserLoopMode.CRAFT
        work = mode is BrowserLoopMode.WORK
        failures = 0
        self.performed.clear()
        for turn in range(1, limit + 1):
            phase = "observation"
            try:
                observed = await observe()
                if observed is None:
                    return None
                state.n_steps += 1
                phase = "model"
                reply = await ask(self.messages)
                self.n_calls += 1
                phase = "decision"
                actions, terminal = self.choose(reply)
                if terminal is not None:
                    return BrowserStop(terminal, observed, frozenset(self.performed))
                for action in actions:
                    phase = "action"
                    result = await self.dispatch(
                        action, apply, stream=stream, describe=describe, observe_step=observe_step, uncertain_errors=transient_errors,
                        deny_errors=deny_errors,
                    )
                    if record_action is not None:
                        phase = "action record"
                        await record_action(action, result)
                    if craft:
                        state.consecutive_failures = 0
                failures = 0
            except browser_error as exc:
                _logger.warning("CUAWright %s turn %d failed during %s (%s)", mode.value, turn, phase, type(exc).__name__)
                if craft or work:
                    raise
                return None
            except EffectUncertain:
                if craft or work:
                    raise
                return None
            except (ValueError, *transient_errors) as exc:
                _logger.warning("CUAWright %s turn %d failed during %s (%s)", mode.value, turn, phase, type(exc).__name__)
                if work:
                    raise
                transient = isinstance(exc, transient_errors)
                if craft:
                    if phase not in {"model", "decision"} and (phase != "action" or not isinstance(exc, ValueError)):
                        raise
                    state.consecutive_failures += 1
                    if state.consecutive_failures >= settings.max_failures:
                        return None
                else:
                    failures += 1
                    if failures >= settings.max_failures:
                        return PROVIDER_RATE_LIMIT if transient else None
                if transient and (not craft or phase in {"model", "decision"}):
                    await asyncio.sleep(settings.retry_delay)
        _logger.info("CUAWright %s reached its %d-turn limit", mode.value, limit)
        return None
