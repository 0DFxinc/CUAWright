import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from pydantic import BaseModel, ConfigDict

from cuawright.webwright.native_browser import NativeBrowser, Operation
from cuawright.webwright.typed_browser import (
    BrowserLoopMode,
    BrowserState,
    BrowserStop,
    EffectUncertain,
    NativeActionOperations,
    StepStream,
    TypedBrowserAgent,
)


class Choice(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: str


@pytest.mark.parametrize("result", ["observed", "denied", "uncertain"])
def test_sdk_selects_native_effect_and_does_not_repeat_an_uncertain_click(result):
    context = object()
    page = SimpleNamespace(context=context, url="https://qa.example.test/")
    click = AsyncMock(side_effect=ValueError("controlled native failure") if result == "uncertain" else None)
    element = SimpleNamespace(owner_frame=AsyncMock(return_value=SimpleNamespace(page=page, url=page.url)), click=click)
    authorize = AsyncMock(side_effect=PermissionError("owner ended") if result == "denied" else None)
    browser = NativeBrowser(lambda: context, authorize, lambda url: url == page.url)
    actor = TypedBrowserAgent(Choice, max_actions=2, native=browser, operations={"click": NativeActionOperations(frozenset({"click"}))})
    observed = AsyncMock(return_value=True)
    model = AsyncMock(side_effect=['{"actions":[{"action":"click"}]}', '{"actions":[{"action":"done"}]}'])
    events = []
    stream = StepStream(events.append)

    async def apply(choice):
        assert choice.action == "click"
        return await browser.execute(page, Operation.CLICK, target=element)

    async def observe_effect(_action, _result, _step, _effect):
        return {"observation": {"kind": "BROWSER_STATE", "change": "OBSERVED"}}

    async def drive():
        return await actor.drive(
            mode=BrowserLoopMode.RUN, limit=2, settings=SimpleNamespace(max_failures=2, retry_delay=0),
            state=BrowserState(), observe=observed, ask=model, apply=apply,
            stream=stream, describe=lambda _: "CLICK", observe_step=observe_effect,
        )

    if result == "denied":
        with pytest.raises(PermissionError):
            asyncio.run(drive())
        click.assert_not_awaited()
    elif result == "uncertain":
        assert asyncio.run(drive()) is None
        click.assert_awaited_once()
    else:
        stop = asyncio.run(drive())
        assert isinstance(stop, BrowserStop) and stop.request.action == "done" and stop.performed == {"click"}
        click.assert_awaited_once()
    assert authorize.await_count == 1
    assert model.await_count == (2 if result == "observed" else 1)
    assert [(e.step, e.sequence, e.kind) for e in events] == [
        (1, 1, "attempted"), (1, 2, "unavailable" if result == "uncertain" else result),
    ]


def test_sdk_stream_stops_at_complete_pairs():
    events = []
    stream = StepStream(events.append, max_events=2)
    step = stream.start("NAVIGATE")
    stream.finish(step, "NAVIGATE", "observed")
    assert stream.start("OBSERVE") == 0
    assert not stream.complete and [event.sequence for event in events] == [1, 2]


def test_a_first_turn_done_is_only_a_stop_request():
    actor = TypedBrowserAgent(Choice, max_actions=1)
    apply = AsyncMock()
    stop = asyncio.run(actor.drive(
        mode=BrowserLoopMode.RUN, limit=1, settings=None, state=BrowserState(),
        observe=AsyncMock(return_value="independent visible state"),
        ask=AsyncMock(return_value='{"actions":[{"action":"done"}]}'), apply=apply,
    ))
    assert isinstance(stop, BrowserStop) and stop.request.action == "done"
    assert stop.performed == frozenset() and stop.observation == "independent visible state"
    apply.assert_not_awaited()


@pytest.mark.parametrize("delegated", ["no_operation", "different_operation"])
def test_sdk_requires_the_selected_operation_on_its_bound_browser(delegated):
    context = object()
    page = SimpleNamespace(context=context, url="https://qa.example.test/")
    wheel = AsyncMock()
    page.mouse = SimpleNamespace(wheel=wheel)
    browser = NativeBrowser(lambda: context, AsyncMock(), lambda url: url == page.url)
    actor = TypedBrowserAgent(Choice, max_actions=1, native=browser, operations={"click": NativeActionOperations(frozenset({"click"}))})

    async def apply(_choice):
        if delegated == "different_operation":
            return await browser.execute(page, Operation.SCROLL, value=100)
        return "no native operation was executed"

    with pytest.raises(ValueError if delegated == "no_operation" else PermissionError):
        asyncio.run(actor.dispatch(Choice(action="click"), apply))
    assert not actor.performed
    wheel.assert_not_awaited()


def test_sdk_rechecks_current_owner_after_the_async_effect_probe():
    page = SimpleNamespace(context=object(), url="https://qa.example.test/")
    click = AsyncMock()
    control = SimpleNamespace(
        owner_frame=AsyncMock(return_value=SimpleNamespace(page=page, url=page.url)), click=click,
    )
    current = True

    async def authorize():
        if not current:
            raise PermissionError("current owner ended")

    async def proof(held):
        nonlocal current
        assert held is control
        current = False
        return {"kind": "sample"}

    browser = NativeBrowser(lambda: page.context, authorize, lambda url: url == page.url)
    actor = TypedBrowserAgent(
        Choice, max_actions=1, native=browser, operations={"click": NativeActionOperations(frozenset({"click"}))},
    )
    events = []
    with pytest.raises(PermissionError, match="browser owner did not permit the operation") as failure:
        asyncio.run(actor.dispatch(
            Choice(action="click"), lambda _: browser.execute(page, Operation.CLICK, target=control, prove_effect=proof),
            stream=StepStream(events.append), describe=lambda _: "CLICK",
        ))
    assert str(failure.value.__cause__) == "current owner ended"
    assert [(row.kind, row.evidence) for row in events] == [("attempted", None), ("denied", None)]
    click.assert_not_awaited()


def test_sdk_auxiliary_navigation_cannot_fulfill_an_original_click():
    page = SimpleNamespace(context=object(), url="https://qa.example.test/", goto=AsyncMock())
    browser = NativeBrowser(lambda: page.context, AsyncMock(), lambda url: url == page.url)
    actor = TypedBrowserAgent(
        Choice, max_actions=1, native=browser,
        operations={"click": NativeActionOperations(frozenset({"click"}), frozenset({"navigate"}))},
    )
    with pytest.raises(EffectUncertain) as failure:
        asyncio.run(actor.dispatch(Choice(action="click"), lambda _: browser.execute(page, Operation.NAVIGATE, value=page.url)))
    assert str(failure.value.__cause__) == "selected native operation did not complete"
    page.goto.assert_awaited_once()
    assert not actor.performed
