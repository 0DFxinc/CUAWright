import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from pydantic import BaseModel, ConfigDict

from cuawright.webwright.native_browser import NativeBrowser, Operation
from cuawright.webwright.typed_browser import BrowserLoopMode, BrowserState, StepStream, TypedBrowserAgent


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
    actor = TypedBrowserAgent(Choice, max_actions=2)
    observed = AsyncMock(return_value=True)
    model = AsyncMock(side_effect=['{"actions":[{"action":"click"}]}', '{"actions":[{"action":"done"}]}'])
    settle = AsyncMock(return_value="verified independently")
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
            state=BrowserState(), observe=observed, ask=model, apply=apply, settle=settle,
            stream=stream, describe=lambda _: "CLICK", observe_step=observe_effect,
        )

    if result == "denied":
        with pytest.raises(PermissionError):
            asyncio.run(drive())
        click.assert_not_awaited()
    elif result == "uncertain":
        assert asyncio.run(drive()) is None
        click.assert_awaited_once()
        settle.assert_not_awaited()
    else:
        assert asyncio.run(drive()) == "verified independently"
        click.assert_awaited_once()
        settle.assert_awaited_once()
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
