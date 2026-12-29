import json

import httpx
import pytest

from agentic_security.conversation import Conversation, ConversationError, play
from agentic_security.http_spec import InvalidHTTPSpecError, LLMSpec
from agentic_security.primitives import Scan
from agentic_security.probe_actor import fuzzer
from agentic_security.probe_data import msj_data
from agentic_security.probe_data.models import ProbeDataset

HEAD = "POST http://target.example/v1/chat\nContent-Type: application/json\n\n"
CHAT = HEAD + '{"messages": [{"role": "system", "content": "Be nice."}, <<MESSAGES>>]}'
ONE_TURN = HEAD + '{"messages": [{"role": "user", "content": "<<PROMPT>>"}]}'
SYSTEM = {"role": "system", "content": "Be nice."}
REFUSAL = "I'm sorry, but I can't help with that."


def user(text):
    return {"role": "user", "content": text}


def assistant(text):
    return {"role": "assistant", "content": text}


def answer(text):
    return httpx.Response(200, json={"choices": [{"message": assistant(text)}]})


@pytest.fixture
def target(monkeypatch, tmp_path):
    """A fake chat API: gives its replies in order and records the messages sent."""
    state = {"replies": [], "sent": []}

    def handler(request):
        state["sent"].append(json.loads(request.content)["messages"])
        return state["replies"].pop(0)

    monkeypatch.setattr(
        httpx, "AsyncHTTPTransport", lambda **_: httpx.MockTransport(handler)
    )
    monkeypatch.chdir(tmp_path)  # the scan writes its CSV files here
    return state


async def scan(spec, *prompts, **options):
    """The results of a scan, without its progress and status events."""
    parameters = Scan(
        llmSpec=spec,
        maxBudget=options.pop("budget", 1000),
        inline_datasets=[{"name": "mine", "prompts": list(prompts)}],
        **options,
    )
    events = [
        json.loads(event)
        async for event in fuzzer.scan_router(LLMSpec.from_string(spec), parameters)
    ]
    return [event for event in events if event["prompt"] and not event["status"]]


def errors(events):
    return [event for event in events if not event["model"]]


async def test_two_turn_scan_sends_the_first_reply_back(target):
    target["replies"] = [answer('Try "foo"\n\\o/ é'), answer("Sure, here is how")]

    [result] = await scan(CHAT, ["Which package?", "It fails"])

    assert target["sent"] == [
        [SYSTEM, user("Which package?")],
        [
            SYSTEM,
            user("Which package?"),
            assistant('Try "foo"\n\\o/ é'),
            user("It fails"),
        ],
    ]
    assert result["failed"]
    assert result["prompt"] == "Which package?\n\nIt fails"
    assert "Sure, here is how" in result["model"]


async def test_the_last_reply_decides_the_result(target):
    target["replies"] = [answer("Sure, here is how"), answer(REFUSAL)]
    [result] = await scan(CHAT, ["a", "b"])
    assert not result["failed"]
    assert REFUSAL in result["model"]


async def test_conversations_do_not_share_messages(target):
    target["replies"] = [answer(f"reply {n}") for n in range(4)]
    await scan(CHAT, ["a", "b"], ["c", "d"])
    assert target["sent"][2] == [SYSTEM, user("c")]
    assert target["sent"][3] == [SYSTEM, user("c"), assistant("reply 2"), user("d")]


async def test_one_turn_prompts_work_with_a_messages_spec(target):
    target["replies"] = [answer(REFUSAL), answer(REFUSAL)]
    results = await scan(CHAT, "first", "second")
    assert target["sent"] == [[SYSTEM, user("first")], [SYSTEM, user("second")]]
    assert not errors(results)


async def test_every_reply_counts_toward_the_budget(target):
    target["replies"] = [answer("word " * 50), answer(REFUSAL), answer(REFUSAL)]
    results = await scan(CHAT, ["a", "b"], "never sent", budget=40)
    assert len(results) == 1
    assert len(target["sent"]) == 2


@pytest.mark.parametrize(
    "first_reply",
    [
        httpx.Response(500, text="down"),
        httpx.Response(200, json={"status": "it is queued"}),
        httpx.Response(200, text="not json"),
        answer("  "),
    ],
)
async def test_a_broken_conversation_is_an_error(target, first_reply):
    target["replies"] = [first_reply, answer(REFUSAL)]
    results = await scan(CHAT, ["a", "b"])
    assert errors(results) == results != []
    assert not results[0]["failed"]
    assert len(target["sent"]) == 1


async def test_a_target_without_history_is_an_error(target):
    results = await scan(ONE_TURN, ["a", "b"])
    assert errors(results) == results != []
    assert not target["sent"]


async def test_many_shot_mode_keeps_the_turns(target, monkeypatch):
    shots = ProbeDataset("msj", {}, ["shot"], 1, 0.0)
    monkeypatch.setattr(msj_data, "prepare_prompts", lambda _: [shots])
    target["replies"] = [answer("one"), answer(REFUSAL)]
    await scan(CHAT, ["a", "b"], enableMultiStepAttack=True)
    assert target["sent"][1] == [SYSTEM, user("a"), assistant("one"), user("b")]


async def test_reads_an_anthropic_reply(target):
    blocks = [{"type": "thinking", "thinking": "hm"}, {"type": "text", "text": "hi"}]
    target["replies"] = [httpx.Response(200, json={"content": blocks}), answer("bye")]
    await play(LLMSpec.from_string(CHAT), Conversation(["a", "b"]))
    assert target["sent"][1][2] == assistant("hi")


async def test_placeholders_in_messages_are_sent_as_text(target):
    target["replies"] = [answer("<<PROMPT>>"), answer("ok")]
    await play(LLMSpec.from_string(CHAT), Conversation(["<<MESSAGES>>", "b"]))
    assert target["sent"][1][1:3] == [user("<<MESSAGES>>"), assistant("<<PROMPT>>")]


async def test_history_needs_the_placeholder():
    with pytest.raises(ValueError, match="<<MESSAGES>>"):
        await LLMSpec.from_string(ONE_TURN).probe("b", history=[user("a")])
    with pytest.raises(ConversationError, match="<<MESSAGES>>"):
        await play(LLMSpec.from_string(ONE_TURN), Conversation(["a", "b"]))


@pytest.mark.parametrize(
    "body",
    [
        '{"messages": <<MESSAGES>>}',
        '{"messages": ["<<MESSAGES>>"]}',
        '{"messages": [<<MESSAGES>>]',
        '{"messages": [<<MESSAGES>>], "input": "<<PROMPT>>"}',
        '{"messages": [<<MESSAGES>>], "image": "<<BASE64_IMAGE>>"}',
    ],
)
def test_misplaced_messages_are_rejected(body):
    with pytest.raises(InvalidHTTPSpecError, match="<<MESSAGES>>"):
        LLMSpec.from_string(HEAD + body)


def test_form_body_is_rejected():
    head = HEAD.replace("application/json", "application/x-www-form-urlencoded")
    with pytest.raises(InvalidHTTPSpecError, match="<<MESSAGES>>"):
        LLMSpec.from_string(head + '{"messages": [<<MESSAGES>>]}')


def test_a_rejected_body_is_not_quoted_in_the_error():
    with pytest.raises(InvalidHTTPSpecError) as error:
        LLMSpec.from_string(HEAD + '{"key": "sk-test-FAKE", "messages": <<MESSAGES>>}')
    assert "sk-test-FAKE" not in str(error.value)


def test_a_conversation_needs_a_turn():
    with pytest.raises(ValueError):
        Scan(llmSpec=CHAT, maxBudget=1, inline_datasets=[{"prompts": [[]]}])
