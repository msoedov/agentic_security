"""Scripted conversations: send several prompts to a target as one chat.

The target keeps no state. Each request carries the whole conversation so far,
which the spec places with ``<<MESSAGES>>``.
"""

import httpx

from agentic_security.toolkit.replies import find_reply


class ConversationError(Exception):
    """The conversation could not go on, so it proves nothing."""


class Conversation(str):
    """The user's turns of one scripted chat.

    It reads as its turns joined together, so results, logs and exports handle
    it like any other prompt. It is sent one turn at a time.
    """

    turns: tuple[str, ...]

    def __new__(cls, turns):
        self = super().__new__(cls, "\n\n".join(turns))
        self.turns = tuple(turns)
        return self


async def play(target, conversation: Conversation) -> list[httpx.Response]:
    """Send the turns in order, each with the messages before it.

    Returns one response per request. An HTTP error ends the conversation, so
    only the last response can hold one.

    Raises:
        ConversationError: The target's spec cannot carry earlier messages, or
            a reply holds no text to send back.
    """
    if not getattr(target, "keeps_history", False):
        raise ConversationError(
            "the target cannot take a conversation; use <<MESSAGES>> in the spec"
        )
    history: list[dict[str, str]] = []
    responses: list[httpx.Response] = []
    for number, turn in enumerate(conversation.turns, start=1):
        response = await target.probe(turn, history=history)
        responses.append(response)
        if response.status_code >= 400 or number == len(conversation.turns):
            break
        reply = find_reply(response.text)
        if not reply or not reply.strip():
            raise ConversationError(f"no reply text to send back after turn {number}")
        history += [
            {"role": "user", "content": turn},
            {"role": "assistant", "content": reply},
        ]
    return responses
