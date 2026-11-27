"""Mechanical compaction of a CodeFix conversation (CypherFix bug 4).

A run of up to 100 turns, each with tool output of up to 20,000 characters,
overflows any model's window: the call fails and the run ends unfinished. So
before each model call the loop measures what it is about to send, and past a
share of the model's window it shortens old tool results to a one-line stub.

It never makes a model call: a summarising call would be a new model call site,
which the agent-in-the-loop rules govern.

Never compacted:
- the person's messages: the brief (the first message) and every guidance;
- an edit call (github_edit, github_write) and its result, which carry the
  diffs and the file paths of the fix;
- the last turn, whole; and the turns before it, back to KEEP_RECENT_TURNS,
  unless nothing older is left to shorten.
Only a result's text changes (and it is marked stubbed), never the list of
messages, so every tool_use keeps the tool_result with its id: the providers
reject an unpaired one.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from typing import Iterator, Optional

#: Code and JSON tokenize denser than prose; three characters a token errs on
#: the side of compacting early, never of overflowing.
CHARS_PER_TOKEN = 3

#: A model with no known window (a custom or local endpoint, or a model id
#: LangChain has no profile for) is assumed to hold this many input tokens, a
#: common window among hosted chat models. A smaller one fails as it did before.
FALLBACK_CONTEXT_WINDOW = 128_000

#: Compaction stops once the conversation is under this share of its budget,
#: so it does not run again at the very next call: each compaction rewrites old
#: turns and so throws away a provider's prompt cache.
TARGET_SHARE = 0.75

KEEP_RECENT_TURNS = 3

EDIT_TOOLS = frozenset({"github_edit", "github_write"})

#: A result this short is left as it is: its stub would save next to nothing.
MIN_COMPACTABLE_CHARS = 400

#: An old reasoning text is cut to its start, which usually names the step.
KEPT_REASONING_CHARS = 300

STUB_PREFIX = "[Compacted:"

#: Set on a tool result once it is stubbed. `_call_llm` sends only a result's
#: content, id and error flag, so the marker never reaches the model.
COMPACTED_KEY = "compacted"

_TARGET_KEYS = ("file_path", "pattern", "command", "symbol", "path", "focus_paths")


@dataclass
class Compaction:
    tokens_before: int
    tokens_after: int
    budget: int
    shortened: int = 0

    @property
    def under_budget(self) -> bool:
        return self.tokens_after <= self.budget


def context_window_of(llm, override: Optional[int] = None) -> int:
    """The input window of the model in use, in tokens.

    `override` when set; else the model's LangChain profile (`max_input_tokens`,
    which langchain-anthropic, -openai and the others ship per model id); else
    FALLBACK_CONTEXT_WINDOW.
    """
    if isinstance(override, int) and not isinstance(override, bool) and override > 0:
        return override
    profile = getattr(llm, "profile", None)
    window = profile.get("max_input_tokens") if isinstance(profile, dict) else None
    if isinstance(window, int) and not isinstance(window, bool) and window > 0:
        return window
    return FALLBACK_CONTEXT_WINDOW


def reply_tokens_of(llm) -> int:
    """The reply the model may write, which shares its window with the input. 0 if unknown."""
    for name in ("max_tokens", "max_output_tokens"):
        value = getattr(llm, name, None)
        if isinstance(value, int) and not isinstance(value, bool) and value > 0:
            return value
    return 0


def budget_tokens(window: int, threshold: float, reply_tokens: int = 0) -> int:
    """The most the input may hold: `threshold` of the window, leaving room for the reply."""
    return max(1, min(int(window * threshold), window - reply_tokens))


def estimate_tokens(chars: int) -> int:
    return math.ceil(chars / CHARS_PER_TOKEN)


def overhead_chars(system: str, tools: list) -> int:
    """What every call sends besides the messages: the system prompt and the tool schemas."""
    return len(system or "") + len(json.dumps(tools, default=str))


def message_chars(message: dict) -> int:
    """What `_call_llm` sends of one message: text, tool results and tool calls."""
    content = message.get("content")
    if isinstance(content, str):
        size = len(content)
    elif isinstance(content, list):
        size = 0
        for item in content:
            if isinstance(item, dict) and item.get("type") == "tool_result":
                size += len(str(item.get("content", ""))) + len(str(item.get("tool_use_id", "")))
            elif isinstance(item, dict) and item.get("type") == "text":
                size += len(str(item.get("text", "")))
            elif message.get("role") == "user":
                size += len(str(item))
    else:
        size = 0
    for tool_use in message.get("tool_uses") or []:
        size += len(str(tool_use.get("name", ""))) + len(str(tool_use.get("id", "")))
        size += len(json.dumps(tool_use.get("input", {}), default=str))
    return size


def conversation_tokens(messages: list, overhead: int) -> int:
    return estimate_tokens(overhead + sum(message_chars(m) for m in messages))


def _target_of(tool_use: Optional[dict]) -> str:
    args = (tool_use or {}).get("input") or {}
    for key in _TARGET_KEYS:
        value = args.get(key) if isinstance(args, dict) else None
        if value:
            text = value if isinstance(value, str) else json.dumps(value, default=str)
            text = " ".join(text.split())
            return text if len(text) <= 120 else text[:117] + "..."
    return ""


def stub_for(tool_use: Optional[dict], dropped_chars: int) -> str:
    name = (tool_use or {}).get("name") or "tool"
    target = _target_of(tool_use)
    of = f" for {target}" if target else ""
    return (f"{STUB_PREFIX} the {name} result{of} ({dropped_chars:,} characters) was dropped "
            "to save context. Call the tool again if you need it.]")


def _is_tool_results(message: dict) -> bool:
    content = message.get("content")
    return (message.get("role") == "user" and isinstance(content, list) and bool(content)
            and all(isinstance(i, dict) and i.get("type") == "tool_result" for i in content))


def _calls_before(messages: list, index: int) -> dict[str, list[dict]]:
    """The tool calls of the assistant message the results at `index` answer, by id.

    Per turn, never one map for the whole run: a provider may reuse an id in a
    later turn, and a read answered with an edit's id must not make the edit's
    result look like a read's.
    """
    for message in reversed(messages[:index]):
        if message.get("role") == "assistant":
            calls: dict[str, list[dict]] = {}
            for tool_use in message.get("tool_uses") or []:
                calls.setdefault(tool_use.get("id"), []).append(tool_use)
            return calls
    return {}


def _shorten_results(messages: list, start: int, stop: int) -> Iterator[int]:
    """Stub the tool results in messages[start:stop], oldest first; yields the characters each saved.

    A result whose call is unknown, or whose id names an edit among its turn's
    calls, is kept: only a result known to answer a non-edit call is stubbed.
    A stubbed result is marked as such (COMPACTED_KEY), never recognised by its
    text, which a repository's own output can imitate.
    """
    for index in range(start, min(stop, len(messages))):
        message = messages[index]
        if not _is_tool_results(message):
            continue
        calls = _calls_before(messages, index)
        for item in message["content"]:
            matching = calls.get(item.get("tool_use_id")) or []
            if not matching or any(c.get("name") in EDIT_TOOLS for c in matching):
                continue
            content = str(item.get("content", ""))
            if item.get(COMPACTED_KEY) or len(content) < MIN_COMPACTABLE_CHARS:
                continue
            stub = stub_for(matching[0], len(content))
            if len(stub) < len(content):
                item["content"] = stub
                item[COMPACTED_KEY] = True
                yield len(content) - len(stub)


def _cut(text: str) -> Optional[str]:
    marker = " [earlier reasoning cut to save context]"
    return text[:KEPT_REASONING_CHARS] + marker if len(text) > KEPT_REASONING_CHARS + len(marker) else None


def _shorten_reasoning(messages: list, stop: int) -> Iterator[int]:
    """Cut the assistant's reasoning in messages[:stop] to its start. Its tool calls stay whole."""
    for message in messages[:stop]:
        if message.get("role") != "assistant":
            continue
        content = message.get("content")
        if isinstance(content, str):
            cut = _cut(content)
            if cut is not None:
                message["content"] = cut
                yield len(content) - len(cut)
        elif isinstance(content, list):
            for index, block in enumerate(content):
                if not (isinstance(block, dict) and block.get("type") == "text"):
                    continue
                text = str(block.get("text", ""))
                cut = _cut(text)
                if cut is not None:
                    content[index] = {**block, "text": cut}
                    yield len(text) - len(cut)


def compact_messages(messages: list, *, overhead: int, budget: int,
                     keep_recent: int = KEEP_RECENT_TURNS) -> Compaction:
    """Shorten old turns of `messages`, in place, once they pass `budget` tokens.

    In order, until the conversation is under TARGET_SHARE of the budget: old
    tool results, then old reasoning, then the tool results of the recent turns
    except the last one. Whatever is still over budget after that is the brief,
    the guidance, the edits and the last turn, and it stays.
    """
    before = conversation_tokens(messages, overhead)
    result = Compaction(tokens_before=before, tokens_after=before, budget=budget)
    if before <= budget:
        return result

    target_chars = int(budget * TARGET_SHARE) * CHARS_PER_TOKEN
    chars = overhead + sum(message_chars(m) for m in messages)
    turns = [i for i, m in enumerate(messages) if m.get("role") == "assistant"]
    if not turns:
        return result
    recent = turns[-keep_recent] if len(turns) >= keep_recent else turns[0]
    last = turns[-1]

    for shortenings in (_shorten_results(messages, 0, recent),
                        _shorten_reasoning(messages, recent),
                        _shorten_results(messages, recent, last)):
        for saved in shortenings:
            chars -= saved
            result.shortened += 1
            if chars <= target_chars:
                break
        if chars <= target_chars:
            break
    result.tokens_after = conversation_tokens(messages, overhead)
    return result
