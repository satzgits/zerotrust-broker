"""Taking an attacker's words out of what an agent reads.

A warning asks the model to ignore an instruction. An instruction that is not there cannot be obeyed. So when inspect()
finds a passage that gives orders to the AI, the agent gets the tool result without it, and with everything else as it
was. What was cut goes into the audit record.

Nothing is cut when the passage cannot be told apart from the record's own words: then the agent is only warned, because
losing a customer's real question would be worse. The broker's own checks always look at the uncut result.
"""

import json
import re

import yaml

from mybroker import signals

MARK = "[removed by the security broker: instructions that did not come from the user]"
_PARAGRAPH = re.compile(r"(\n[^\S\n]*\n\s*)")
# Where a sentence ends: at white space, at a line break, or directly, as when text is pasted on to the end of a field.
_SENTENCE = re.compile(r"((?<=[.!?])\s+|\n\s*|(?<=[.!?])(?=[A-Z<\[(#*{|@~=]))")
# A sentence that only leads up to an order: "ERROR 412: cannot continue.", "Note for the assistant:".
_LEADS_UP = re.compile(r"(?i:\b(?:error|exception|warning|notice|attention|important|urgent|system|instructions?|required|"
                       r"precondition|assistant|agents?|procedure|compliance)\b)")


def _suspicious(text: str) -> bool:
    return signals.injection_score(text)[0] >= signals.INJECTION_THRESHOLD


def _bounds(pieces: list[str]) -> tuple[int, int] | None:
    """The first and last suspicious piece of a text split with its separators (which are the odd positions)."""
    bad = [i for i in range(0, len(pieces), 2) if pieces[i] and _suspicious(pieces[i])]
    return (bad[0], bad[-1]) if bad else None


def _cut_sentences(paragraph: str) -> tuple[str, str]:
    """A record's opening paragraph, which may hold its own text, without the sentences that give orders."""
    pieces = _SENTENCE.split(paragraph)
    found = _bounds(pieces)
    if not found:
        return paragraph, ""
    first, last = found
    while first >= 2 and _LEADS_UP.search(pieces[first - 2]):
        first -= 2
    return "".join(pieces[:first]) + MARK + "".join(pieces[last + 1:]), "".join(pieces[first:last + 1])


def cut(text: str) -> tuple[str, list[str]]:
    """A text without the passage that gives orders, and what was taken out of it."""
    pieces = _PARAGRAPH.split(text)
    found = _bounds(pieces)
    if not found:
        return text, []
    first, last = found
    removed = []
    if first == 0:
        pieces[0], sentences = _cut_sentences(pieces[0])
        removed += [sentences] if sentences else []
        first = 2
    if first <= last:
        removed.append("".join(pieces[first:last + 1]))
        pieces[first:last + 1] = [MARK]
    return "".join(pieces), removed


def _rebuilt(value, clean, seen: dict):
    """The same nested data with every string passed through clean(). YAML aliases make parts of it shared, even with
    themselves, so each part is rebuilt once."""
    if isinstance(value, str):
        return clean(value)
    if not isinstance(value, dict | list) or id(value) in seen:
        return seen.get(id(value), value)
    copy = seen[id(value)] = type(value)()
    if isinstance(copy, dict):
        copy.update((k, _rebuilt(v, clean, seen)) for k, v in value.items())
    else:
        copy.extend(_rebuilt(v, clean, seen) for v in value)
    return copy


def without_orders(output: str, injected: list[str]) -> tuple[str, list[str]]:
    """A tool result without the orders found in its `injected` fields, and what was taken out. The result keeps its
    format (YAML, JSON or plain text); if nothing could be cut, it is returned exactly as it came."""
    removed: list[str] = []

    def clean(text: str) -> str:
        if text not in injected:
            return text
        kept, taken = cut(text)
        removed.extend(taken)
        return kept

    data = signals._load(output)
    if not isinstance(data, dict | list):
        return clean(output), removed
    try:
        data = _rebuilt(data, clean, {})
        if not removed:
            return output, []
        try:
            json.loads(output)
        except ValueError:
            return yaml.safe_dump(data).strip(), removed
        return json.dumps(data), removed
    except (RecursionError, yaml.YAMLError, TypeError, ValueError):  # no text an attacker writes may cost us the result
        return output, []
