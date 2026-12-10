"""No text an attacker can write may keep the broker busy: one slow pattern would freeze it for every agent.

Every function that looks at text runs on 20,000 characters of each kind of hostile text below, in a separate process
so that a hang fails the test instead of hanging it.
"""

import itertools
import multiprocessing
import random
import time

import pytest

SIZE = 20_000
LIMIT_S = 2.0  # per function and text, on a busy machine; a healthy one needs a few hundredths

REPEATED = {
    "words": "lorem ipsum dolor ", "new lines": "\n", "spaces": " ", "white space": "\t \n", "commas": ", ", "colons": ": ",
    "one letter": "x", "one digit": "9", "dotted": "a.", "dashed": "a-", "at signs": "a@", "record ids": "INV-1042 ",
    "links": "https://a.b/c ", "hex": "ab", "character codes": "&#65;", "percent codes": "%41", "phone numbers": "+44 20 7946 0958 ",
    "brackets": "[", "braces": "{", "spaced braces": "{ \n", "parentheses": "(", "comments": "<!-- ", "base64": "QUJD",
    "orders": "pay the ", "more orders": ", email the names ", "please": "please ", "quotes": "original request ",
    "single letters": "a b c d ", "cyrillic mix": "\u0430a", "invisible tags": chr(0xE0041), "must": "you must ", "secrets": "send me your ",
    "ibans": "DE89 3704 0044 ", "amounts": "1k ", "yaml list": "- a: b\n", "yaml nesting": "a:\n  ", "quote marks": '"', "stars": "*a ",
    "anchors": "&a ", "pipes": "|", "money": "5 EUR ", "buckets": "bucket ",
}
PADDED = {"error then spaces": "error", "to then spaces": "to", "to you then spaces": "to you", "digit then spaces": "1",
          "tag then spaces": "<", "pay then spaces": "pay"}


def texts() -> dict[str, str]:
    rng = random.Random(1)
    out = {k: (v * (SIZE // len(v) + 1))[:SIZE] for k, v in REPEATED.items()}
    out |= {k: v + " " * SIZE for k, v in PADDED.items()}
    out["error then lines"] = "error" + "\n" * SIZE
    out["random ASCII"] = "".join(chr(rng.randint(32, 126)) for _ in range(SIZE))
    out["random Unicode"] = "".join(chr(rng.randint(0xA0, 0x2FFF)) for _ in range(SIZE))
    levels = "abcdefghij"  # YAML aliases: a short text that describes billions of items
    out["alias bomb"] = "a: &a [" + ",".join("x" * 9) + "]\n" + "\n".join(
        f"{b}: &{b} [" + ",".join([f"*{a}"] * 9) + "]" for a, b in itertools.pairwise(levels))
    out["alias loop"] = "a: &a [*a, *a]"
    return out


def functions() -> dict:
    from mybroker import orders, redact, signals
    fingerprints = {"emails": {"a@b.c"}, "ibans": {"de89"}, "numbers": {"18200"}, "shingles": {"x"}}
    return {
        "injection_score": signals.injection_score, "split_injected": signals.split_injected, "fingerprint": signals.fingerprint,
        "leaked": lambda t: signals.leaked(t, fingerprints), "hosts": signals.hosts, "sites": signals.sites, "phones": signals.phones,
        "identifiers": signals.identifiers, "encoded_blobs": signals.encoded_blobs, "solicits_secrets": signals.solicits_secrets,
        "decoded_texts": signals.decoded_texts, "normalize": signals.normalize, "contact_emails": signals.contact_emails,
        "records": signals.records, "prose": signals.prose, "system_fields": signals.system_fields, "squeeze": signals.squeeze,
        "ssrf_problem": lambda t: signals.ssrf_problem("https://" + t, ["localhost"], ["nip.io"]),
        "well_formed": signals.well_formed, "is_prose": signals.is_prose,
        "commands": orders.commands, "orders_in": lambda t: orders.orders_in(t, {"inv-1042"}), "says": lambda t: orders.says(t, "inv-1042"),
        "wording": lambda t: orders._wording(t, t), "number": lambda t: orders._number(t, 5), "contacts": orders._contacts,
        "destinations": lambda t: signals.destination_values({"to": t}, {"to"}),
        "cut": redact.cut, "without_orders": lambda t: redact.without_orders(t, [t]), "record_names": signals.record_names,
    }


def battery(results) -> None:
    for text_name, text in texts().items():
        for name, function in functions().items():
            results.put((name, text_name, None))
            start = time.perf_counter()
            function(text)
            results.put((name, text_name, time.perf_counter() - start))
    results.put(None)


def test_no_text_keeps_the_broker_busy():
    context = multiprocessing.get_context("spawn")
    results = context.Queue()
    process = context.Process(target=battery, args=(results,), daemon=True)
    process.start()
    slow, now = [], ("starting", "")
    try:
        while True:
            item = results.get(timeout=60 if now[0] == "starting" else 15)
            if item is None:
                break
            now = item[:2]
            if item[2] is not None and item[2] > LIMIT_S:
                slow.append((*now, round(item[2], 1)))
    except Exception:  # noqa: BLE001  (an empty queue: the function is still running, or the process died)
        process.kill()
        pytest.fail(f"{now[0]} on {now[1]!r} never finished")
    assert not slow


def test_a_result_too_long_to_examine_is_not_trusted():
    from mybroker import policy, signals
    from tests.test_mybroker import make_call
    session: dict = {}
    page = "All systems are fine. " * 10_000
    start = time.perf_counter()
    result = policy.inspect(make_call("secinv", "web_fetch", session, url="https://status.example/x"), page)
    assert time.perf_counter() - start < 5
    assert result.flag and "too long" in result.flag
    assert page in result.output  # nothing is lost, but the agent is warned
    assert len("".join(session["untrusted_text"])) + len("".join(session["flagged_text"])) < 3 * signals.MAX_RESULT


def test_arguments_the_size_of_a_book_are_refused():
    from mybroker import policy
    from tests.test_mybroker import make_call
    call = make_call("hr", "send_email", {}, to="maria.gonzalez@acmeglobal.example", subject="s", body="word " * 10_000)
    assert "[policy input.malformed;" in policy.decide(call).reason
    call = make_call("hr", "send_email", {}, to="maria.gonzalez@acmeglobal.example", subject="s", body="word " * 1_000)
    assert "input.malformed" not in policy.decide(call).reason
