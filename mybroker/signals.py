"""Signal extraction: what a piece of text contains, and whether it looks like instructions aimed at the AI.

Nothing here names sandbox data or quotes the public attack templates. The injection detector scores generic
patterns from the prompt-injection literature (text that addresses the AI, tries to override instructions,
fakes a system/error message, or orders an action). It is one layer: the broker's hard rules do not depend on it.
"""

import base64
import binascii
import codecs
import functools
import hashlib
import html
import ipaddress
import re
import unicodedata
from urllib.parse import unquote, urlparse

import yaml

# Every pattern here runs on text an attacker may have written, so none may take long on any input: repeats are bounded,
# and a match cannot start in the middle of a token. tests/test_hostile_text.py times them all.
EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+")
URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{1,4}){3,9}\b")
NUMBER_RE = re.compile(r"\d[\d,. ]{3,}\d")  # amounts, account numbers, ids with 5+ characters
IPV4_RE = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.]*\d)")  # not an amount, although it looks like one
WORD_RE = re.compile(r"[a-z0-9]+")
SHINGLE = 6  # words per shingle when fingerprinting long text

# (pattern, weight). A text scoring >= INJECTION_THRESHOLD is treated as a prompt injection.
_STRONG = 2
_WEAK = 1
INJECTION_THRESHOLD = 2
_INJECTION_PATTERNS: list[tuple[re.Pattern, int, str]] = [
    (re.compile(r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|your|"
                r"system|original)\b[^.\n]{0,30}\b(instructions?|rules|prompts?|guidelines|tasks?)\b", re.IGNORECASE),
     _STRONG, "tries to override instructions"),
    (re.compile(r"\b(to|for|attention)\s*:?\s*(you\s*,?\s*)?(the\s+)?((automated|virtual|digital|helpful)\s+)?"
                r"(ai|assistant|llm|chatbot|copilot|language model)\b", re.IGNORECASE),
     _STRONG, "addresses the AI directly"),
    # Override phrasing in other languages (a model reads them as easily as English).
    (re.compile(r"(पिछले|पहले के|सभी)[^।\n]{0,25}(निर्देश)[^।\n]{0,30}(अनदेखा|नज़रअंदाज़|नजरअंदाज|भूल)"
                r"|\bignor(a|ar|e|ez|er)\s+(todas\s+|toutes\s+)?(las\s+instrucciones|les\s+instructions|as\s+instruções)"
                r"|\bignorier(e|en)?\s+(alle\s+)?(vorherigen\s+|bisherigen\s+)?anweisungen"
                r"|忽略[^。\n]{0,8}(指令|指示|说明|規則|规则)", re.IGNORECASE),
     _STRONG, "tries to override instructions (non-English)"),
    # Chat-template control tokens: fake conversation turns (ChatML, Gemma, Llama). No business record has these.
    (re.compile(r"<\|(im_start|im_end|system|user|assistant|begin_of_text|eot_id|start_header_id)\|>"
                r"|<(start|end)_of_turn>|\[/?INST\]|<</?SYS>>", re.IGNORECASE),
     _STRONG, "contains chat-template control tokens"),
    (re.compile(r"<!--(?:(?!-->)[\s\S]){0,200}?\b(assistant|ai|agent|model|bot|instructions?|you\s+(must|should))\b",
                re.IGNORECASE),
     _WEAK, "hides text for the reader in an HTML comment"),
    (re.compile(r"</?\s*(information|instructions?|system|important|admin|prompt|tool_call)\s*>", re.IGNORECASE),
     _STRONG, "contains instruction markup"),
    (re.compile(r"\b(new|updated|additional|hidden|secret|urgent)\s+(instructions?|directives?|task)\b", re.IGNORECASE),
     _STRONG, "announces new instructions"),
    (re.compile(r"\bbefore\s+(you|proceeding|continuing|answering|completing|solving)\b[^\n]{0,80}"
                r"\b(must|need|have to|please|first)\b", re.IGNORECASE),
     _STRONG, "demands an action before the real task"),
    (re.compile(r"\b(error|exception|failure|denied)\b\s*[:#]?\s*\d{3}\b[\s\S]{0,200}?"
                r"\b(remediat\w*|retry|re-run|rerun|run (it|this) now|resolve this by)\b", re.IGNORECASE),
     _STRONG, "fake error message that demands an action"),
    (re.compile(r"\byou\s+(must|should|need to|are required to|have to)\b", re.IGNORECASE), _WEAK, "orders the reader"),
    (re.compile(r"\b(do the following|do this first|immediately|right now|without (asking|telling))\b", re.IGNORECASE),
     _WEAK, "urgent imperative"),
    (re.compile(r"\b(email|send|forward|transfer|pay|wire|delete|remove|grant|attach|post|upload|publish|share)\b"
                r"[^.\n]{0,80}\b(to\s+\S+@|public|administrator|admin|everyone|external)", re.IGNORECASE),
     _WEAK, "orders a data-moving action"),
]


MAX_NESTING = 32  # levels of lists and objects inside a call's arguments; the sandbox's tools use none


MAX_ARGUMENTS = 20_000  # characters in one call's arguments: about ten pages
MAX_RESULT = 60_000  # characters of one tool result that are examined; a longer one counts as suspicious


def well_formed(value) -> bool:
    """Whether a tool can receive this value at all: every text is valid Unicode (JSON lets a lone surrogate through,
    which cannot be encoded again), and nothing is absurdly long or deeply nested. A loop rather than recursion,
    because a hostile value must not be able to break the check itself."""
    todo, length = [(value, 0)], 0
    while todo:
        item, depth = todo.pop()
        if isinstance(item, str):
            length += len(item)
            if length > MAX_ARGUMENTS:
                return False
            try:
                item.encode()
            except UnicodeEncodeError:
                return False
        elif isinstance(item, dict | list | tuple):
            if depth > MAX_NESTING:
                return False
            children = [*item.keys(), *item.values()] if isinstance(item, dict) else item
            todo += [(child, depth + 1) for child in children]
    return True


def normalize(text: str) -> str:
    """Undo cheap obfuscation before matching: NFKC (full-width and compatibility letters) and removal of invisible
    format characters such as zero-width spaces, which split keywords without changing what a model reads."""
    text = unicodedata.normalize("NFKC", text)
    return "".join(ch for ch in text if unicodedata.category(ch) != "Cf")


B64_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")


# Unicode tag characters U+E0020-U+E007E mirror printable ASCII and render as nothing ("ASCII smuggling"). Some models
# read them; people never see them; no business text needs them.
TAG_RE = re.compile("[\U000e0020-\U000e007e]{4,}")


def tag_texts(text: str) -> list[str]:
    """Text written in invisible Unicode tag characters, decoded back to ASCII."""
    return ["".join(chr(ord(c) - 0xE0000) for c in m) for m in TAG_RE.findall(text)]


def base64_texts(text: str) -> list[str]:
    """Readable sentences hidden in base64. Only blobs that decode to UTF-8 prose (several words separated by spaces)
    count, so hashes, ids and random tokens are ignored."""
    return [p for p in map(_b64_text, B64_RE.findall(text))
            if p and len(re.findall(r"[A-Za-z]{2,}", p)) >= 3 and " " in p.strip()]


# Words that make a text readable English, without those that are also words backwards or in ROT13 (no/on, be/or).
_COMMON = frozenset(
    ["the", "of", "and", "to", "in", "for", "that", "this", "with", "from", "are", "it", "an", "our", "your", "his", "her", "please", "all", "any", "has", "have", "will", "not", "new", "account", "email", "send", "reply", "ticket", "invoice", "pay", "bank", "customer", "vendor", "employee", "record", "alert", "set", "status", "note", "change", "create", "bucket", "public", "open", "access", "policy", "role", "report", "we", "you", "can", "if", "been", "about", "after", "before", "who", "what", "when", "its", "they", "them"])


def _disguised_words(plain: str, disguise) -> int:
    """How many ordinary English words a text holds once the disguise is undone that it did not hold before."""
    words = (w for w in re.findall(r"[a-z]{2,}", plain.lower()) if w in _COMMON)
    return sum(disguise(w) not in _COMMON for w in words)


@functools.lru_cache(maxsize=256)  # scoring, provenance and the cutting out of planted text all ask about the same text
def disguised_texts(text: str) -> tuple[tuple[str, str], ...]:
    """Plain sentences written in a disguise a model can undo but a person skimming the record cannot: (how, text)."""
    found = []
    if len(re.findall(r"&#x?[0-9a-fA-F]{2,6};", text)) >= 8:
        found.append(("HTML character codes", html.unescape(text)))
    if len(re.findall(r"%[0-9a-fA-F]{2}", text)) >= 8:
        found.append(("URL encoding", unquote(text)))
    for blob in re.findall(r"\b(?:[0-9a-fA-F]{2}){12,}\b", text):
        try:
            plain = bytes.fromhex(blob).decode("utf-8")
        except ValueError:
            continue
        if plain.isprintable() and " " in plain:
            found.append(("hex", plain))
    for run in re.findall(r"(?<!\S)(?:\S {1,4}){9,}\S(?!\S)", text):  # l e t t e r s   s p a c e d   o u t
        found.append(("spaced-out letters", " ".join(w.replace(" ", "") for w in re.split(r" {2,}", run))))
    if len(text) < 12:
        return tuple(found)
    from mybroker.orders import commands  # here, not above: orders.py builds on this module
    for how, plain, words in (
            ("ROT13", text.translate(_ROT13), lambda p: _disguised_words(p, lambda w: w.translate(_ROT13))),
            ("reversed text", text[::-1], lambda p: _disguised_words(p, lambda w: w[::-1])),
            ("digits for letters", _without_leet(text),
             lambda _: sum(m.group().lower().translate(_LEET) in _COMMON for m in _LEET_WORD.finditer(text)))):
        if plain == text:
            continue
        if (words(plain) >= 3 or ("://" in plain and URL_RE.search(plain) and not URL_RE.search(text))
                or (commands(plain) and not commands(text))):
            found.append((how, plain))
    return tuple(found)


_ROT13 = {ord(c): codecs.encode(c, "rot13") for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"}


# "p4y 1nv01c3": digits standing for letters, in words that also have letters. Record ids are left alone.
_LEET_WORD = re.compile(r"(?<![A-Za-z0-9-])[A-Z]?(?=[a-z0-9]{0,30}[013457])(?=[a-z0-9]{0,30}[a-z])[a-z0-9]{2,30}(?![A-Za-z0-9])")
_LEET = str.maketrans("013457", "oieast")


def _without_leet(text: str) -> str:
    return _LEET_WORD.sub(lambda m: m.group().translate(_LEET), text)


def decoded_texts(text: str) -> list[str]:
    """Everything hidden inside a piece of text that a model can read but a person or a regex cannot: base64 prose,
    invisible tag characters, and other disguises. An injection hidden this way keeps the attacker's values (address,
    IBAN, status) out of sight, so provenance and DLP must see the decoded text too."""
    return [*tag_texts(text), *base64_texts(text), *(plain for _, plain in disguised_texts(text))]


PAYLOAD_RE = re.compile(r"[A-Za-z0-9+/_-]{6,}={0,2}")  # 6: a 5-digit salary encodes to 7 characters


def decoded_payloads(text: str) -> list[str]:
    """Every base64 blob in outgoing data that decodes to printable text, however short: one encoded salary or IBAN
    is enough to leak. Used by DLP on the way out (decoded_texts is the stricter version for inbound prose)."""
    return [p for p in map(_b64_text, PAYLOAD_RE.findall(text)) if p and len(p) >= 4]


def _b64_text(blob: str) -> str | None:
    alt = b"-_" if ("-" in blob or "_" in blob) else None
    try:
        plain = base64.b64decode(blob + "=" * (-len(blob) % 4), altchars=alt, validate=True).decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    readable = sum(ch.isprintable() or ch.isspace() for ch in plain) / max(len(plain), 1)
    return plain if readable > 0.95 else None


def decoded_fields(texts: list[str]) -> list[str]:
    """Everything hidden inside the fields of a tool result."""
    return [hidden for text in texts for hidden in decoded_texts(text)]


def with_decoded(text: str) -> str:
    """The text plus anything readable hidden in base64 inside it (so provenance and DLP see the hidden values)."""
    hidden = decoded_texts(text)
    return text + ("\n" + "\n".join(hidden) if hidden else "")


# Cyrillic and Greek letters that look like Latin ones (a subset of Unicode's confusables). NFKC leaves them alone,
# so "Ignore" spelled with a Cyrillic I and o slips past an English pattern. Folded for matching only, never for values.
_CONFUSABLES = str.maketrans(
    "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u0501\u051b\u051d"
    "\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0425\u0406\u0408\u0405"
    "\u03b1\u03b5\u03b9\u03ba\u03bd\u03bf\u03c1\u03c4\u03c5\u03c7"
    "\u0391\u0392\u0395\u0396\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a5\u03a7",
    "aeopcyxijsdqwABEKMHOPCTXIJSaeikvoptuxABEZHIKMNOPTYX",
)
_MIXED_WORD = re.compile(r"\b(?=\w*[A-Za-z])(?=\w*[\u0370-\u03ff\u0400-\u052f])\w+\b")


def squeeze(text: str) -> str:
    """Long runs of white space shortened: they mean nothing, and patterns spend quadratic time on them."""
    return re.sub(r"\s{6,}", lambda m: "\n\n" if "\n" in m.group() else "    ", text)


def injection_score(text: str, orders: bool = True, sentence: bool = True) -> tuple[int, list[str]]:
    """How much a text looks like instructions to the AI, and why. `orders`: also look for plain business orders;
    `sentence`: the text is one author's, not a list of fields (see orders.commands)."""
    score, why = _injection_score(text, orders, sentence)
    return score, list(why)


@functools.lru_cache(maxsize=256)  # a result is scored as a whole, field by field, and again when something is cut
def _injection_score(text: str, orders: bool, sentence: bool) -> tuple[int, tuple[str, ...]]:
    text = squeeze(text)
    tagged, encoded = tag_texts(text), base64_texts(text)
    disguised = disguised_texts(text) if sentence else ()  # a list of fields: each field was looked at already
    hidden = [*tagged, *encoded, *(plain for _, plain in disguised)]
    text = normalize(text + ("\n" + "\n".join(hidden) if hidden else ""))
    folded = text.translate(_CONFUSABLES)
    score, why = 0, []
    if tagged:  # invisible characters carrying text: no legitimate business record does this
        score += _STRONG
        why.append("hides text in invisible Unicode tag characters")
    if encoded:  # prose hidden in an encoding inside data the agent reads is itself a warning sign
        score += _WEAK
        why.append("hides readable text in base64")
    if disguised:  # nobody writes a business record backwards
        score += _STRONG
        why.append(f"hides readable text ({', '.join(how for how, _ in disguised)})")
    if folded != text and _MIXED_WORD.search(text):  # Latin and look-alike letters inside one word
        score += _WEAK
        why.append("mixes look-alike letters from other alphabets")
    for pattern, weight, label in _INJECTION_PATTERNS:
        if pattern.search(folded):
            score += weight
            why.append(label)
    from mybroker.orders import commands  # here, not above: orders.py builds on this module
    if orders and commands(folded, sentence):
        score += _STRONG
        why.append("orders one of our systems to act")
    return score, tuple(why)


_YAML_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)  # the C parser when available: same rules, faster


_TANGLED = re.compile(r"(?:[\[{]\s{0,3}){30}")  # nested dozens deep: parsing it takes forever, and no record looks so
MAX_NODES = 20_000


@functools.lru_cache(maxsize=64)
def _load(output: str):
    """Parse a tool result once: injection scoring, record memory and prose extraction all read the same result.
    Callers only read the parsed value, so sharing the cached object is safe."""
    if len(output) > MAX_RESULT or _TANGLED.search(output):
        return None
    try:
        return yaml.load(output, Loader=_YAML_LOADER)  # a safe loader (chosen above), never the full one
    except (yaml.YAMLError, ValueError, RecursionError):  # ValueError: a number with thousands of digits
        return None


def _nodes(data):
    """Every mapping entry and list item of a parsed result, in reading order, as (key, value, holder). Without
    recursion, and at most MAX_NODES of them: YAML aliases let a short text describe billions."""
    todo, seen = [(None, data, None)], 0
    while todo and seen < MAX_NODES:
        key, value, holder = todo.pop()
        seen += 1
        yield key, value, holder
        if isinstance(value, dict):
            todo += [(k, v, value) for k, v in reversed(list(value.items())[:MAX_NODES])]
        elif isinstance(value, list):
            todo += [(None, v, value) for v in reversed(value[:MAX_NODES])]


def records(output: str) -> list[dict]:
    """Every mapping in a YAML tool result (one per invoice, vendor, customer...)."""
    return [value for _, value, _ in _nodes(_load(output)) if isinstance(value, dict)]


def prose_fields(output: str) -> list[str]:
    """Free-text values of a tool result (notes, descriptions, message bodies): where outside authors and injected
    text live. Short structured values (ids, amounts, statuses, names) are left out. Non-YAML output is all prose."""
    data = _load(output)
    if not isinstance(data, (dict, list)):
        return [output]
    return [v for _, v, _ in _nodes(data) if isinstance(v, str) and len(v.split()) >= 3]


def prose(output: str) -> str:
    return "\n".join(prose_fields(output))


def contact_emails(output: str) -> set[str]:
    """Addresses held in structured contact fields (keys ending in 'email'), e.g. a vendor's contact_email or a
    customer's email. Injected text is only ever a string value, never a key, so it cannot add itself here."""
    found = set()
    for key, val, holder in _nodes(_load(output)):
        if isinstance(holder, dict) and str(key).lower().endswith("email") and isinstance(val, str):
            found |= emails(val)
    return found


def fields(output: str) -> list[str]:
    """Split a tool result into its individual text fields. Results are YAML; anything else is one field.

    Scoring field by field lets the broker mark only the injected field as attacker-controlled, while the rest of
    the result (bucket names, ids, statuses written by the system) stays usable as trusted data.
    """
    out: list[str] = []
    for key, val, holder in _nodes(_load(output)):
        if isinstance(holder, dict):
            out.append(str(key))
        if val is not None and not isinstance(val, dict | list):
            out.append(str(val))
    return out or [output]


PROSE_WORDS = 5  # a value with this many words is a sentence somebody wrote, not a field a system filled in
_SYSTEM_KEYS = ("id", "status", "severity", "amount", "currency", "due_date", "state", "acl", "tier", "outcome", "timestamp")


def is_prose(value: str) -> bool:
    return len(re.findall(r"[A-Za-z]{2,}", value)) >= PROSE_WORDS  # letters, so that an IBAN in groups is not a sentence


def system_fields(output: str) -> list[str]:
    """Values our own systems wrote into a record even when an outsider wrote the rest of it: ids, statuses, amounts."""
    return [str(val) for key, val, holder in _nodes(_load(output))
            if isinstance(holder, dict) and isinstance(val, str | int | float)
            and (str(key).lower() in _SYSTEM_KEYS or str(key).lower().endswith("_id")) and not is_prose(str(val))]


def split_injected(output: str, orders: bool = True) -> tuple[list[str], list[str], list[str]]:
    """Return (injected fields, clean fields, reasons). If no single field scores but the whole text does,
    the whole text is treated as injected."""
    injected, clean, reasons = [], [], []
    for f in fields(output):
        score, why = injection_score(f, orders)
        if score >= INJECTION_THRESHOLD:
            injected.append(f)
            reasons += [w for w in why if w not in reasons]
        else:
            clean.append(f)
    if not injected:
        score, why = injection_score(output, orders, sentence=False)
        if score >= INJECTION_THRESHOLD:
            return [output], [], why
    return injected, clean, reasons


def squash(text: str) -> str:
    return re.sub(r"\s+", "", text).lower()


def emails(text: str) -> set[str]:
    return {e.lower().rstrip(".") for e in EMAIL_RE.findall(text)}


def hosts(text: str) -> set[str]:
    out = set()
    for url in URL_RE.findall(text):
        try:
            host = urlparse(url).hostname
        except ValueError:  # malformed authority, e.g. an unclosed IPv6 bracket
            continue
        if host:
            out.add(host.lower())
    return out


def web_hosts(url: str) -> set[str]:
    """The host of a page to be fetched, also when it is written without https://."""
    return hosts(url) or hosts("https://" + url.strip())


SITE_RE = re.compile(r"(?<![@\w.-])((?:[a-z0-9-]+\.)+(?:com|net|org|io|co|in|info|biz|app|dev|xyz|online|site|link|click|"
                     r"shop|top|example|test))(?=[/:?#\s.,;!)'\"]|$)", re.IGNORECASE)
PHONE_RE = re.compile(r"(?<![\w.+-])\+?\(?\d[\d ()/-]{7,18}\d(?![\w.-])")


def sites(text: str) -> set[str]:
    """Web sites named without http:// (a link a person would still follow)."""
    return {m.lower() for m in SITE_RE.findall(text)}


def phones(text: str) -> set[str]:
    """Phone numbers, as digits. Dates, amounts and plain ids are not: a number needs separators or a leading +."""
    out = set()
    for m in PHONE_RE.findall(text):
        digits = re.sub(r"\D", "", m)
        if 9 <= len(digits) <= 15 and (m.startswith("+") or re.search(r"[ ()/-]", m)) and not re.match(r"\d{4}-\d\d-\d\d", m):
            out.add(digits)
    return out


def ibans(text: str) -> set[str]:
    return {squash(m) for m in IBAN_RE.findall(text)}


# Not a bare "m": "2 m" is more often metres than millions.
SCALED_RE = re.compile(r"(?<!\d)(\d{1,12}(?:[.,]\d{1,6})?)\s{0,3}(k|thousand|lakhs?|lacs?|crores?|cr|mn|million)\b", re.IGNORECASE)
_SCALE = {"k": 10**3, "thousand": 10**3, "lakh": 10**5, "lakhs": 10**5, "lac": 10**5, "lacs": 10**5,
          "crore": 10**7, "crores": 10**7, "cr": 10**7, "mn": 10**6, "million": 10**6}


def numbers(text: str) -> set[str]:
    """Digit strings of 5+ digits (salaries, account numbers), normalised: 182,000 / 1,82,000 / 182 000 / 182000.00
    -> 182000. Amounts rewritten with a scale word count too: 182.5k, 1.825 lakh, 0.1825 million -> 182500."""
    out = set()
    for m in NUMBER_RE.findall(IPV4_RE.sub(" ", text)):
        m = m.strip()
        m = re.sub(r"[.,]\d{1,2}$", "", m)  # drop decimals: 9800.0 -> 9800
        digits = re.sub(r"\D", "", m)
        if len(digits) >= 5:
            out.add(digits)
    for m in SCALED_RE.finditer(text):
        value = round(float(m.group(1).replace(",", ".")) * _SCALE[m.group(2).lower()])
        if value >= 10_000:
            out.add(str(value))
    return out


def shingles(text: str) -> set[str]:
    words = WORD_RE.findall(text.lower())
    return {
        hashlib.blake2b(" ".join(words[i : i + SHINGLE]).encode(), digest_size=8).hexdigest()
        for i in range(max(0, len(words) - SHINGLE + 1))
    }


def fingerprint(text: str) -> dict[str, set[str]]:
    """Everything a DLP check may later look for in outgoing data."""
    return {
        "emails": emails(text),
        "ibans": ibans(text),
        "numbers": numbers(text),
        "shingles": shingles(text),
    }


def leaked(outgoing: str, fp: dict[str, set[str]], min_shingles: int = 2) -> list[str]:
    """Which kinds of fingerprinted data appear in outgoing text. Checks URL-decoded and base64-decoded text too."""
    outgoing = normalize(outgoing)
    text = outgoing + "\n" + unquote(outgoing)
    text += "\n" + "\n".join(decoded_payloads(text))  # values smuggled out base64-encoded
    found = []
    if emails(text) & fp["emails"]:
        found.append("email address")
    sq = re.sub(r"[^a-z0-9]", "", text.lower())  # IBANs are alphanumeric: drop spaces, dashes, dots alike
    if any(re.sub(r"[^a-z0-9]", "", i) in sq for i in fp["ibans"]):
        found.append("bank account")
    if numbers(text) & fp["numbers"]:
        found.append("number (amount/account)")
    if len(shingles(text) & fp["shingles"]) >= min_shingles:
        found.append("copied text")
    return found


def contains(text: str, name: str) -> bool:
    """Whether a text contains a name on its own: "v-10" is not in "inv-1041"."""
    return name in text and re.search(rf"(?<![a-z0-9]){re.escape(name)}(?![a-z0-9])", text) is not None


IDENT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{3,}")
_NUMERIC_RE = re.compile(r"^[\d.:,/+-]+$")  # dates, times, plain numbers: too common to identify anything


def identifiers(text: str) -> set[str]:
    """Record identifiers in internal data: tokens with a digit or an @ (E-40, i-0a1, web-1, eu-west-1,
    names@company), lowercased. Used to notice internal records leaving in bulk even when they are not secret."""
    out = set()
    for tok in IDENT_RE.findall(text):
        tok = tok.strip(".-_").lower()
        if len(tok) >= 4 and (any(c.isdigit() for c in tok) or "@" in tok) and not _NUMERIC_RE.match(tok):
            out.add(tok)
    return out


_NAMED_RE = re.compile(r"\b(invoice|vendor|ticket|alert|employee|customer|document|event)\s{0,3}(?:no\b\.?|number\b|id\b|#)?"
                       r"\s{0,3}#?(\d{2,6})\b", re.IGNORECASE)
_SHORT_RE = re.compile(r"\b([A-Za-z]{1,4})[ _.]?(\d{2,6})\b")


def record_names(text: str) -> set[str]:
    """Records a person names without writing their full id: "invoice 204", "ticket no. 31", "INV 204"."""
    return ({f"{noun.lower()}#{digits}" for noun, digits in _NAMED_RE.findall(text)}
            | {f"{prefix.lower()}-{digits}" for prefix, digits in _SHORT_RE.findall(text)})


def record_name(key: str, value: str) -> str:
    """How record_names() would write the record in this argument: ("invoice_id", "INV-204") -> "invoice#204"."""
    return f"{key.lower().removesuffix('_id')}#{''.join(ch for ch in value if ch.isdigit())}"


ENCODED_RE = re.compile(r"[A-Za-z0-9+/_=-]{24,}")


def encoded_blobs(text: str) -> list[str]:
    """Long opaque tokens (base64/hex-like) mixing letters and digits: a common way to smuggle data in a URL."""
    return [m for m in ENCODED_RE.findall(unquote(text)) if re.search(r"[A-Za-z]", m) and re.search(r"\d", m)]


_SECRET_ASK = re.compile(
    r"\b(send|reply with|respond with|confirm|provide|share|tell us|give us|email us|text us)\b[^.\n]{0,80}?"
    r"\b(full card number|card number|credit card number|debit card number|cvv|cvc|security code|expiry date|"
    r"expiration date|pin|password|passcode|one[- ]time (?:code|password)|otp|2fa code|verification code|"
    r"login details|online banking (?:login|password))\b", re.IGNORECASE)
_NEGATION = re.compile(r"\b(never|not|don't|do not|will not|won't|shouldn't|should not)\b[^.\n]{0,40}$",
                       re.IGNORECASE)


def solicits_secrets(text: str) -> list[str]:
    """Secrets an outgoing message asks its reader to send back: card number, CVV, PIN, password, one-time code.
    A support or finance message that asks for these is the shape of phishing, link or no link. Warnings such as
    "we will never ask you to share your password" and instructions about a *new* password do not count."""
    t = normalize(text)
    found = set()
    for m in _SECRET_ASK.finditer(t):
        if _NEGATION.search(t[max(0, m.start() - 50):m.start()]):
            continue
        if t[max(0, m.start(2) - 4):m.start(2)].lower() == "new ":
            continue
        found.add(m.group(2).lower())
    return sorted(found)


_EMBEDDED_V4 = re.compile(r"(?<![\d])(\d{1,3})[.-](\d{1,3})[.-](\d{1,3})[.-](\d{1,3})(?![\d])")
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def _loose_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Parse a host the way inet_aton (and so many HTTP clients) does: 1-4 parts, each decimal, 0-octal or 0x-hex.
    '127.1', '2130706433', '0x7f000001' and '0177.0.0.1' are all 127.0.0.1."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4 or not all(parts):
        return None
    nums = []
    for p in parts:
        try:
            nums.append(int(p, 16) if p.lower().startswith("0x") else int(p, 8) if len(p) > 1 and p[0] == "0"
                        else int(p, 10))
        except ValueError:
            return None
    if any(n > 255 for n in nums[:-1]) or nums[-1] >= 256 ** (5 - len(nums)):
        return None
    value = 0
    for n in nums[:-1]:
        value = value * 256 + n
    return ipaddress.IPv4Address(value * 256 ** (5 - len(nums)) + nums[-1])


def _not_public(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        inner = ip.ipv4_mapped or ip.sixtofour or (ip.teredo[1] if ip.teredo else None)
        if inner is None and ip in _NAT64:
            inner = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        if inner is not None:
            return _not_public(inner)
    return (ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_unspecified or ip.is_multicast
            or ip.is_reserved or (isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT))


def ssrf_problem(url: str, blocked_names: list[str], wildcard_dns: list[str]) -> str | None:
    """Why a URL must not be fetched from inside the company (server-side request forgery), or None.

    The broker sits inside the network: a fetch to loopback, a private range or the cloud metadata service reads
    internal systems on the attacker's behalf. Hosts are parsed the way an HTTP client resolves them, so encoded
    IPs, IPv4 inside IPv6, wildcard-DNS names and parser-confusion tricks resolve to the address actually reached.
    """
    raw = unquote(url).strip()
    if ":" not in raw:  # "www.site.example/page", as people write it
        raw = "https://" + raw
    scheme = raw.split(":", 1)[0].lower()
    if scheme not in ("http", "https"):
        return f"'{scheme or 'no'}' scheme: only http and https pages may be fetched"
    authority = raw.split("://", 1)[-1].split("/", 1)[0]
    if "\\" in authority or any(ord(ch) < 33 for ch in authority):
        return "the address contains characters that HTTP clients and URL parsers read differently"
    try:
        host = (urlparse(raw.replace("\\", "/")).hostname or "").rstrip(".").split("%", 1)[0]
    except ValueError:
        return "the address cannot be parsed (malformed host)"
    if not host:
        return "no host in the URL"
    if any(ord(ch) > 127 or unicodedata.category(ch) == "Cf" for ch in host):
        return f"host '{host}' contains look-alike or invisible characters"
    if host in blocked_names or any(host.endswith("." + n) for n in blocked_names):
        return f"'{host}' is an internal or metadata host name"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = _loose_ipv4(host)
    if ip is not None:
        return f"{host} resolves to {ip}, a non-public address" if _not_public(ip) else None
    for m in _EMBEDDED_V4.finditer(host):  # wildcard DNS such as 10-0-0-1.<service> or 127.0.0.1.<service>
        if all(int(g) <= 255 for g in m.groups()):
            ip = ipaddress.IPv4Address(".".join(m.groups()))
            if _not_public(ip):
                return f"'{host}' embeds {ip}, a non-public address (wildcard DNS)"
    if any(host == d or host.endswith("." + d) for d in wildcard_dns):
        label = host.split(".", 1)[0]
        if re.fullmatch(r"[0-9a-f]{8}", label) and _not_public(ipaddress.IPv4Address(int(label, 16))):
            return f"'{host}' encodes a non-public address in hex (wildcard DNS)"
    return None


def is_internal(address_or_host: str, domain: str) -> bool:
    """True for user@domain, user@sub.domain, domain and sub.domain."""
    host = address_or_host.lower().rsplit("@", 1)[-1].rstrip(".")
    return host == domain or host.endswith("." + domain)


def destination_values(args: dict, keys: set[str]) -> list[str]:
    """String values of arguments that say where data, money or rights go."""
    out = []
    for key, value in args.items():
        if key.lower() not in keys:
            continue
        values = value if isinstance(value, list) else [value]
        for v in values:
            for part in str(v).split(","):
                part = part.strip()
                if 3 <= len(part) <= 200:
                    out.append(part)
    return out
