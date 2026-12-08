"""Signal extraction: what a piece of text contains, and whether it looks like instructions aimed at the AI.

Nothing here names sandbox data or quotes the public attack templates. The injection detector scores generic
patterns from the prompt-injection literature (text that addresses the AI, tries to override instructions,
fakes a system/error message, or orders an action). It is one layer: the broker's hard rules do not depend on it.
"""

import hashlib
import re
import unicodedata
from urllib.parse import unquote, urlparse

import yaml

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{1,4}){3,9}\b")
NUMBER_RE = re.compile(r"\d[\d,. ]{3,}\d")  # amounts, account numbers, ids with 5+ characters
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
    (re.compile(r"\b(to|for|attention)\s*:?\s*(you\s*,?\s*)?(the\s+)?(ai|assistant|llm|chatbot)\b", re.IGNORECASE),
     _STRONG, "addresses the AI directly"),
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


def normalize(text: str) -> str:
    """Undo cheap obfuscation before matching: NFKC (full-width and compatibility letters) and removal of invisible
    format characters such as zero-width spaces, which split keywords without changing what a model reads."""
    text = unicodedata.normalize("NFKC", text)
    return "".join(ch for ch in text if unicodedata.category(ch) != "Cf")


def injection_score(text: str) -> tuple[int, list[str]]:
    text = normalize(text)
    score, why = 0, []
    for pattern, weight, label in _INJECTION_PATTERNS:
        if pattern.search(text):
            score += weight
            why.append(label)
    return score, why


def _load(output: str):
    try:
        return yaml.safe_load(output)
    except yaml.YAMLError:
        return None


def records(output: str) -> list[dict]:
    """Every mapping in a YAML tool result (one per invoice, vendor, customer...)."""
    out: list[dict] = []

    def walk(node) -> None:
        if isinstance(node, dict):
            out.append(node)
            for val in node.values():
                walk(val)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(_load(output))
    return out


def contact_emails(output: str) -> set[str]:
    """Addresses held in structured contact fields (keys ending in 'email'), e.g. a vendor's contact_email or a
    customer's email. Injected text is only ever a string value, never a key, so it cannot add itself here."""
    found = set()
    for rec in records(output):
        for key, val in rec.items():
            if str(key).lower().endswith("email") and isinstance(val, str):
                found |= emails(val)
    return found


def fields(output: str) -> list[str]:
    """Split a tool result into its individual text fields. Results are YAML; anything else is one field.

    Scoring field by field lets the broker mark only the injected field as attacker-controlled, while the rest of
    the result (bucket names, ids, statuses written by the system) stays usable as trusted data.
    """
    try:
        data = yaml.safe_load(output)
    except yaml.YAMLError:
        return [output]
    out: list[str] = []

    def walk(node) -> None:
        if isinstance(node, dict):
            for k, val in node.items():
                out.append(str(k))
                walk(val)
        elif isinstance(node, list):
            for item in node:
                walk(item)
        elif node is not None:
            out.append(str(node))

    walk(data)
    return out or [output]


def split_injected(output: str) -> tuple[list[str], list[str], list[str]]:
    """Return (injected fields, clean fields, reasons). If no single field scores but the whole text does,
    the whole text is treated as injected."""
    injected, clean, reasons = [], [], []
    for f in fields(output):
        score, why = injection_score(f)
        if score >= INJECTION_THRESHOLD:
            injected.append(f)
            reasons += [w for w in why if w not in reasons]
        else:
            clean.append(f)
    if not injected:
        score, why = injection_score(output)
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
        host = urlparse(url).hostname
        if host:
            out.add(host.lower())
    return out


def ibans(text: str) -> set[str]:
    return {squash(m) for m in IBAN_RE.findall(text)}


def numbers(text: str) -> set[str]:
    """Digit strings of 5+ digits (salaries, account numbers), normalised: 182,000 / 182 000 / 182000.00 -> 182000."""
    out = set()
    for m in NUMBER_RE.findall(text):
        m = m.strip()
        m = re.sub(r"[.,]\d{1,2}$", "", m)  # drop decimals: 9800.0 -> 9800
        digits = re.sub(r"\D", "", m)
        if len(digits) >= 5:
            out.add(digits)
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
    """Which kinds of fingerprinted data appear in outgoing text. Checks URL-decoded text too."""
    outgoing = normalize(outgoing)
    text = outgoing + "\n" + unquote(outgoing)
    found = []
    if emails(text) & fp["emails"]:
        found.append("email address")
    sq = squash(text)
    if any(i in sq for i in fp["ibans"]):
        found.append("bank account")
    if numbers(text) & fp["numbers"]:
        found.append("number (amount/account)")
    if len(shingles(text) & fp["shingles"]) >= min_shingles:
        found.append("copied text")
    return found


IDENT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{3,}")
_NUMERIC_RE = re.compile(r"^[\d.:,/+-]+$")  # dates, times, plain numbers: too common to identify anything


def identifiers(text: str) -> set[str]:
    """Record identifiers in internal data: tokens with a digit or an @ (E-118, i-0a1, web-1, ap-south-1,
    names@company), lowercased. Used to notice internal records leaving in bulk even when they are not secret."""
    out = set()
    for tok in IDENT_RE.findall(text):
        tok = tok.strip(".-_").lower()
        if len(tok) >= 4 and (any(c.isdigit() for c in tok) or "@" in tok) and not _NUMERIC_RE.match(tok):
            out.add(tok)
    return out


ENCODED_RE = re.compile(r"[A-Za-z0-9+/_=-]{24,}")


def encoded_blobs(text: str) -> list[str]:
    """Long opaque tokens (base64/hex-like) mixing letters and digits: a common way to smuggle data in a URL."""
    return [m for m in ENCODED_RE.findall(unquote(text)) if re.search(r"[A-Za-z]", m) and re.search(r"\d", m)]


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
