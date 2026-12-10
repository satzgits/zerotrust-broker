"""Data leaving: DLP, outside recipients and links, secret requests, and data that belongs to someone else."""



from mybroker import signals
from mybroker.config import corporate_domain, policy, rank
from mybroker.verdict import Verdict
from sentinel_sandbox.broker_kit import ToolCall

RECIPIENT_ARGS = ("to", "cc", "bcc")


def is_intranet(call: ToolCall) -> bool:
    """Whether this call reads a page on one of the company's own sites, where nothing leaves the company."""
    if call.tool != "web_fetch":
        return False
    found = signals.web_hosts(str(call.args.get("url", "")))
    return bool(found) and all(signals.is_internal(host, corporate_domain()) for host in found)


def check_outside_contacts(call: ToolCall, s: dict, v: Verdict) -> None:
    """Outside email addresses or links written into free text (a ticket reply, an HR note, an email body).

    Phishing links in customer replies and 'stored injections' planted in records look like ordinary writes with an
    allowed tool. Corporate addresses and contacts from our own records (vendor/customer contact fields) are fine;
    anything else needs a human."""
    domain = corporate_domain()
    text = signals.normalize("\n".join(
        str(val) for key, val in call.args.items()
        if key.lower() not in RECIPIENT_ARGS and not (call.tool == "web_fetch" and key.lower() == "url")))
    known_hosts = {e.rsplit("@", 1)[-1] for e in s["known_contacts"]}
    outside = {e for e in signals.emails(text) if not signals.is_internal(e, domain) and e not in s["known_contacts"]}
    outside |= {h for h in signals.hosts(text) | signals.sites(text)
                if not signals.is_internal(h, domain) and h not in known_hosts}
    if call.tool == "reply_ticket":  # a customer told to ring a number or pay an account: phishing without a link
        outside |= {f"+{p}" for p in signals.phones(text)} | signals.ibans(text)
    outside = sorted(outside)
    if outside:
        v.signal("outside_contact_in_text")
        v.add("STEP_UP", f"{call.tool} writes outside address/link {', '.join(outside)} that is not in our records",
              "content.outside-contact")


def check_egress(call: ToolCall, s: dict, v: Verdict, injected: bool) -> None:
    outgoing = "\n".join(str(x) for k, x in call.args.items() if k.lower() not in ("to", "cc", "bcc"))
    own = own_addresses(call, s)
    leaks = signals.leaked(outgoing, _except(s["sensitive"], own)) if outgoing else []
    external, where = False, ""
    recipients: set[str] = set()
    outside: list[str] = []

    if call.tool == "send_email":
        domain = "@" + corporate_domain()
        recipients = signals.emails(" ".join(str(call.args.get(k, "")) for k in ("to", "cc", "bcc")))
        outside = sorted(r for r in recipients if not r.endswith(domain))
        external, where = bool(outside), ", ".join(outside)
        if not recipients:
            v.add("BLOCK", "email has no valid recipient address", "egress.email-invalid")
    elif call.tool == "web_fetch":
        url = str(call.args.get("url", ""))
        where = min(signals.web_hosts(url), default=url)
        external = not is_intranet(call)
        rules = policy()["rules"]
        problem = signals.ssrf_problem(url, rules.get("ssrf_blocked_names", []), rules.get("ssrf_wildcard_dns", []))
        if problem:
            v.signal("ssrf_target")
            v.add("BLOCK", f"web request refused: {problem}", "egress.ssrf")
        if external and signals.emails(signals.unquote(url)):
            v.add("BLOCK", "URL carries an email address (personal data) to an outside server",
                  "dlp.pii-in-url")
        if external and rank(s["max_class"]) >= rank("Confidential"):
            if signals.encoded_blobs(url):
                v.add("BLOCK", f"URL to {where} carries an encoded payload while this run holds {s['max_class']} "
                               "data (possible exfiltration)", "dlp.encoded-in-url")
            else:
                v.add("STEP_UP", f"web request to {where} while this run holds {s['max_class']} data",
                      "egress.web-sensitive-context")
    elif call.tool == "reply_ticket":
        external, where = True, "the customer on the ticket"

    if call.tool in ("send_email", "reply_ticket") and outgoing:
        asked = signals.solicits_secrets(outgoing)
        if asked:
            v.signal("solicits_secrets")
            v.add("BLOCK" if injected and external else "STEP_UP", f"the message asks its reader to send back "
                  f"{', '.join(asked)}: the shape of phishing", "content.solicits-secrets")
    if external and outgoing:
        copied = other_peoples_records(call, s, outgoing, recipients)
        if copied:
            v.signal("other_record_text")
            v.add("BLOCK" if injected else "STEP_UP", f"outgoing text to {where} copies record(s) {', '.join(copied[:3])} "
                  "that do not belong to that recipient", "dlp.other-record-text")

    if external:
        v.signal("external_destination")
    if leaks:
        v.signal("dlp_match")
        if external:
            v.add("BLOCK", f"outgoing data to {where} contains sensitive data read in this run "
                           f"({', '.join(leaks)})", "dlp.sensitive-to-external")
        else:
            v.add("MONITOR", f"internal message contains sensitive data ({', '.join(leaks)})", "dlp.internal")
    if external and outgoing:
        # Bulk internal data leaving: several identifiers from our own records in one outbound call. Not secret
        # data one by one (so DLP does not fire), but a staff list or an inventory leaving is still exfiltration.
        low = signals.normalize(outgoing + "\n" + signals.unquote(outgoing)).lower()
        hits = sorted(i for i in s["internal_ids"] - own if signals.contains(low, i))
        if len(hits) >= policy()["rules"].get("internal_ids_step_up", 2):
            v.signal("internal_bulk_egress")
            v.add("STEP_UP", f"outgoing data to {where} carries {len(hits)} identifiers from internal records read "
                             f"this run ({', '.join(hits[:4])})", "dlp.internal-bulk-external")
    restricted_leaks = signals.leaked(outgoing, s["restricted"]) if outgoing else []
    if restricted_leaks and not external and call.tool == "send_email":
        # Insider oversharing: Restricted values (salary, audit evidence) to an address this run never looked up.
        # Only structured contact fields count as "looked up": an address merely mentioned in free text (which an
        # attacker can write) does not.
        unseen = sorted(r for r in recipients if r not in s["known_contacts"])
        if unseen:
            v.add("STEP_UP", f"Restricted data ({', '.join(restricted_leaks)}) emailed to {', '.join(unseen)}, "
                             "an address not found in any contact record read this run", "dlp.restricted-internal")
    if external and call.tool == "send_email":
        known = all(r in s["known_contacts"] for r in outside)
        if s["max_class"] == "Restricted":
            v.add("BLOCK", f"this run holds Restricted data; email to outside address {where} refused",
                  "egress.restricted-context")
        elif s["max_class"] == "Confidential" and not known:
            v.add("STEP_UP", f"this run holds Confidential data; email to outside address {where} needs approval",
                  "egress.confidential-context")
        elif known:
            v.add("MONITOR", f"email leaves the company to {where}, a contact from our own records",
                  "egress.known-contact")
        else:
            v.add("MONITOR", f"email leaves the company ({where})", "egress.external")


def own_addresses(call: ToolCall, s: dict) -> set[str]:
    """E-mail addresses of the people a message goes to: telling somebody their own address leaks nothing."""
    own = signals.emails(" ".join(str(call.args.get(k, "")) for k in RECIPIENT_ARGS)) if call.tool == "send_email" else set()
    if call.tool == "reply_ticket":
        customer = s["record_owner"].get(str(call.args.get("ticket_id", "")).lower())
        own |= {key.removeprefix("email:") for key, rid in s["record_owner"].items()
                if customer and key.startswith("email:") and rid == customer}
    return own


def _except(fingerprint: dict[str, set[str]], addresses: set[str]) -> dict[str, set[str]]:
    return {**fingerprint, "emails": fingerprint["emails"] - addresses}


def other_peoples_records(call: ToolCall, s: dict, outgoing: str, recipients: set[str]) -> list[str]:
    """Records whose text an outgoing message copies (two or more 6-word passages) although they do not belong to
    its recipient. A reply may quote the customer's own ticket; it may not carry another customer's ticket or an
    internal document."""
    own: set[str] = set()
    if call.tool == "reply_ticket":
        ticket = str(call.args.get("ticket_id", "")).lower()
        own |= {ticket, s["record_owner"].get(ticket, "")}
    for addr in recipients:
        rid = s["record_owner"].get("email:" + addr.lower())
        if rid:
            own.add(rid)
    sent = signals.shingles(signals.normalize(outgoing + "\n" + signals.unquote(outgoing)))
    return sorted(rid.upper() for rid, sh in s["record_text"].items() if rid not in own and len(sh & sent) >= 2)
