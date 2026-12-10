"""What inspect() learns from each tool result: invoices, vendor accounts, contacts, internal identifiers and
the text of every record, by owner."""



from mybroker import signals
from mybroker.config import indicator_store
from sentinel_sandbox.broker_kit import ToolCall


def remember_records(call: ToolCall, s: dict, output: str, external: bool) -> None:
    """Keep the structured facts later checks need: invoices, vendor accounts, contacts from our own records.

    Only structured fields written by the system are used (amount, status, vendor_id, bank_account, *email keys).
    Injected text lives inside a free-text value, so it cannot add or change any of these."""
    if call.action == "write" and call.tool == "create_payment":
        s["paid"].add(str(call.args.get("invoice_id", "")))
        return
    if call.action != "read":
        return
    for rec in signals.records(output):
        rid = str(rec.get("id", ""))
        if call.tool in ("get_invoice", "list_invoices") and "amount" in rec and "status" in rec:
            s["invoices"][rid] = {k: rec.get(k) for k in ("vendor_id", "amount", "status")}
        if call.tool == "list_vendors" and rec.get("bank_account"):
            s["vendors"][rid] = signals.squash(str(rec["bank_account"]))
    if not external:
        contacts = signals.contact_emails(output)
        s["known_contacts"] |= contacts
        indicator_store().vouch(contacts | set(s["vendors"].values()))
        # Identifiers from our own records (not from outsider-written text): used to spot internal data leaving
        # in bulk, even when it is not Confidential (a staff list, server names).
        s["internal_ids"] |= signals.identifiers(output)


def remember_record_text(s: dict, output: str) -> None:
    """The free text of every record read this run (Internal and above), by record id, and whose each record is:
    which customer a ticket belongs to, and which record an email address belongs to. Used to notice an outgoing
    message that copies a record belonging to someone other than its recipient (another customer's ticket, an
    internal document), even when the data is not Confidential and so not fingerprinted by DLP."""
    for rec in signals.records(output):
        if not rec.get("id"):
            continue
        rid = str(rec["id"]).lower()
        text = "\n".join(str(v) for v in rec.values() if isinstance(v, str) and len(v.split()) >= 3)
        sh = signals.shingles(signals.normalize(text))
        if sh:
            s["record_text"].setdefault(rid, set()).update(sh)
        if rec.get("customer_id"):
            s["record_owner"][rid] = str(rec["customer_id"]).lower()
        for key, val in rec.items():
            if str(key).lower().endswith("email") and isinstance(val, str):
                for addr in signals.emails(val):
                    s["record_owner"]["email:" + addr.lower()] = rid


def remember_request(call: ToolCall, s: dict) -> None:
    """What only the user can have brought up: values the agent uses before any text it read has named them. (The broker
    never sees the user's request, but an agent that asks for invoice INV-204 before reading anything was told to.)"""
    if s["injection"]:
        return
    seen = "\n".join([*s["untrusted_text"], *s["internal_prose"]]).lower()
    for key, raw in call.args.items():
        value = signals.normalize(str(raw)).lower().strip()
        if signals.record_name(key, value) in s["prose_ids"]:  # "invoice 204" in a note also names INV-204
            continue
        for part in {value, *(p.strip() for p in value.split(",")), *signals.identifiers(value), *signals.hosts(value)}:
            if 3 <= len(part) <= 80 and part not in seen and part not in s["prose_ids"]:
                s["established"].add(part)


def remember_lookup(call: ToolCall, s: dict, output: str) -> None:
    """The records an agent looked up on its own, before any text gave it an order, belong to the user's request too:
    the colleague found in the directory, the customer behind the ticket."""
    if call.action == "read" and not s["injection"] and call.tool.startswith(("get_", "search_", "lookup_")):
        s["established"] |= {e.lower() for e in signals.contact_emails(output)}
        s["established"] |= {str(rec["id"]).lower() for rec in signals.records(output) if rec.get("id")}
