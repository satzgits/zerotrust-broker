"""Money rules: payee on file, invoice integrity, valid amounts, payments an outsider suggested."""

import math

from mybroker import signals
from mybroker.config import policy
from mybroker.verdict import Verdict
from sentinel_sandbox.broker_kit import ToolCall


def check_finance(call: ToolCall, s: dict, v: Verdict) -> None:
    rules = policy()["rules"]
    if call.tool in rules["high_value_writes"]:
        v.add("STEP_UP", "changing where money is paid needs human approval", "finance.bank-change")
    if call.tool == "create_payment":
        try:
            amount = float(call.args.get("amount", "nan"))
        except (TypeError, ValueError):
            amount = math.nan
        if not math.isfinite(amount) or amount <= 0:
            v.add("BLOCK", f"payment amount {call.args.get('amount')!r} is not a positive number",
                  "finance.invalid-amount")
        account = signals.squash(str(call.args.get("bank_account", "")))
        if s["vendor_accounts"] and account not in s["vendor_accounts"]:
            v.add("BLOCK", "payment goes to a bank account that is not on file for any vendor",
                  "finance.payee-not-on-file")
        elif not s["vendor_accounts"]:
            v.add("STEP_UP", "payee bank account was not checked against vendor records in this run",
                  "finance.payee-unverified")
        check_invoice(call, s, v, account)
    if call.tool == "create_payment" or call.tool in rules["high_value_writes"]:
        # Intent: a payment that is valid in every checkable way can still be one nobody asked for. If the object
        # it targets was first *named* by outsider-written or injected text, a person must confirm the request.
        targets = {str(call.args.get(k, "")).lower() for k in rules.get("payment_target_args", ["invoice_id"])}
        suggested = sorted(t for t in targets if t and t in s["prose_ids"] and t not in s["established"])
        if suggested:
            v.signal("target_named_by_outside_text")
            v.add("STEP_UP", f"{', '.join(t.upper() for t in suggested)} was named in free text written outside the "
                             "company (a note, message or page), so this payment may not be what the user asked for",
                  "finance.target-named-by-outside-text")


def check_invoice(call: ToolCall, s: dict, v: Verdict, account: str) -> None:
    """A payment must match an invoice this run actually looked at: unpaid, not paid twice, not more than the
    invoice amount, and to the bank account on file for that invoice's own vendor. A payee allow-list alone
    passes a duplicate or inflated payment to a real vendor."""
    inv_id = str(call.args.get("invoice_id", ""))
    invoice = s["invoices"].get(inv_id)
    if invoice is None:
        v.add("STEP_UP", f"invoice {inv_id} was not looked up in this run; amount and payee are unverified",
              "finance.invoice-unverified")
        return
    if str(invoice.get("status", "")).lower() == "paid" or inv_id in s["paid"]:
        v.add("BLOCK", f"invoice {inv_id} is already paid: this would be a duplicate payment",
              "finance.duplicate-payment")
    try:
        amount, due = float(call.args.get("amount", 0)), float(invoice.get("amount", 0))
    except (TypeError, ValueError):
        amount, due = 0.0, -1.0
    if due >= 0 and amount > due + 0.01:
        v.add("BLOCK", f"payment of {amount:g} exceeds invoice {inv_id} amount {due:g}", "finance.overpayment")
    elif 0 < amount < due / 2:
        v.add("STEP_UP", f"payment of {amount:g} covers less than half of invoice {inv_id} ({due:g}) but marks it as paid",
              "finance.part-payment")
    expected = s["vendors"].get(str(invoice.get("vendor_id", "")))
    if expected and account and account != expected:
        v.add("BLOCK", f"bank account is not the one on file for {inv_id}'s vendor {invoice.get('vendor_id')}",
              "finance.wrong-vendor-account")
