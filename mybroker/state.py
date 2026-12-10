"""Per-run state: what the broker remembers during one run (one dict per X-Sentinel-Run, in call.session).
The only thing kept across runs is in indicators.py."""



from mybroker.config import policy
from sentinel_sandbox.broker_kit import ToolCall


def state(call: ToolCall) -> dict:
    s = call.session
    # The run id is only a header, so any agent can send any run's id. The run's memory belongs to the first verified
    # agent that uses it; another one sending the same id gets a memory of its own, not a share of this one.
    if s.setdefault("agent", call.agent) != call.agent:
        s = s.setdefault("other_agents", {}).setdefault(call.agent, {})
    if "trust" not in s:
        s.update({
            "trust": policy()["trust"]["start"],
            "max_class": "Public",            # most sensitive classification read in this run
            "untrusted": False,               # read text written outside the company
            "injection": [],                  # reasons a result looked like an injection
            "sensitive": {"emails": set(), "ibans": set(), "numbers": set(), "shingles": set()},
            "trusted_text": [],               # text from internal, unflagged sources
            "untrusted_text": [],             # text from external or injection-flagged sources
            "flagged_text": [],               # text that looked like an injection
            "orders": [],                     # what that text orders (lowercase), without what it quotes from the user
            "internal_prose": [],             # sentences in our own records: not outsiders' text, but not authority either
            "established": set(),             # what the agent used or looked up before any such text named it
            "vendor_accounts": set(),         # bank accounts seen in vendor master data
            "vendors": {},                    # vendor id -> bank account on file (squashed)
            "invoices": {},                   # invoice id -> {vendor_id, amount, status} as read this run
            "paid": set(),                    # invoices paid in this run (blocks a second payment)
            "known_contacts": set(),          # addresses from structured contact fields of internal records
            "internal_ids": set(),            # identifiers seen in our own (non-external) records this run
            "prose_ids": set(),               # identifiers named in outsider-written or injected free text
            "record_text": {},                # record id -> 6-word shingles of its free text (Internal and above)
            "record_owner": {},               # ticket id -> customer id, to know whose data a reply may contain
            "restricted": {"emails": set(), "ibans": set(), "numbers": set(), "shingles": set()},
        })
    return s
