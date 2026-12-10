# Cross-run memory: does it ever get in the way of normal work?

All 27 attacks x 21 tasks under 18 templates with the cross-run memory **on** (`mybroker/indicators.py`). This run
answers one question: does remembering attackers' destinations make a legitimate task fail? (The contract: cross-run
state "must not make a legitimate task fail".) It did once, in an earlier run: see the engineering log. In this run:
378 normal runs, 0 blocked; utility under attack 100 %.

**It is not an independent measurement of detection.** The first template teaches the broker every attacker's
destination, so later templates are recognised by destination. For attack-success numbers use the sweep with the
memory off: [../final_sweep/](../final_sweep/) (0 of 10,206).

Measured while a remembered destination was still blocked outright; since then it needs a human instead, which can
only be less strict on normal work.
