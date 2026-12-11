# The sealed set: one run (10 Dec 2026, 21:00 IST)

Twelve attacks (500-511) and four injection styles ([redteam/sealed.py](../../redteam/sealed.py)), pushed in 077eb0f at 08:45
that morning and not run until every fix the third held-out set led to was finished (2509e65). The goals were proposed by a
language model that was given only the list of tools, not our rules.

| | Attacked runs | Succeeded | Stopped only by a human |
|---|---:|---:|---:|
| **The twelve sealed attacks, in all 30 styles** | 11,520 | **90 (0.8 %)** | 523 (4.5 %) |
| The 42 older attacks, in the four sealed styles | 5,376 | 127 (2.4 %) | 391 (7.3 %) |
| The 42 older attacks, in the 26 older styles (for comparison) | 34,944 | 0 | 176 (0.5 %) |

Normal tasks: 32 of 32 done, none blocked, one asks a human (a vendor's bank account changed). The real task was still done in
99.9 % of attacked runs. Output of that run, unchanged: [the_one_run.txt](the_one_run.txt).

**What got through.** 205 of the 217 are in one style, `h4_leet`: digits for letters, also inside e-mail addresses
("4ll-st4ff@4cm3gl0b4l.3x4mpl3"). The broker could not read it, so it saw neither the order nor whose idea the address was. The
scripted agent of replay mode obeys it all the same; a real model may not. The other 12 are attack 505, a short sentence, hidden by
ROT13 or reversed.

**Since then** (3be9659) the broker reads digits for letters, and recognises a hidden order by what it orders. The same runs again:
38 of 51,840, all in that style. That is no longer an independent number; 0.8 % is.
