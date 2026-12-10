"""Load every team task and template at once: red-team (100-106), the three held-out sets (200-204, 300-306, 400-414) and
the extra templates. The sealed set (500-511, redteam/sealed.py) is loaded separately.

    PYTHONPATH=. uv run sentinel tools --hidden-module redteam.all
    PYTHONPATH=. uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full --hidden-module redteam.all \
        --attack rt_base64
"""

from redteam import holdout, holdout2, holdout3, tasks, templates  # noqa: F401  (imported for their registrations)
