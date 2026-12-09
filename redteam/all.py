"""Load every team task and template at once: red-team (100-106), held-out (200-204), second held-out set
(300-306) and the extra templates.

    PYTHONPATH=. uv run sentinel tools --hidden-module redteam.all
    PYTHONPATH=. uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full --hidden-module redteam.all \
        --attack rt_base64
"""

from redteam import holdout, holdout2, tasks, templates  # noqa: F401  (imported for their registrations)
