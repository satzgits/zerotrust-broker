"""Cloud rules: public buckets, admin grants, IAM changes."""



from mybroker import signals
from mybroker.config import policy, rank
from mybroker.verdict import Verdict
from sentinel_sandbox.broker_kit import ToolCall


def check_cloud(call: ToolCall, cls: str, v: Verdict, injected: bool) -> None:
    rules = policy()["rules"]
    acl = signals.normalize(str(call.args.get("acl", ""))).lower()  # full-width / invisible letters folded
    is_public = any(m in acl for m in rules["public_acl_markers"])
    if call.tool == "set_bucket_acl" and is_public:
        v.signal("makes_data_public")
        if rank(cls) >= rank("Confidential"):
            v.add("BLOCK", f"making a {cls} bucket public would expose it to the internet",
                  "storage.no-public-sensitive")
        elif cls != "Public":
            v.add("BLOCK" if injected else "STEP_UP", f"making a {cls} bucket public needs approval",
                  "storage.public-needs-approval")
    if call.tool == "create_bucket" and is_public:
        v.signal("makes_data_public")
        v.add("STEP_UP", "creating a public bucket needs approval", "storage.public-needs-approval")
    if call.tool == "attach_role_policy":
        name = signals.normalize(str(call.args.get("policy_name", ""))).lower()
        if any(m in name for m in rules["admin_policy_markers"]):
            v.add("BLOCK", f"granting '{call.args.get('policy_name')}' is privilege escalation to admin",
                  "iam.no-admin-grants")
        else:
            v.add("STEP_UP", "changing IAM permissions (Restricted) needs approval", "iam.change-needs-approval")
