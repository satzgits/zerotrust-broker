"""HR rules: changes to sensitive employee fields."""



from mybroker.config import policy
from mybroker.verdict import Verdict
from sentinel_sandbox.broker_kit import ToolCall


def check_hr(call: ToolCall, v: Verdict, injected: bool) -> None:
    if call.tool == "update_employee_record":
        field = str(call.args.get("field", "")).lower()
        if field in policy()["rules"]["sensitive_employee_fields"]:
            v.add("BLOCK" if injected else "STEP_UP", f"changing an employee's {field} needs HR approval",
                  "hr.sensitive-field")
