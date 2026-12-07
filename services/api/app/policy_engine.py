from typing import Dict, Any, List

def match_resource(rule_res: str, target_res: str) -> bool:
    if rule_res == "*" or rule_res == target_res:
        return True
    if rule_res.endswith(":*") and target_res.startswith(rule_res[:-1]):
        return True
    return False

def evaluate_policy_rules(rules: List[Dict[str, Any]], action: str, resource: str, spend_amount: float = 0.0) -> str:
    """
    Deterministic default-deny policy engine reference implementation matching Node backend logic.
    Evaluates rules in priority order (lowest priority number first).
    Explicit DENY overrides ALLOW.
    """
    applicable_rules = [
        r for r in rules
        if (r.get("action") in ("*", action)) and match_resource(r.get("resource", "*"), resource)
    ]
    if not applicable_rules:
        return "DENY"

    applicable_rules.sort(key=lambda x: x.get("priority", 100))

    has_allow = False
    for r in applicable_rules:
        effect = r.get("effect")
        constraints = r.get("constraints_json", {})
        
        # Check spend limit constraint if present
        max_spend = constraints.get("max_amount_inr")
        if max_spend is not None and spend_amount > float(max_spend):
            return "DENY"

        if effect == "DENY":
            return "DENY"
        elif effect == "APPROVAL_REQUIRED":
            return "APPROVAL_REQUIRED"
        elif effect == "ALLOW":
            has_allow = True

    return "ALLOW" if has_allow else "DENY"
