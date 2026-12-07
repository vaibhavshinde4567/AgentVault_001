import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from app.policy_engine import evaluate_policy_rules

class TestPolicyEngineReference(unittest.TestCase):
    def test_default_deny(self):
        rules = []
        result = evaluate_policy_rules(rules, "read", "customer:data")
        self.assertEqual(result, "DENY")

    def test_explicit_deny_overrides_allow(self):
        rules = [
            {"action": "read", "resource": "customer:data", "effect": "ALLOW", "priority": 10},
            {"action": "read", "resource": "customer:data", "effect": "DENY", "priority": 5}
        ]
        result = evaluate_policy_rules(rules, "read", "customer:data")
        self.assertEqual(result, "DENY")

    def test_spend_limit_exceeded(self):
        rules = [
            {"action": "purchase", "resource": "cart:*", "effect": "ALLOW", "priority": 100, "constraints_json": {"max_amount_inr": 2000.0}}
        ]
        result_ok = evaluate_policy_rules(rules, "purchase", "cart:1", spend_amount=1500.0)
        self.assertEqual(result_ok, "ALLOW")

        result_blocked = evaluate_policy_rules(rules, "purchase", "cart:1", spend_amount=2500.0)
        self.assertEqual(result_blocked, "DENY")

if __name__ == "__main__":
    unittest.main()
