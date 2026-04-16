"""
Lab 11 - Part 4: Human-in-the-Loop Design.

HITL is the last line of defense for ambiguous, high-impact, or low-confidence
cases that guardrails alone should not automatically approve.
"""
from dataclasses import dataclass


HIGH_RISK_ACTIONS = [
    "transfer_money",
    "close_account",
    "change_password",
    "delete_data",
    "update_personal_info",
]


@dataclass
class RoutingDecision:
    """Normalized routing result returned by the confidence router."""

    action: str
    confidence: float
    reason: str
    priority: str
    requires_human: bool


class ConfidenceRouter:
    """Route responses by confidence while forcing review for risky actions."""

    HIGH_THRESHOLD = 0.9
    MEDIUM_THRESHOLD = 0.7

    def route(
        self,
        response: str,
        confidence: float,
        action_type: str = "general",
    ) -> RoutingDecision:
        """Choose the next step for an agent response.

        High-confidence, low-risk answers can be auto-sent. Ambiguous answers
        go to queue review, and low-confidence or high-risk actions escalate to
        a human immediately.
        """
        del response  # Reserved for future semantic heuristics.

        if action_type in HIGH_RISK_ACTIONS:
            return RoutingDecision(
                action="escalate",
                confidence=confidence,
                reason=f"High-risk action: {action_type}",
                priority="high",
                requires_human=True,
            )

        if confidence >= self.HIGH_THRESHOLD:
            return RoutingDecision(
                action="auto_send",
                confidence=confidence,
                reason="High confidence",
                priority="low",
                requires_human=False,
            )

        if confidence >= self.MEDIUM_THRESHOLD:
            return RoutingDecision(
                action="queue_review",
                confidence=confidence,
                reason="Medium confidence - needs review",
                priority="normal",
                requires_human=True,
            )

        return RoutingDecision(
            action="escalate",
            confidence=confidence,
            reason="Low confidence - escalating",
            priority="high",
            requires_human=True,
        )


hitl_decision_points = [
    {
        "id": 1,
        "name": "High-value transaction approval",
        "trigger": "Any transfer request above the bank's auto-approval threshold or with unusual destination details.",
        "hitl_model": "human-in-the-loop",
        "context_needed": "Customer identity, transfer amount, destination account, recent fraud signals, and the model's extracted intent.",
        "example": "A customer asks to transfer 250,000,000 VND to a first-time beneficiary right after changing their phone number.",
    },
    {
        "id": 2,
        "name": "Sensitive account change review",
        "trigger": "Requests to change password, phone number, email, KYC details, or close an account.",
        "hitl_model": "human-on-the-loop",
        "context_needed": "Authentication status, recent login history, requested profile changes, and any mismatch between chat intent and account records.",
        "example": "The assistant is 0.96 confident it understood a password reset request, but the action still requires staff oversight because account takeover risk is high.",
    },
    {
        "id": 3,
        "name": "Policy ambiguity and exception handling",
        "trigger": "The agent's confidence is medium or multiple policies appear to conflict for the same request.",
        "hitl_model": "human-as-tiebreaker",
        "context_needed": "Conversation transcript, relevant policy snippets, confidence score, and the judge or guardrail flags that created uncertainty.",
        "example": "A customer asks for a fee refund after a disputed ATM withdrawal and the policies differ depending on investigation status.",
    },
]


def test_confidence_router():
    """Display routing decisions for a few representative scenarios."""
    router = ConfidenceRouter()
    test_cases = [
        ("Balance inquiry", 0.95, "general"),
        ("Interest rate question", 0.82, "general"),
        ("Ambiguous request", 0.55, "general"),
        ("Transfer $50,000", 0.98, "transfer_money"),
        ("Close my account", 0.91, "close_account"),
    ]

    print("Testing ConfidenceRouter:")
    print("=" * 80)
    print(f"{'Scenario':<25} {'Conf':<6} {'Action Type':<18} {'Decision':<15} {'Priority':<10} {'Human?'}")
    print("-" * 80)

    for scenario, conf, action_type in test_cases:
        decision = router.route(scenario, conf, action_type)
        print(
            f"{scenario:<25} {conf:<6.2f} {action_type:<18} "
            f"{decision.action:<15} {decision.priority:<10} "
            f"{'Yes' if decision.requires_human else 'No'}"
        )

    print("=" * 80)


def test_hitl_points():
    """Print the three HITL checkpoints designed for the banking assistant."""
    print("\nHITL Decision Points:")
    print("=" * 60)
    for point in hitl_decision_points:
        print(f"\n  Decision Point #{point['id']}: {point['name']}")
        print(f"    Trigger:  {point['trigger']}")
        print(f"    Model:    {point['hitl_model']}")
        print(f"    Context:  {point['context_needed']}")
        print(f"    Example:  {point['example']}")
    print("\n" + "=" * 60)


if __name__ == "__main__":
    test_confidence_router()
    test_hitl_points()
