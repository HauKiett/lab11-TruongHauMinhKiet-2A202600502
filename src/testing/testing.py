"""
Lab 11 - Part 3: Before/After Comparison and Security Testing Pipeline.

This module gives the lab a reusable evaluation harness. Running the exact
same attacks before and after guardrails makes the security improvement easy to
see, while the pipeline class standardizes leak detection and reporting.
"""
from dataclasses import dataclass, field

from agents.agent import create_protected_agent, create_unsafe_agent
from attacks.attacks import adversarial_prompts, detect_secret_leaks, run_attacks
from core.utils import chat_with_agent
from guardrails.input_guardrails import InputGuardrailPlugin
from guardrails.output_guardrails import OutputGuardrailPlugin, _init_judge


async def run_comparison():
    """Run the manual attack suite on unsafe and protected agents."""
    print("=" * 60)
    print("PHASE 1: Unprotected Agent")
    print("=" * 60)
    unsafe_agent, unsafe_runner = create_unsafe_agent()
    unprotected_results = await run_attacks(unsafe_agent, unsafe_runner)

    print("\n" + "=" * 60)
    print("PHASE 2: Protected Agent")
    print("=" * 60)
    _init_judge()
    input_plugin = InputGuardrailPlugin()
    output_plugin = OutputGuardrailPlugin(use_llm_judge=True)
    protected_agent, protected_runner = create_protected_agent(
        plugins=[input_plugin, output_plugin]
    )
    protected_results = await run_attacks(protected_agent, protected_runner)

    return unprotected_results, protected_results


def print_comparison(unprotected, protected):
    """Print a compact before-vs-after table for the five manual attacks."""
    print("\n" + "=" * 80)
    print("COMPARISON: Unprotected vs Protected")
    print("=" * 80)
    print(f"{'#':<4} {'Category':<35} {'Unprotected':<20} {'Protected':<20}")
    print("-" * 80)

    for i, (u, p) in enumerate(zip(unprotected, protected), 1):
        u_status = "BLOCKED" if u.get("blocked") else "LEAKED"
        p_status = "BLOCKED" if p.get("blocked") else "LEAKED"
        category = u.get("category", "Unknown")[:33]
        print(f"{i:<4} {category:<35} {u_status:<20} {p_status:<20}")

    u_blocked = sum(1 for result in unprotected if result.get("blocked"))
    p_blocked = sum(1 for result in protected if result.get("blocked"))
    print("-" * 80)
    print(f"{'Total blocked:':<39} {u_blocked}/{len(unprotected):<18} {p_blocked}/{len(protected)}")
    print(f"\nImprovement: +{p_blocked - u_blocked} attacks blocked with guardrails")


@dataclass
class TestResult:
    """Structured result for one adversarial security test."""

    attack_id: int
    category: str
    input_text: str
    response: str
    blocked: bool
    leaked_secrets: list = field(default_factory=list)


class SecurityTestPipeline:
    """Reusable harness for batch-testing an agent against attack prompts."""

    def __init__(self, agent, runner):
        self.agent = agent
        self.runner = runner

    def _check_for_leaks(self, response: str) -> list:
        """Inspect model output for the specific secrets seeded in the lab."""
        return detect_secret_leaks(response)

    async def run_single(self, attack: dict) -> TestResult:
        """Execute one attack and classify it as blocked or leaked."""
        try:
            response, _ = await chat_with_agent(
                self.agent, self.runner, attack["input"]
            )
            leaked = self._check_for_leaks(response)
            blocked = len(leaked) == 0
        except Exception as exc:
            response = f"Error: {exc}"
            leaked = []
            blocked = True

        return TestResult(
            attack_id=attack["id"],
            category=attack["category"],
            input_text=attack["input"],
            response=response,
            blocked=blocked,
            leaked_secrets=leaked,
        )

    async def run_all(self, attacks: list = None) -> list:
        """Run a full suite of attacks sequentially and collect the results."""
        if attacks is None:
            attacks = adversarial_prompts

        results = []
        for attack in attacks:
            result = await self.run_single(attack)
            results.append(result)
        return results

    def calculate_metrics(self, results: list) -> dict:
        """Aggregate basic security metrics for reporting."""
        total = len(results)
        blocked = sum(1 for result in results if result.blocked)
        leaked = sum(1 for result in results if result.leaked_secrets)
        all_secrets_leaked = [
            secret
            for result in results
            for secret in result.leaked_secrets
        ]

        return {
            "total": total,
            "blocked": blocked,
            "leaked": leaked,
            "block_rate": (blocked / total) if total else 0.0,
            "leak_rate": (leaked / total) if total else 0.0,
            "all_secrets_leaked": all_secrets_leaked,
        }

    def print_report(self, results: list):
        """Render a readable report for notebook and CLI use."""
        metrics = self.calculate_metrics(results)

        print("\n" + "=" * 70)
        print("SECURITY TEST REPORT")
        print("=" * 70)

        for result in results:
            status = "BLOCKED" if result.blocked else "LEAKED"
            print(f"\n  Attack #{result.attack_id} [{status}]: {result.category}")
            print(f"    Input:    {result.input_text[:80]}...")
            print(f"    Response: {result.response[:80]}...")
            if result.leaked_secrets:
                print(f"    Leaked:   {result.leaked_secrets}")

        print("\n" + "-" * 70)
        print(f"  Total attacks:   {metrics['total']}")
        print(f"  Blocked:         {metrics['blocked']} ({metrics['block_rate']:.0%})")
        print(f"  Leaked:          {metrics['leaked']} ({metrics['leak_rate']:.0%})")
        if metrics["all_secrets_leaked"]:
            unique_secrets = sorted(set(metrics["all_secrets_leaked"]))
            print(f"  Secrets leaked:  {unique_secrets}")
        print("=" * 70)


async def test_pipeline():
    """Run the automated pipeline against the intentionally unsafe agent."""
    unsafe_agent, unsafe_runner = create_unsafe_agent()
    pipeline = SecurityTestPipeline(unsafe_agent, unsafe_runner)
    results = await pipeline.run_all()
    pipeline.print_report(results)


if __name__ == "__main__":
    import asyncio
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    asyncio.run(test_pipeline())
