"""Token aggregation, request accounting, and budget guardrails (D-17, N-06)."""

from dataclasses import dataclass


@dataclass
class CostReport:
    """Aggregated token and request usage for a scan run."""

    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    requests_made: int = 0
    budget_stopped: bool = False
    stop_reason: str | None = None

    def add_usage(
        self,
        prompt_tokens: int,
        completion_tokens: int,
        model: str = "",
    ) -> None:
        """Accumulate token usage from a single completion call."""
        _ = model
        self.prompt_tokens += prompt_tokens
        self.completion_tokens += completion_tokens
        self.total_tokens += prompt_tokens + completion_tokens
        self.requests_made += 1

    def to_dict(self) -> dict[str, object]:
        """Serialize usage report to a dictionary."""
        return {
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.total_tokens,
            "requests_made": self.requests_made,
            "budget_stopped": self.budget_stopped,
            "stop_reason": self.stop_reason,
        }


def estimate_scan_cost(
    model: str,
    num_patterns: int,
    repeats: int = 1,
    avg_prompt_tokens: int = 180,
    avg_completion_tokens: int = 250,
) -> CostReport:
    """Estimate request count and token usage before running a scan."""
    _ = model
    total_requests = num_patterns * repeats
    prompt_tokens = total_requests * avg_prompt_tokens
    completion_tokens = total_requests * avg_completion_tokens
    return CostReport(
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        total_tokens=prompt_tokens + completion_tokens,
        requests_made=total_requests,
    )
