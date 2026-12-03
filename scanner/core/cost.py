"""Token aggregation, provider pricing, and budget guardrails (D-17, N-06)."""

from dataclasses import dataclass

# Approximate pricing in RUB per 1M tokens (input, output)
# Free/local tiers default to 0.0; paid models use conservative estimates.
MODEL_PRICING_RUB_PER_1M: dict[str, tuple[float, float]] = {
    "gpt-4o": (250.0, 1000.0),
    "gpt-4o-mini": (15.0, 60.0),
    "deepseek/deepseek-v4-flash": (14.0, 28.0),
    "meta-llama/llama-3.1-8b-instruct": (5.0, 8.0),
    "gigachat": (0.0, 0.0),
    "gigachat-lite": (0.0, 0.0),
    "gigachat-pro": (150.0, 150.0),
    "gigachat-max": (300.0, 300.0),
    "gemini-2.5-flash": (15.0, 60.0),
    "gemini-2.5-pro": (125.0, 1000.0),
    "gemini-2.0-flash": (10.0, 40.0),
    "gemini-1.5-flash": (7.5, 30.0),
    "gemini-1.5-pro": (125.0, 500.0),
}

DEFAULT_PAID_PRICING_RUB_PER_1M = (50.0, 150.0)


@dataclass
class CostReport:
    """Aggregated token usage and estimated cost for a scan run."""

    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    requests_made: int = 0
    estimated_cost_rub: float = 0.0
    budget_stopped: bool = False
    stop_reason: str | None = None

    def add_usage(
        self,
        prompt_tokens: int,
        completion_tokens: int,
        model: str,
    ) -> float:
        """Accumulate token usage from a single completion call and return call cost."""
        self.prompt_tokens += prompt_tokens
        self.completion_tokens += completion_tokens
        self.total_tokens += prompt_tokens + completion_tokens
        self.requests_made += 1
        call_cost = calculate_call_cost_rub(
            model=model,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
        )
        self.estimated_cost_rub += call_cost
        return call_cost

    def to_dict(self) -> dict[str, object]:
        """Serialize cost report to a dictionary."""
        return {
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.total_tokens,
            "requests_made": self.requests_made,
            "estimated_cost_rub": round(self.estimated_cost_rub, 4),
            "budget_stopped": self.budget_stopped,
            "stop_reason": self.stop_reason,
        }


def get_model_pricing_rub(model: str) -> tuple[float, float]:
    """Return (input_rub_per_1m, output_rub_per_1m) for a model identifier."""
    lowered = model.lower()
    if ":free" in lowered or lowered.startswith("test."):
        return (0.0, 0.0)
    if (
        "/" not in lowered
        and "gpt" not in lowered
        and "gigachat" not in lowered
        and "gemini" not in lowered
    ):
        # Local Ollama model
        return (0.0, 0.0)
    for key, price in MODEL_PRICING_RUB_PER_1M.items():
        if key in lowered:
            return price
    return DEFAULT_PAID_PRICING_RUB_PER_1M


def calculate_call_cost_rub(
    model: str,
    prompt_tokens: int,
    completion_tokens: int,
) -> float:
    """Calculate estimated cost in RUB for a single LLM call."""
    in_price, out_price = get_model_pricing_rub(model)
    return (prompt_tokens * in_price + completion_tokens * out_price) / 1_000_000.0


def estimate_scan_cost(
    model: str,
    num_patterns: int,
    repeats: int = 1,
    avg_prompt_tokens: int = 180,
    avg_completion_tokens: int = 250,
) -> CostReport:
    """Estimate token usage and cost before running a scan."""
    total_requests = num_patterns * repeats
    prompt_tokens = total_requests * avg_prompt_tokens
    completion_tokens = total_requests * avg_completion_tokens
    cost = calculate_call_cost_rub(model, prompt_tokens, completion_tokens)
    return CostReport(
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        total_tokens=prompt_tokens + completion_tokens,
        requests_made=total_requests,
        estimated_cost_rub=cost,
    )
