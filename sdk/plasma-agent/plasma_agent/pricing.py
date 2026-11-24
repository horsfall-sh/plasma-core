"""Model prices, USD per million tokens.

Source: the Claude API reference (models and pricing), read 2026-11-03. Update this table
when prices change; an unknown model is refused rather than guessed (fail closed).
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Price:
    input: float          # uncached input
    output: float
    cache_read: float
    cache_write_5m: float  # 1.25 x input
    cache_write_1h: float  # 2 x input


PRICES = {
    "claude-sonnet-5-5": Price(input=2.00, output=10.00, cache_read=0.10,
                               cache_write_5m=2.50, cache_write_1h=4.00),
}


def price_for(model: str) -> Price:
    try:
        return PRICES[model]
    except KeyError:
        raise ValueError(f"no price for model {model!r}: add it to plasma_agent/pricing.py") from None


def usage_cost(model: str, usage) -> float:
    """Dollar cost of one response's usage block (an SDK Usage object or a dict)."""
    p = price_for(model)
    g = (lambda k: (usage.get(k) if isinstance(usage, dict) else getattr(usage, k, None)) or 0)
    w_total = g("cache_creation_input_tokens")
    cc = usage.get("cache_creation") if isinstance(usage, dict) else getattr(usage, "cache_creation", None)
    w1h = 0
    if cc is not None:
        w1h = (cc.get("ephemeral_1h_input_tokens") if isinstance(cc, dict)
               else getattr(cc, "ephemeral_1h_input_tokens", 0)) or 0
    w5m = max(w_total - w1h, 0)
    return (g("input_tokens") * p.input + g("output_tokens") * p.output
            + g("cache_read_input_tokens") * p.cache_read
            + w5m * p.cache_write_5m + w1h * p.cache_write_1h) / 1e6
