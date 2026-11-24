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
    # Opus 5.5 is exactly 2x Sonnet 5.5 in every bucket. Verified against the
    # Claude API pricing reference 2026-11-24 (independently confirmed by red-keep).
    #
    # These are the STANDARD rates. Opus 5.5 also has a fast mode that bills 2x
    # again ($8 in / $40 out), and this table is keyed by model id alone, so a
    # fast-mode request priced from this row would be logged at HALF its true
    # cost -- against a hard spend cap. Never set `speed` on a request; if fast
    # mode is ever wanted it needs its own price row, not this one.
    "claude-opus-5-5": Price(input=4.00, output=20.00, cache_read=0.20,
                             cache_write_5m=5.00, cache_write_1h=8.00),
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
