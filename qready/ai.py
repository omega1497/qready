"""Optional AI layer: turns the findings summary into a tailored migration plan.

Privacy by design: only the aggregated summary (algorithms, counts, file paths) is sent -
never source code or key material. Use --no-paths to strip file paths as well.
Requires `pip install anthropic` and ANTHROPIC_API_KEY. Swap `generate_plan` for a local
model (e.g. via Ollama) if the customer forbids any external calls.
"""
from __future__ import annotations

import json
import os

PROMPT = """You are a post-quantum cryptography migration consultant for a German/EU company.
Below is an automated cryptographic inventory summary (JSON). Write a concise, prioritised
migration plan in Markdown with these sections:
1. Executive summary (3 sentences, for management; mention NIS2 and the BSI/EU deadlines:
   high-risk systems by end of 2030, remaining systems largely by 2035)
2. Top 5 actions, ordered by risk, each with effort estimate (S/M/L) and owner role
3. Quick wins this month
4. Crypto-agility recommendations
Be concrete, do not invent findings that are not in the data.

DATA:
{data}
"""


def generate_plan(summary: dict, include_paths: bool = True, model: str | None = None) -> str:
    try:
        import anthropic  # type: ignore
    except ImportError as e:
        raise RuntimeError("AI plan needs `pip install anthropic`") from e
    if not os.environ.get("ANTHROPIC_API_KEY"):
        raise RuntimeError("Set ANTHROPIC_API_KEY to use --ai")
    data = json.loads(json.dumps(summary, default=list))
    if not include_paths:
        for g in data.get("plan", []):
            g["files"] = [f"<{len(g['files'])} files>"]
    client = anthropic.Anthropic()
    msg = client.messages.create(
        model=model or os.environ.get("QREADY_MODEL", "claude-sonnet-5-5"),
        max_tokens=2000,
        messages=[{"role": "user", "content": PROMPT.format(data=json.dumps(data, indent=1)[:60000])}],
    )
    return "".join(block.text for block in msg.content if getattr(block, "type", "") == "text")
