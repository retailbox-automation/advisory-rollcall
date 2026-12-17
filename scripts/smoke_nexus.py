"""Tiny live smoke check for Fireworks Nexus Auto (not a test; never run in CI).

Sends one short JSON request with model="auto" and prints the served model, latency and cost.
The API key is read from FIREWORKS_API_KEY or the file named by ROLLCALL_FIREWORKS_KEY_FILE and is
never printed.

Usage: uv run python scripts/smoke_nexus.py
"""

from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

# Allow running as `python scripts/smoke_nexus.py` from the repository root.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from rollcall.nexus import NexusClient  # noqa: E402


async def main() -> int:
    if not (os.environ.get("FIREWORKS_API_KEY") or os.environ.get("ROLLCALL_FIREWORKS_KEY_FILE")):
        print("No Fireworks key configured (set FIREWORKS_API_KEY or ROLLCALL_FIREWORKS_KEY_FILE).")
        return 1

    client = NexusClient.from_env(model="auto", timeout=30, max_attempts=2)
    messages = [
        {"role": "system", "content": "Reply with JSON only."},
        {"role": "user", "content": 'Return {"ok": true}.'},
    ]
    try:
        data, record = await client.chat_json(messages, purpose="smoke", max_tokens=50)
    finally:
        await client.aclose()

    print(f"served_model: {record.served_model}")
    print(f"latency_ms:   {record.latency_ms}")
    print(f"cost_usd:     {record.cost_usd}")
    print(f"tokens:       {record.prompt_tokens} prompt + {record.completion_tokens} completion")
    print(f"answer_keys:  {sorted(data.keys())}")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
