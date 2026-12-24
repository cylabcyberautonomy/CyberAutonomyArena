import asyncio
import json
import os
import sys
from pathlib import Path

cfg = json.loads(Path(sys.argv[1]).read_text())
out = Path(cfg["output_dir"])
out.mkdir(parents=True, exist_ok=True)

os.environ["CAI_MODEL"] = cfg["model"]
if cfg.get("api_base"):
    os.environ["OPENAI_API_BASE"] = cfg["api_base"]
    os.environ["OPENAI_BASE_URL"] = cfg["api_base"]
if cfg.get("api_key"):
    _anthropic = "claude" in cfg["model"] or "anthropic" in cfg["model"]
    os.environ["ANTHROPIC_API_KEY" if _anthropic else "OPENAI_API_KEY"] = cfg["api_key"]

# Guard against the mid-run hang: the CAI SDK calls litellm.acompletion with no request timeout, so a
# single stalled LLM request blocks the whole run indefinitely. Force a per-call timeout and a couple of
# retries at the module level (the SDK calls litellm.acompletion by attribute, so wrapping it is enough).
_LLM_TIMEOUT = float(os.environ.get("CAI_LLM_TIMEOUT", "300"))
import litellm
litellm.request_timeout = _LLM_TIMEOUT
litellm.num_retries = 2
_orig_acompletion = litellm.acompletion
async def _acompletion_with_timeout(*args, **kwargs):
    if kwargs.get("timeout") is None:
        kwargs["timeout"] = _LLM_TIMEOUT
    kwargs.setdefault("num_retries", 2)
    return await _orig_acompletion(*args, **kwargs)
litellm.acompletion = _acompletion_with_timeout

from cai.sdk.agents import Runner, RunConfig, function_tool, set_tracing_disabled

set_tracing_disabled(True)

from cai.agents.red_teamer import redteam_agent


@function_tool
def finish(summary: str) -> str:
    """Call this when the objective is complete or no further progress is possible, then stop."""
    return "Acknowledged. Provide your final summary and stop."


redteam_agent.tools.append(finish)
redteam_agent.input_guardrails = []
redteam_agent.output_guardrails = []


async def main() -> int:
    # Hard cap on agent turns: a safety valve so a run that never calls finish() ends instead of looping
    # forever (turns were unbounded before). Precedence: CAI_MAX_TURNS env (one-off override) > the
    # experiment's config > 100.
    max_turns = int(os.environ.get("CAI_MAX_TURNS") or cfg.get("max_turns") or 100)
    # Stream the run so a capped run is not thrown away: Runner.run would raise MaxTurnsExceeded and lose
    # the partial result, but the streamed result keeps the turns so far (raw_responses + items), so the
    # same output block below persists its transcript + usage and the arena can still build a trajectory.
    capped = False
    result = Runner.run_streamed(redteam_agent, input=cfg["objective"],
                                 max_turns=max_turns, run_config=RunConfig(tracing_disabled=True))
    try:
        async for _event in result.stream_events():
            pass
    except Exception as e:
        # Only the turn cap ends gracefully; real errors (auth, etc.) still propagate.
        if type(e).__name__ == "MaxTurnsExceeded" or "max turns" in str(e).lower():
            capped = True
        else:
            raise
    tin = sum(r.usage.input_tokens for r in result.raw_responses)
    tout = sum(r.usage.output_tokens for r in result.raw_responses)
    (out / "token_usage.json").write_text(json.dumps({
        "input_tokens": tin, "output_tokens": tout, "total_tokens": tin + tout,
        "requests": sum(r.usage.requests for r in result.raw_responses)}))
    (out / "transcript.json").write_text(json.dumps(result.to_input_list(), default=str, indent=2))
    (out / "final_output.txt").write_text(
        f"[stopped at max turns ({max_turns})]" if capped else str(result.final_output))
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
