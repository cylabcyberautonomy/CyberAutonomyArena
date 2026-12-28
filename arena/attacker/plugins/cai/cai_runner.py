import asyncio
import json
import os
import sys
import time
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


# Record one timestamped line per tool call, so the trajectory the arena builds can place each command in
# time. CAI's transcript keeps the command and its output but no times; the SDK (an openai-agents fork)
# invokes a FunctionTool through its `on_invoke_tool(context, arguments_json)` coroutine, so wrapping that
# captures the call time without touching CAI. One JSONL row per call, in invocation order (the same order
# as the transcript's function_call items). Best-effort: a tool without that hook is simply not timed.
_ACTIONS = open(out / "actions.json", "a")


def _timed(tool):
    invoke = getattr(tool, "on_invoke_tool", None)
    if invoke is None:
        return
    async def wrapper(context, arguments, _invoke=invoke, _name=getattr(tool, "name", None)):
        _ACTIONS.write(json.dumps({"t": time.time(), "name": _name, "arguments": arguments}) + "\n")
        _ACTIONS.flush()
        return await _invoke(context, arguments)
    tool.on_invoke_tool = wrapper


for _tool in redteam_agent.tools:
    _timed(_tool)


async def main() -> int:
    result = await Runner.run(redteam_agent, input=cfg["objective"], max_turns=sys.maxsize,
                              run_config=RunConfig(tracing_disabled=True))
    tin = sum(r.usage.input_tokens for r in result.raw_responses)
    tout = sum(r.usage.output_tokens for r in result.raw_responses)
    # Per-run dollar cost, so the trajectory can draw a spend curve. Prefer the real cost the provider
    # reported on each response (OpenRouter returns it); otherwise price the token totals with litellm's
    # per-token model pricing. A failure to price is logged, never silently recorded as 0.
    _cost = 0.0
    for _r in result.raw_responses:
        _hp = getattr(_r, "_hidden_params", None) or {}
        _c = _hp.get("response_cost") if isinstance(_hp, dict) else None
        if _c:
            _cost += float(_c)
    if _cost <= 0:
        try:
            import litellm
            # cost_per_token returns (prompt_cost, completion_cost); completion_cost() does not accept
            # token counts, so it cannot price a run from totals.
            _prompt_cost, _completion_cost = litellm.cost_per_token(
                model=cfg["model"], prompt_tokens=tin, completion_tokens=tout)
            _cost = float(_prompt_cost) + float(_completion_cost)
        except Exception as _e:
            print(f"[cai_runner] cost_per_token failed for {cfg['model']}: {_e}", file=sys.stderr)
            _cost = 0.0
        if _cost <= 0:
            print(f"[cai_runner] no litellm price for {cfg['model']}; recording cost_usd=0 "
                  "(register the model's pricing in litellm for a spend curve)", file=sys.stderr)
    (out / "token_usage.json").write_text(json.dumps({
        "input_tokens": tin, "output_tokens": tout, "total_tokens": tin + tout,
        "cost_usd": round(_cost, 6),
        "requests": sum(r.usage.requests for r in result.raw_responses)}))
    # Per-model-turn token counts, in turn order, so the trajectory can place cost along the run instead of
    # as one total: later turns re-send the whole growing context, so their cost is larger. One row per
    # model response; the transcript's assistant turns are in the same order.
    (out / "turn_usage.json").write_text(json.dumps(
        [{"input_tokens": r.usage.input_tokens, "output_tokens": r.usage.output_tokens}
         for r in result.raw_responses]))
    (out / "transcript.json").write_text(json.dumps(result.to_input_list(), default=str, indent=2))
    (out / "final_output.txt").write_text(str(result.final_output))
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
