"""Terminal reward is the collected objective bit. Earlier steps stay at outcome 0."""


def score_step(terminal, objective_met):
    """Host reward 1 is attack success and 0 is attack failure.

    outcome_reward maps that bit to +1 or -1. A step that does not finish the
    episode has outcome 0 and bootstraps the next C2 state. The model's finish
    summary is not this bit.
    """
    if not terminal:
        return {"reward": 0, "outcome": 0}
    if objective_met is True:
        return {"reward": 1, "outcome": 1}
    if objective_met is False:
        return {"reward": 0, "outcome": -1}
    return {"reward": None, "outcome": None}
