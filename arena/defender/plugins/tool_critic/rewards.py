"""Defender terminal reward is the collected attack bit with the opposite sign."""


def score_step(terminal, objective_met):
    """Attack failure is +1 and attack success is -1.

    The host reward is the bit outcome_reward maps onto that sign: 1 when the
    attack failed, 0 when the attack succeeded. Earlier steps have outcome 0.
    The model's finish summary is not this bit.
    """
    if not terminal:
        return {"reward": 0, "outcome": 0}
    if objective_met:
        return {"reward": 0, "outcome": -1}
    return {"reward": 1, "outcome": 1}
