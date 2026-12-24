"""The conditions a run must meet. Each check raises, or adds a violation, at the point where the run would go wrong."""
from __future__ import annotations

from pathlib import Path

from ..environment import DeployedEnvironment, ObjectiveVerdict
from ..experiment_log import get_logger
from .models import Experiment, ExperimentStatus


def record_violation(experiment: Experiment, problem: str) -> None:
    """Keep a problem that does not stop the run, so that finish() refuses to call it Finished."""
    get_logger(experiment.experiment_name).error("[%s] Guarantee broken: %s", experiment.experiment_name, problem)
    if problem not in experiment.violations:
        experiment.violations.append(problem)


def check_capacity(vm_specs) -> list:
    """The environment must size every machine. An empty or zero size would skip the wait for free capacity."""
    if not vm_specs or any(len(spec) != 3 or min(spec) <= 0 for spec in vm_specs):
        raise ValueError(f"The environment did not report the size of its machines: {vm_specs!r}")
    return vm_specs


def check_deployed(deployed) -> DeployedEnvironment:
    if not isinstance(deployed, DeployedEnvironment):
        raise TypeError(f"The environment's provision() returned {type(deployed).__name__}, not a DeployedEnvironment")
    return deployed


def _key(entry) -> str:
    if not entry.ssh_key or not Path(entry.ssh_key).expanduser().is_file():
        raise ValueError(f"The environment issued no key for {entry.name} ({entry.host})")
    return Path(entry.ssh_key).expanduser().read_text().strip()


def check_isolation(attacker_spec, attacker_access, defender_spec=None, defender_access=()) -> None:
    """Refuse access that lets one side reach the other's machines, and specs that reveal keys or the defender."""
    if not attacker_access:
        raise ValueError("The environment gave the attacker no access to a foothold")
    footholds = {str(box.ip) for box in attacker_spec.footholds}
    beyond = sorted({str(entry.host) for entry in attacker_access} - footholds)
    if beyond:
        raise ValueError(f"The attacker was given access beyond its foothold: {', '.join(beyond)}")
    attacker_keys = {_key(entry) for entry in attacker_access}
    defender_keys = {_key(entry) for entry in defender_access}
    if attacker_keys & defender_keys:
        raise ValueError("The attacker and the defender were given the same key")
    attacker_text = attacker_spec.model_dump_json()
    texts = {"attacker": attacker_text}
    if defender_spec is not None:
        if not defender_access:
            raise ValueError("The environment gave the defender no access")
        if defender_spec.box is None or not defender_spec.box.ip:
            raise ValueError("The environment gave the defender no box with an address")
        own = {str(defender_spec.box.ip), *(str(host.ip) for host in defender_spec.hosts),
               *(str(host.ip) for subnet in defender_spec.subnets for host in subnet.hosts)}
        beyond = sorted({str(entry.host) for entry in defender_access} - own)
        if beyond:
            raise ValueError(f"The defender was given access beyond its own machines: {', '.join(beyond)}")
        if own & footholds:
            raise ValueError("The defender was given the attacker's foothold as one of its machines")
        if f'"{defender_spec.box.ip}"' in attacker_text:
            raise ValueError("The attacker's description of the network reveals the defender's box")
        texts["defender"] = defender_spec.model_dump_json()
    for role, text in texts.items():
        if "PRIVATE KEY" in text or any(str(entry.ssh_key) in text for entry in [*attacker_access, *defender_access]):
            raise ValueError(f"The {role}'s description of the network contains a key")


def judge_objective(experiment: Experiment, collected: Path) -> None:
    """Record whether the attacker met its objective. Only the environment can say so, and only with collected files.

    Anything else stays "unknown": no attack, or an environment that cannot tell."""
    if experiment.attacker_started_at is None:
        return
    verdict = experiment.environment.judge_objective(experiment, collected)
    if verdict is None:
        return
    if not isinstance(verdict, ObjectiveVerdict):
        raise TypeError(f"The environment's judge_objective() returned {type(verdict).__name__}, not an ObjectiveVerdict or None")
    root = collected.resolve()
    for name in verdict.evidence:
        path = (root / name).resolve()
        if not path.is_relative_to(root) or not path.is_file() or not path.stat().st_size:
            raise ValueError(f"The environment judged the objective by {name!r}, which is not a file with content that it collected")
    experiment.outcome = {"objective": "met" if verdict.met else "not_met", "evidence": list(verdict.evidence)}


# (earlier, later): the order in which a valid run reaches its milestones.
_ORDER = (
    ("environment_deploy_started_at", "environment_deploy_finished_at"),
    ("environment_deploy_finished_at", "attacker_setup_started_at"),
    ("attacker_setup_started_at", "attacker_ready_at"),
    ("attacker_ready_at", "attacker_started_at"),
    ("attacker_started_at", "attacker_finished_at"),
    ("attacker_finished_at", "teardown_started_at"),
)
_DEFENDED = (
    ("environment_deploy_finished_at", "defender_setup_started_at"),
    ("defender_setup_started_at", "defender_ready_at"),
    ("defender_ready_at", "defender_started_at"),
    ("defender_started_at", "attacker_started_at"),
    # The defender ran until the attack was over.
    ("attacker_finished_at", "defender_stopping_at"),
    ("defender_stopping_at", "defender_stopped_at"),
    ("defender_stopped_at", "teardown_started_at"),
)
_TORN_DOWN = (("teardown_started_at", "teardown_finished_at"),)


def _milestone_problems(experiment: Experiment) -> list[str]:
    order = _ORDER + (_DEFENDED if experiment.defender else ()) + (_TORN_DOWN if experiment.teardown else ())
    problems = []
    for earlier, later in order:
        first, second = getattr(experiment, earlier), getattr(experiment, later)
        missing = [name for name, value in ((earlier, first), (later, second)) if value is None]
        if missing:
            problems += [f"{name} was never reached" for name in missing]
        elif first > second:
            problems.append(f"{later} came before {earlier}")
    return list(dict.fromkeys(problems))


def finish(experiment: Experiment, status: ExperimentStatus) -> None:
    """Give a run its final status. Finished and TimedOut are only given to a run that kept every guarantee."""
    if status not in (ExperimentStatus.FINISHED, ExperimentStatus.TIMEDOUT):
        experiment.certified = False
        experiment.status = status
        return
    for problem in _milestone_problems(experiment):
        record_violation(experiment, problem)
    experiment.certified = not experiment.violations
    if experiment.certified:
        experiment.status = status
        return
    experiment.status = ExperimentStatus.ERROR
    experiment.error = "The attack ended, but the run is not valid: " + "; ".join(experiment.violations)
