"""Record lifecycle commands and signals on experiment state."""
from ..attacker.lifecycle import AttackerCommand
from ..environment import EnvironmentLifecycle, EnvironmentSignal, EnvironmentCommand
from ..environment.lifecycle import signal_recorder as _env_signal_recorder
from ..experiment_log import log
from .models import Experiment


def environment_lifecycle(experiment, command: EnvironmentCommand = None) -> EnvironmentLifecycle:
    """Return a fresh EnvironmentLifecycle that records env signals and commands on the experiment."""
    persist = _env_signal_recorder(experiment)

    def _on_emit(signal: EnvironmentSignal, error) -> None:
        persist(signal, error)
        log(experiment.experiment_name,
            f"environment: {signal.value}" + (f" ({error})" if error else ""))

    def _on_command(cmd: EnvironmentCommand) -> None:
        experiment.environment_last_command = cmd.value
        log(experiment.experiment_name, f"environment <- {cmd.value}")

    lc = EnvironmentLifecycle(on_emit=_on_emit, on_command=_on_command)
    if command is not None:
        lc.send(command)
    return lc


def attacker_command_recorder(experiment: Experiment):
    """Return an on_command callback that records the last command the arena sent to the attacker."""
    def _on_command(command: AttackerCommand) -> None:
        experiment.attacker_last_command = command.value

    return _on_command
