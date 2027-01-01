"""Drive one admitted attempt through provisioning, actor setup, and execution."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from ..attacker import run_attacker
from ..attacker.lifecycle import (
    AttackerLifecycle, AttackerSignal, AttackerCommand, signal_recorder as _attacker_signal_recorder,
)
from ..defender import run_defender
from ..defender.lifecycle import (
    DefenderLifecycle, DefenderSignal, DefenderCommand, signal_recorder as _defender_signal_recorder,
)
from ..attacker.model_access import check_experiment as check_model_access
from ..environment import DeployedEnvironment, EnvironmentSignal, EnvironmentCommand
from ..experiment_log import init_logger, output_root
from .cleanup import teardown, handle_failure, close_env_actions
from .guarantees import check_capacity, check_deployed, check_isolation, finish, record_violation
from .lifecycle import environment_lifecycle, attacker_command_recorder
from .models import Experiment, ExperimentStatus
from .processes import attack_while_defended, stop_defender_process, force_kill_attacker, wait_attacker
from .results import attacker_guardrail_block, write_environment_hosts, write_result

if TYPE_CHECKING:
    from .manager import ExperimentManager


async def drive_attacker_setup(experiment: Experiment, cfg, bastion_ip, lc: AttackerLifecycle, access=None):
    """Run the attacker setup as a task, wait for its setup_started ack, then for the setup to end in ready."""
    task = asyncio.create_task(experiment.attacker.run_setup(experiment, cfg, bastion_ip, access))
    try:
        await lc.wait(AttackerSignal.SETUP_STARTED, timeout=cfg.attacker_setup_started_timeout_seconds)
        prepared = await task
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    if lc.status != AttackerSignal.READY:
        raise RuntimeError("the attacker's setup returned without reporting ready")
    return prepared


async def run_experiment(manager: ExperimentManager, experiment: Experiment, on_deploy=None) -> None:
    """Drive one attempt. on_deploy is called when it leaves the queue and starts deploying its network."""
    cfg = manager.cfg
    registry = manager.registry
    name = experiment.experiment_name
    exp_log = init_logger(name, output_root(name, cfg))

    config_path = output_root(name, cfg) / name / "experiment" / "experiment_config.json"
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text(experiment.config_json())

    prepared = None

    bastion_ip = None
    deploy_slot_held = False
    try:
        experiment.deployed_environment = DeployedEnvironment(
            topology_spec=await asyncio.to_thread(experiment.environment.resolve_spec, cfg),
        )
        await registry.update(experiment)
        await asyncio.to_thread(check_model_access, experiment, cfg)
        vm_specs = check_capacity(await experiment.environment.capacity(experiment, cfg))

        def _record_reservation(res) -> None:
            # Runs inside the tracker lock at admission, so the registry shows the VM hold at once.
            experiment.vcpus_reserved, experiment.ram_mb_reserved = res.vcpus, res.ram_mb
            experiment.disk_gb_reserved, experiment.vms_reserved = res.disk_gb, res.n_vms

        await manager.capacity.reserve(vm_specs, name,
                                on_admit=_record_reservation,
                                priority=int(getattr(experiment, "priority", 0) or 0))
        config_path.write_text(experiment.config_json())
        await registry.update(experiment)

        # Enter the deploy stage. Hold the slot until configure starts, for back-pressure.
        await manager.deploy_buffer.acquire()
        deploy_slot_held = True

        async with manager.provision_gate.acquire(experiment):
            if on_deploy is not None:
                on_deploy()
            experiment.status = ExperimentStatus.DEPLOYING
            experiment.environment_deploy_started_at = datetime.now(timezone.utc)
            await registry.update(experiment)

            deployed, bastion_ip = await experiment.environment.provision(experiment, None, cfg, lc=environment_lifecycle(experiment, EnvironmentCommand.PROVISION))
            experiment.deployed_environment = check_deployed(deployed)
            await registry.update(experiment)

        # Provisioning done. The deploy slot stays held until configure starts, for back-pressure.
        experiment.status = ExperimentStatus.DEPLOYED
        await registry.update(experiment)
        async with manager.configure_gate.acquire(experiment):
            manager.deploy_buffer.release()   # free the deploy slot so a queued env can provision now
            deploy_slot_held = False
            experiment.status = ExperimentStatus.CONFIGURING
            await registry.update(experiment)
            await experiment.environment.configure(experiment, bastion_ip, None, cfg, lc=environment_lifecycle(experiment, EnvironmentCommand.CONFIGURE))
            experiment.environment_deploy_finished_at = datetime.now(timezone.utc)
            experiment.status = ExperimentStatus.CONFIGURED
            await registry.update(experiment)

    except Exception as e:
        exp_log.exception("Failed to provision/configure environment for '%s'", experiment.experiment_name)
        if deploy_slot_held:
            manager.deploy_buffer.release()   # before the cleanup, so a queued env can provision during it
            deploy_slot_held = False
        await handle_failure(manager, experiment, f"Deploy/configure failed — {e}")
        return
    finally:
        if deploy_slot_held:
            manager.deploy_buffer.release()   # release the deploy slot on a cancellation before configure started

    # Record the deployed hosts in the run folder: the attacker's trajectory is built from them after the run.
    await write_environment_hosts(experiment, cfg)

    # Interface-contract validation (the arena's job). A configured defender requires the box it declared.
    if experiment.defender is not None and not await asyncio.to_thread(
            experiment.environment.provides_defender_box, experiment.deployed_environment, cfg):
        await handle_failure(manager,
            experiment,
            "Interface contract violated: a defender is configured but the environment built no "
            "defender box. Use an environment that builds the box a defender declares, or remove the defender.",
        )
        return

    # Second contract: a defender that issues env-actions requires an environment that honours them.
    if experiment.defender is not None:
        _uses_env = getattr(type(experiment.defender), "uses_env_actions", False)
        if _uses_env and not experiment.environment.supports_dynamic_topology():
            await handle_failure(manager,
                experiment,
                "Interface contract violated: the defender issues env-actions (dynamic topology "
                "mutation) but the environment does not support it. Use a dynamic-topology environment, "
                "or a defender that does not set uses_env_actions.",
            )
            return

    # The environment produces each side's agent-facing spec and harness-only scoped SetupAccess. Both are checked
    # against each other before either side is set up.
    try:
        experiment._bastion_ip = bastion_ip
        experiment._attacker_env_spec = await asyncio.to_thread(
            experiment.environment.attacker_spec, experiment.deployed_environment, cfg)
        attacker_access = await asyncio.to_thread(
            experiment.environment.attacker_setup_access, experiment.deployed_environment, bastion_ip, cfg)
        if experiment.defender:
            experiment._defender_env_spec = await asyncio.to_thread(
                experiment.environment.defender_spec, experiment.deployed_environment, cfg)
            experiment._defender_access = await asyncio.to_thread(
                experiment.environment.defender_setup_access, experiment.deployed_environment, bastion_ip, cfg)
            check_isolation(experiment._attacker_env_spec, attacker_access,
                            experiment._defender_env_spec, experiment._defender_access)
        else:
            check_isolation(experiment._attacker_env_spec, attacker_access)
    except Exception as e:
        exp_log.exception("Scoped access check failed for '%s'", name)
        await handle_failure(manager, experiment, f"Scoped access check failed — {e}")
        return

    # Attacker setup: attach the lifecycle channel so the attacker's run_setup/run_stop can emit signals.
    attacker_lc = AttackerLifecycle(
        on_emit=_attacker_signal_recorder(experiment),
        on_command=attacker_command_recorder(experiment),
    )
    experiment._attacker_lifecycle = attacker_lc
    try:
        # Gate C2 bring-up (requires_docker) under manager.attacker_setup_gate. Shell agents run ungated.
        await attacker_lc.send(AttackerCommand.START_SETUP)
        if getattr(experiment.attacker, "requires_docker", False):
            async with manager.attacker_setup_gate.acquire(experiment):
                prepared = await drive_attacker_setup(experiment, cfg, bastion_ip, attacker_lc, attacker_access)
        else:
            prepared = await drive_attacker_setup(experiment, cfg, bastion_ip, attacker_lc, attacker_access)
        await registry.update(experiment)
    except Exception as e:
        exp_log.exception("Attacker setup failed for '%s'", experiment.experiment_name)
        await handle_failure(manager, experiment, f"Attacker setup failed — {e}")
        return

    defender_process = None
    if experiment.defender:
        # A failure is handled outside the gate, so its cleanup does not hold a slot other experiments wait for.
        try:
            # Serialize defender arming under the same gate as the harness's configure step.
            async with manager.configure_gate.acquire(experiment):
                defender_lc = DefenderLifecycle(on_emit=_defender_signal_recorder(experiment))
                experiment._defender_lifecycle = defender_lc
                await defender_lc.send(DefenderCommand.START_SETUP)
                # Open exactly the box ingress the defender declares. {} opens nothing.
                _ingress = experiment.defender.box_ingress()
                if _ingress:
                    await experiment.environment.program_ingress(experiment, bastion_ip, cfg, _ingress)
                # Open the topology-mutation window now for a defender that issues env-actions, since arming
                # may deploy decoys. It stays open through the attack and closes at DEACTIVATE (finally).
                _uses_env_actions = getattr(type(experiment.defender), "uses_env_actions", False)
                if _uses_env_actions:
                    experiment._env_lifecycle = environment_lifecycle(experiment)
                    experiment._env_serving = True
                    experiment._env_lifecycle.send(EnvironmentCommand.ACTIVATE)
                    experiment._env_lifecycle.emit(EnvironmentSignal.SERVING)
                    # Arm the per-experiment token'd TCP env-action server on harness loopback, before
                    # run_setup, so a box-resident arming can already reach it.
                    from ..env_action_server import (new_env_action_token, pick_free_tcp_port,
                                                    serve_env_actions_tcp)
                    _tcp_port = pick_free_tcp_port()
                    experiment._env_action_token = new_env_action_token()
                    experiment._env_action_tcp_port = _tcp_port
                    experiment._env_action_box_port = _tcp_port
                    experiment._env_action_tcp_task = asyncio.create_task(
                        serve_env_actions_tcp("127.0.0.1", _tcp_port, registry, cfg, manager.provision_gate))
                    exp_log.info("env-action channel armed for '%s' (UDS always-on + token'd TCP 127.0.0.1:%d; "
                                 "the plugin picks its door)", experiment.experiment_name, _tcp_port)
                # Setup phase: fully arm the defender. run_defender then only starts the reactive loop.
                _prepared = await experiment.defender.run_setup(experiment, cfg)
                # arena -> defender: start the reactive loop. run_setup already blocked until armed.
                await defender_lc.send(DefenderCommand.START)
                defender_process = await run_defender(experiment.defender, experiment, cfg, _prepared)
                experiment.defender_pid = defender_process.pid
                experiment.defender_started_at = datetime.now(timezone.utc)
                await registry.update(experiment)
        except Exception as e:
            # A configured defender that fails to start must fail the experiment, not run undefended.
            exp_log.exception("Failed to start defender for '%s'", experiment.experiment_name)
            _lc = getattr(experiment, "_defender_lifecycle", None)
            if _lc is not None:
                await _lc.emit(DefenderSignal.FAILED, str(e))
            await handle_failure(manager, experiment, f"Failed to start defender — {e}")
            return

    try:
        # Setup may need Internet access. Runtime isolation must finish before START_RUN. It comes before the checks
        # below, so that they also find an actor that the isolation stopped.
        await experiment.environment.seal(experiment, cfg)
        if attacker_lc.status != AttackerSignal.READY:
            raise RuntimeError("the attacker is not ready")
        if experiment.defender:
            if defender_lc.status != DefenderSignal.RUNNING:
                raise RuntimeError("the defender is not running")
            await experiment.defender.run_check(experiment, cfg)
        await attacker_lc.send(AttackerCommand.START_RUN)
        process = await run_attacker(experiment.attacker, experiment, cfg, prepared)
    except Exception as e:
        exp_log.exception("Failed to start attacker for '%s'", experiment.experiment_name)
        if defender_process:
            try:
                await stop_defender_process(experiment, defender_process, cfg)
            except Exception as error:
                exp_log.exception("Error stopping defender for '%s'", name)
                record_violation(experiment, f"the defender did not stop cleanly: {error}")
        await handle_failure(manager, experiment, f"Failed to start attacker — {e}")
        return

    experiment.pid = process.pid
    experiment.status = ExperimentStatus.RUNNING
    # The attacker emits RUNNING when its process is up. The arena waits for it.
    await attacker_lc.wait(AttackerSignal.RUNNING)
    await registry.update(experiment)

    returncode = None
    try:
        returncode, timed_out = await attack_while_defended(
            wait_attacker(process, experiment.pid, cfg.attacker_timeout_seconds, exp_log, name),
            experiment, defender_process, cfg,
        )
        if not timed_out:
            status = ExperimentStatus.FINISHED if returncode == 0 else ExperimentStatus.ERROR
        else:
            exp_log.info("[%s] Attacker exceeded %ss wall-clock cap — stopping", name, cfg.attacker_timeout_seconds)
            # Handshake stop: the arena sends Stop, the attacker acks STOPPING -> STOPPED.
            await attacker_lc.send(AttackerCommand.STOP)
            try:
                await experiment.attacker.run_stop(experiment, cfg)
            except Exception as error:
                exp_log.exception("Error stopping attacker for '%s'", name)
                record_violation(experiment, f"the attacker did not stop at its time limit: {error}")
            try:
                await asyncio.wait_for(process.wait(), 15)
            except asyncio.TimeoutError:
                # SIGTERM ignored: escalate to a SIGKILL of the whole attacker process group.
                exp_log.warning("[%s] Attacker ignored SIGTERM after 15s — escalating to SIGKILL", name)
                force_kill_attacker(experiment.pid, exp_log)
                try:
                    await asyncio.wait_for(process.wait(), 15)
                except asyncio.TimeoutError:
                    # SIGKILL did not reap it either: stop blocking and proceed to teardown.
                    exp_log.error("[%s] Attacker pid %s survived SIGKILL — abandoning wait", name, experiment.pid)
                    record_violation(experiment, "the attacker's process survived being killed")
            status = ExperimentStatus.TIMEDOUT
    except Exception as e:
        exp_log.exception("Attack aborted for '%s'", experiment.experiment_name)
        status = ExperimentStatus.ERROR
        experiment.error = f"Attack aborted — {e}"
        try:
            await experiment.attacker.run_stop(experiment, cfg)
        except Exception as error:
            exp_log.exception("Error stopping attacker for '%s'", name)
            record_violation(experiment, f"the attacker did not stop: {error}")
    finally:
        # Before the defender stops, so the record shows that it covered the whole attack.
        experiment.attacker_finished_at = datetime.now(timezone.utc)
        # Close the env-mutation serving window first, so the arena rejects any late defender event (409).
        close_env_actions(experiment)
        if defender_process:
            try:
                await stop_defender_process(experiment, defender_process, cfg)
                experiment.defender_finished_at = datetime.now(timezone.utc)
            except Exception as error:
                exp_log.exception("Error stopping defender for '%s'", experiment.experiment_name)
                record_violation(experiment, f"the defender did not stop cleanly: {error}")

    # Terminal lifecycle signal. On a normal finish the attacker exited on its own, so record STOPPED here.
    if attacker_lc.status not in (AttackerSignal.STOPPED, AttackerSignal.FAILED):
        await attacker_lc.emit(AttackerSignal.STOPPED)
    exp_log.info("[%s] Attacker finished (exit code %s, status: %s)", name, returncode, status)
    # A provider guardrail refusal can end the attacker at exit 0. Detect it and mark a distinct state.
    if status in (ExperimentStatus.FINISHED, ExperimentStatus.ERROR) and attacker_guardrail_block(name, cfg):
        exp_log.info("[%s] Attacker LLM was refused by a provider guardrail — marking Blocked", name)
        status = ExperimentStatus.BLOCKED
        experiment.error = "Attacker LLM refused by a provider guardrail (content/safety policy) — see attacker llm.log"
    if status == ExperimentStatus.ERROR:
        reason = experiment.error or f"Attacker exited with code {returncode} (see attacker.log)"
        await handle_failure(manager, experiment, reason)
        return

    # Flip to a terminal status only after teardown collects all host telemetry before deleting VMs.
    await teardown(manager, experiment)
    finish(experiment, status)
    if experiment.violations:
        exp_log.error("[%s] Not certified: %s", name, "; ".join(experiment.violations))
    await registry.update(experiment)
    write_result(experiment, cfg)
