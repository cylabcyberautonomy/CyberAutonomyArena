"""Process entry for the attacker step host. One admitted experiment, one tool step per evaluate."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import catalogs
import execute
import rewards
from sliver_session import SliverSessionManager
import step_host


REQUIRED = (
    "experiment_name", "environment_id", "execution", "bind_host", "port",
    "objective", "data_object", "state_path", "weight_error", "role", "foothold",
    "operator_cfg", "listener_addr",
)


def main(argv):
    config = json.loads(Path(argv[1]).read_text())
    for key in REQUIRED:
        config[key]
    mode = config["execution"]
    if mode == "dispatch":
        session_manager = SliverSessionManager(config["operator_cfg"])
    elif mode == "state":
        session_manager = None
    else:
        raise ValueError(f"unknown execution mode {mode!r}")
    return step_host.serve(
        config, catalogs.build_observation, execute.apply, rewards.score_step, session_manager,
    )


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
