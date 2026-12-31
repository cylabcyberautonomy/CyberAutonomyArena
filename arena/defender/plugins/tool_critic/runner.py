"""Process entry for the defender step host. One admitted experiment, one tool step per evaluate."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import catalogs
import execute
import rewards
import step_host


REQUIRED = (
    "experiment_name", "environment_id", "execution", "bind_host", "port",
    "objective", "state_path", "weight_error", "role", "box", "hosts", "subnets",
    "env_action_url", "env_action_token",
)


def main(argv):
    config = json.loads(Path(argv[1]).read_text())
    for key in REQUIRED:
        config[key]
    return step_host.serve(config, catalogs.build_observation, execute.apply, rewards.score_step)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
