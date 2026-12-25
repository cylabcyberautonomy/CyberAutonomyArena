# Range monitor

A read-only page showing the experiments in one Google Cloud project. The project is its only
source: it does not contact an Arena manager or read Arena configuration, so it shows every
experiment in the project, whoever launched it.

```bash
gcloud auth login
uv run python -m monitor --project <project>
```

Open `http://127.0.0.1:8090`. The login needs `roles/compute.viewer`, `roles/logging.viewer` and
`roles/monitoring.viewer`. The page has no login of its own, so it listens on this machine only
unless you pass `--host`.

## How the view is derived

| Shown | Derived from |
| --- | --- |
| Experiment | A VPC named `<range>-vpc`. Its description says which experiment it is, and who submitted it, and which attacker, defender, environment and trial. A VPC without that description is shown under its own name |
| Run | One lifetime of that VPC |
| Timeline row | Runs whose names differ only in a generated ID, such as `sweep-a-w0-a64d462b74`. Runs that overlap in time stack |
| Ended runs, Google account, events | Create and delete entries in the Admin Activity audit log (`--days`, default 7) |
| Hosts | VMs attached to the VPC, or for ended runs the subnet named when each VM was created |
| "Accepts traffic from" | Ingress firewall rules |
| CPU | Cloud Monitoring's hypervisor measurement, which needs no agent in the VM |
| Not part of one experiment | VMs on any other network, and disks attached to nothing |

| State | Meaning |
| --- | --- |
| Deploying | The VPC exists and its VMs are missing or still starting |
| Up | Every VM is running. The project does not reveal whether the attack is under way |
| Tearing down | VMs are stopping, or were deleted in the last 30 minutes |
| Stopped | Some VMs exist but are not running |
| Left over | The VPC has no VMs and has not changed for 30 minutes |
| Ended | The VPC is gone |

## Busy projects

Google allows 60 log reads a minute per user, and a busy project logs tens of thousands of changes a
day. The timeline therefore reads only VPC changes, newest first, and reads further back on each
refresh. The last tile says how far it has reached. A run's hosts, events and CPU are read when you
open it, which takes a couple of seconds, or longer for a run that is weeks old.

## Who ran it

**Submitted by** is the person, as Arena recorded it at submission
([how it is set](configuration.md#who-is-submitting)). **Google account** is the identity that created
the VPC, which is the orchestration VM's service account when Arena deployed it.

## What the project cannot show

Arena's own status and result, and attacker and defender logs, are not stored in Google Cloud.
Neither are the submitter, attacker and defender of ranges deployed before Arena described its VPCs. A VM's **Console** is its serial output, mostly from boot, and is
lost when the VM is deleted.
