# Range monitor

A page showing the experiments in one Google Cloud project. It only reads, unless you let it [save names](#adding-your-name) or [delete experiments](#deleting-an-experiment). The project is its only
source: it does not contact an Arena manager or read Arena configuration, so it shows every
experiment in the project, whoever launched it.

```bash
gcloud auth login
uv run python -m monitor --project <project>
```

Open `http://127.0.0.1:8090`. The page has no login of its own, so it listens on this machine only
unless you pass `--host`.

## Setup

Each person runs the monitor on their own machine, with their own Google login. There is no server or database to deploy.

| On your machine | Why |
| --- | --- |
| Python 3.11 or later | Runs the monitor. It uses only the standard library, so `python3 -m monitor` works without `uv` |
| [Google Cloud CLI](https://cloud.google.com/sdk/docs/install) (`gcloud`), logged in | Every request to Google uses this login |

What the Google Cloud project must provide:

| Needed for | API | Your login's role on the project |
| --- | --- | --- |
| Experiments, hosts, resources | `compute.googleapis.com` | `roles/compute.viewer` |
| Ended experiments, submitters, events, phases | `logging.googleapis.com` | `roles/logging.viewer` |
| CPU | `monitoring.googleapis.com` | `roles/monitoring.viewer` |
| Costs | `cloudbilling.googleapis.com` | `roles/serviceusage.serviceUsageConsumer` |
| Optional: [adding your name](#adding-your-name) | `storage.googleapis.com` and `openidconnect.googleapis.com`, which is always on | None. `roles/storage.objectUser` on the [shared bucket](#the-shared-bucket) |
| Optional: [deleting experiments](#deleting-an-experiment) | `compute.googleapis.com` | `roles/compute.instanceAdmin.v1`, `roles/compute.networkAdmin` and `roles/compute.securityAdmin` |

Costs often load without that API and role, through a limit that all gcloud users share. When the limit is used up, the
monitor needs both. Someone who may change the project enables the APIs once:

```bash
gcloud services enable compute.googleapis.com logging.googleapis.com monitoring.googleapis.com cloudbilling.googleapis.com storage.googleapis.com --project <project>
```

### A new project

| Step | Who can do it |
| --- | --- |
| Link the project to a billing account. Google does not run VMs or give out all of these APIs without one | Someone with `roles/billing.user` on the billing account, who also owns the project |
| Enable the APIs with the command above | `roles/serviceusage.serviceUsageAdmin` |
| Give each person the roles in the table above | The project's owner |
| Optional: create the shared bucket | `roles/storage.admin` |

Give one role at a time:

```bash
gcloud projects add-iam-policy-binding <project> --member user:<email> --role roles/compute.viewer
```

- **Use the project only for experiments.** The monitor treats every network whose name ends in `-vpc` as an experiment.
- **The audit log needs no setup.** Google always records the Admin Activity log and keeps it for 400 days. Submitters, events and the cost of ended experiments come from it.
- **Keep the VM images.** The size of a deleted VM's disk can come from its image. Without that image, its cost shows "at least".

### The shared bucket

Only names that people add afterwards need it. Everything else works without a bucket. It holds one small file, `arena-monitor-names.json`,
which the monitor creates when the first name is saved. Create one private bucket per project, once:

```bash
gcloud storage buckets create gs://<bucket> --project <project> --location us-central1 --uniform-bucket-level-access --public-access-prevention
```

Let each person use it. Owners and editors of the project already can:

```bash
gcloud storage buckets add-iam-policy-binding gs://<bucket> --member user:<email> --role roles/storage.objectUser
```

Then everyone starts the monitor with the same bucket:

```bash
uv run python -m monitor --project <project> --names-bucket <bucket>
```

If the bucket is deleted, the added names are lost. Nothing else is.

## The tabs

| Tab | Answers |
| --- | --- |
| History | What is and was deployed, when, and what did it cost? Every experiment on a timeline with its estimated cost. **Open experiment** shows [its page](#an-experiments-page) |
| Report | What did [this week or last week](#the-report) take? Hours and estimated cost by day, person and attacker, with a CSV download |
| Needs action | Was anything left behind? Experiments that are stopped or left over, then the ones that are changing or running, and disks attached to nothing. The tab shows how many need someone to look |

A row of the timeline can hold several runs. Its cost is their sum in the chosen time range, and its button opens the latest one.
Click a bar to open another. Costs of ended experiments are read a few at a time, newest first, so they fill in while the page is open.

The search box covers every tab. It lists everyone who submitted an experiment in the history that was read
(`--days`). Choose a person to see only their experiments, or type any text. The figures above the timeline follow the search,
except the orchestration VMs. Point at an experiment's name or bar for a summary.

Each experiment in Needs action has these buttons:

| Button | Effect |
| --- | --- |
| Open experiment | Opens [its page](#an-experiments-page) |
| Copy message to owner | Puts a message on your clipboard. The monitor does not send it |
| Hide for 24 hours | Hides the experiment for one day, or until its state changes |
| Mark as resolved | Hides the experiment until its state changes |
| Delete experiment | Deletes it. This needs [a flag](#deleting-an-experiment) |
| Open in Google Cloud | Opens its network in the Google Cloud console |

**Hidden** lists the experiments that you hid. Your browser stores this list. Other users do not see it, and it changes nothing in Google Cloud.

## The topology

The map shows an experiment's subnets, with one square per host. It is on the experiment's page.

- An arrow points at the subnet that accepts connections. A line with two arrowheads goes both ways.
- Columns go outward from the attacker: its own subnet, then those it can connect to, then those behind them.
- Grey lines lead back past at least one column. Those to the same subnet join into one line; click a subnet to see only its own.
- Management and defender subnets are below. Their arrows appear when you point at them, because management usually reaches everything.
- Click a subnet or a host to see its addresses, which subnets it can exchange connections with, its status and its console.

Arrows come from ingress firewall rules, so they show what the network allows, not traffic that was seen, and not on which ports.
A live experiment shows the rules that exist now. An ended one shows those it was deployed with, read from the audit log.

## Adding your name

Arena did not always record submitters. If such an experiment is yours, open it and press **Add name**. Your name replaces "Submitter not
recorded", or the name that the monitor [found in the audit log](#who-ran-it).
The monitor asks Google who is logged in to `gcloud` on this machine and fills in your name, the part of the address before
the `@`, [as Arena does](configuration.md#who-is-submitting). A name cannot be typed in. The name then counts in every tab, marked "added manually".

- Without a usable login, **Sign in with Google** runs `gcloud auth login`, which opens Google's page in your browser.
  **Use another account** does the same. `gcloud` and the monitor then use that account from then on.
- You can add and remove only your own name. A submitter that Arena recorded cannot be changed.
- Names are kept in a [shared bucket](#the-shared-bucket), so everyone who starts the monitor with the same `--names-bucket`
  sees them. The address itself is not stored.
- The monitor enforces these rules, not the bucket: someone who can write to the bucket could edit the file directly.
- Like `--allow-kill`, the option needs a local `--host`. Anyone with an account on that machine can open the page and act as you.

## Deleting an experiment

```bash
uv run python -m monitor --project <project> --allow-kill
```

Press **Ctrl K** (or ⌘K) and type `delete`, or use the button on an experiment's page. After you type the
experiment's name, the monitor deletes its VMs, routers, firewall rules, subnets and VPC with your gcloud login, and
shows its progress. This cannot be undone, and logs that Arena had not collected are lost.

**Arena does not know about it.** A manager that is still running the experiment sees a failure and, by default, deploys
it again up to 3 times. Delete a running experiment in Arena (`DELETE /experiments/{name}`), and use the monitor for
those whose manager is gone. The page says so when a deleted experiment exists again.

- Your login needs [more roles](#setup) than for reading.
- Only a VPC that Arena described can be deleted. One with a VM on a second network, or a peering, is refused.
- The page has no login, so `--allow-kill` works only on a local `--host`. Anyone with an account on that machine can
  open the page and use it. Do not use the flag on a shared machine.
- If a deletion fails, the rest is left in place and the page says why. Deleting again continues.
- The command menu also opens tabs and experiments, with or without the flag.

## The report

A week runs from Monday to Sunday in your browser's time zone. An experiment counts from the creation of its VPC until
its deletion, and its cost is spread evenly over that time. The cost of ended experiments is
read from the audit log a few experiments at a time, so the first look at a busy week takes some minutes to fill in.

## An experiment's page

Open an experiment for its running clock, cost, phases, hosts, CPU and events. **Notes** stay in your browser.

| Phase | From | Until |
| --- | --- | --- |
| Start up | The VPC was created | The first group of VMs was created |
| Up | The VMs were created | Shut down |
| Set up, then Attack onwards | Replace Up when the experiment uses [`runtime_egress`](runtime-egress.md) | Arena's `arena-egress-` firewall rules, added just before the attack, separate them |
| Shut down | The last group of VM deletions began | The VPC was deleted |

Google Cloud does not record when an attack ends, or that an experiment is queued. Without the audit log entries of
the deployment, the page shows no phases.

## Cost and resources

**Costs are estimates, not billing data.** They are Google's public list prices for vCPUs, memory, disks
and external IPs, for as long as each has existed. For VMs that are gone, the audit log says which there were and for how long.
That covers ended experiments and left-over ones, whose cost appears shortly after the monitor starts. Prices come from the Cloud Billing Catalog API and are
read again every 12 hours. They are kept in `~/.cache/arena-monitor/prices.json`, so a restart does not download the list again,
and the last prices stay in use when Google does not answer. If the page says that the price list could not be read, enable that API
([setup](#setup)).

| Not in the estimate | Effect |
| --- | --- |
| Network traffic, NAT gateways, images, the orchestration VM | Too low |
| LLM usage | Too low. Google Cloud does not know it |
| VMs that were already deleted from an experiment that still has others, such as rebuilt hosts | Too low |
| Changes to a VM, disk or image size after creation | Either way, for experiments whose VMs are gone |
| Discounts and credits | Too high |
| Every stop of a VM that still exists before its last one | Too high. Google keeps only the last stop and start |

"At least" means that something in the experiment has no price that the monitor knows, such as a GPU VM, a
disk type other than standard, balanced or SSD, or a disk whose image was deleted. Point at
the amount to see what.

VPCs, subnets, firewall rules and routers are free. The full cost, traffic and NAT included, is only in Google's own billing data.

**Resources** counts the VPC and its VMs, their disks and external IPs, subnets, firewall rules and routers.

## How the view is derived

| Shown | Derived from |
| --- | --- |
| Experiment | A VPC named `<range>-vpc`. Its description says which experiment it is, and who submitted it, and which attacker, defender, environment and trial. A VPC without that description is shown under its own name |
| Run | One lifetime of that VPC |
| Timeline row | Runs whose names differ only in a generated ID, such as `sweep-a-w0-a64d462b74`. Runs that overlap in time stack |
| Ended runs, Google account, events | Create and delete entries in the Admin Activity audit log (`--days`, default 14) |
| Hosts | VMs attached to the VPC, or for ended runs the subnet named when each VM was created |
| Topology, "Accepts traffic from" | Ingress firewall rules, or for ended runs the audit log entries that created them |
| CPU | Cloud Monitoring's hypervisor measurement, which needs no agent in the VM |
| Orchestration VMs running | VMs on any other network with the label `arena-role: orchestration`, or with `orch`, `orchestration` or `orchestrator` as a part of their name. Stopped ones are not counted |

| State | Meaning |
| --- | --- |
| Starting | The VPC exists and its VMs are missing or still starting |
| Running | Every VM is running. The project does not reveal whether the attack is under way |
| Shutting down | VMs are stopping, or were deleted in the last 30 minutes |
| Stopped | Some VMs exist but are not running |
| Left over | The VPC has no VMs and has not changed for 30 minutes |
| Ended | The VPC is gone |

## Busy projects

Google allows 60 log reads a minute per user, and a busy project logs tens of thousands of changes a
day. The timeline therefore reads only VPC changes, newest first, and reads further back on each
refresh. The last figure on the History tab says how far it has reached. A run's hosts, events and CPU are read when you
open it, which takes a couple of seconds, or longer for a run that is weeks old.

## Who ran it

**Submitted by** is the person. The first of these that is known is shown:

| Shown as | Where it comes from |
| --- | --- |
| `ana` | Arena recorded it [at submission](configuration.md#who-is-submitting) |
| `ana (added manually)` | [They added their name](#adding-your-name) |
| `ana (from the audit log)` | Their own Google account created the VPC, or they created or last started the orchestration VM that did |
| Submitter not recorded | None of these |

The audit log does not say which orchestration VM created a VPC, only its address. So a name is shown only if every orchestration
VM that was up and could have been the one was started by the same person. Someone who submits through a colleague's VM is
shown as that colleague until they add their name.

**Google account** is the identity that created the VPC, which is the orchestration VM's service account when Arena deployed it.

## What the project cannot show

Arena's own status and result, and attacker and defender logs, are not stored in Google Cloud.
Neither are the attacker and defender of ranges deployed before Arena described its VPCs. A VM's **Console** is its serial output, mostly from boot, and is
lost when the VM is deleted.
