# Use the dashboard

The dashboard gives you a live view of registered runs, a form for constructing experiment specifications, and access to files produced by a run. Start it alongside the Arena Manager as shown in [Submit and monitor a run](first-run.md).

## Is my run progressing?

Open the **Experiments** view and find the run by name. Its status identifies the current lifecycle stage. Open the run's files to inspect `experiment/experiment.log` when a status stalls or an error appears. The dashboard reads the Arena's registry and its configured output directory; a missing file may mean collection has not occurred, the plugin did not emit it, or the dashboard is pointed at another output location.

## What exactly will the Submit form run?

The form selects environment files from the configured MHBench checkout and constructs attacker and defender options from plugin UI schemas. Confirm the selected attacker, defender or **no defender**, environment, number of repeats, and generated experiment count before submission. With multiple selections, the dashboard submits their combinations; it does not combine several attackers into one run.

Use a diagnostic defender such as `canary` when checking the defender connection. Use a real defender when studying its behavior; a successful canary run does not measure detection or response quality.

## What happened after the run?

Open the run's output files. Read the Manager log and runtime record first, then the attacker, defender, and environment evidence. [Interpret the evidence](results.md) before calling an attack successful or a defense effective.

The dashboard is a browser view and submission client for the Manager. The Manager's `GET /experiments/{name}` endpoint remains useful for scripts and for verifying what the dashboard displays.

<!-- Sources: Nov 2026 repository snapshot, dashboard/server.py, dashboard/static/app.js, README.md. Verify UI labels against current deployed dashboard. -->
