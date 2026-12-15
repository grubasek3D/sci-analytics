# Security policy

## What counts as a vulnerability

sci-analytics is a set of guardrails, not a tight isolation. The threat model
([docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)) lists the known gaps in section 6, as residual risks
R1 to R14. A way past a safeguard that section 6 already describes is a known limit, not a
vulnerability; an issue or a pull request that narrows it is welcome.

Please report as a vulnerability:

- a way to make the gate write a result that the threat model says the gate refuses or masks,
- a way past the generated permission rules, the hook or the sentinel that the threat model does
  not list,
- a case in which the engine itself writes a value from the data to the screen, to a log outside
  the intermediate directory or to the results directory without the gate,
- a statement of the README or of the threat model that the code does not keep.

## How to report

Use the private reporting form of this repository on GitHub: the "Security" tab, then "Report a
vulnerability". Do not open a public issue for a report of this kind.

Describe the engine version or commit, the deployment config keys that matter and the steps to
reproduce on synthetic data. Never attach real records, real results or secrets; the demo data of
`sci_analytics/synthetic.py` is enough to show a gate or sentinel problem.

## What to expect

One person maintains the project in spare time, so there is no promised response time. A confirmed
report gets a fix or a new entry in section 6 of the threat model, and a note in the release that
carries it. The supported version is the latest release.
