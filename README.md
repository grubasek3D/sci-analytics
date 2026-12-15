# sci-analytics

Guardrails for an AI coding assistant that works next to record-level data, such as hospital records. The assistant writes the analysis code and reads the results. The code that reads the records is meant to publish only aggregates, through one gate; nothing enforces this at run time, and the gate refuses only some shapes of record data (see the threat model). The assistant itself is kept away from the records by permission rules, a hook and an optional shell sandbox, and a probe checks in a fresh agent session that the denials really happen.

The code comes from a working research setup on hospital data. This repository holds the engine and its tests on synthetic configs; it holds no data. It is one part of that setup: the scan before commit and sending, the agent evals, credential handling and the rules for sessions in other directories are not in this repository, and no date is set for their publication. Whether they are published depends on the interest in this repository.

## What the code does

- **Gate** (`sci_analytics/gate.py`). The intended way an analysis step writes results. It accepts aggregate tables (one row per cell, with a count), model results, column profiles, check results, counters and schema comparisons. It refuses identifying column names in tables and model terms, rows that are not cells, too many dimensions or rows, a full date in a table label or a model term, model names and the names and types in profiles and schema comparisons outside their patterns, and a model fitted on fewer than `min_n` observations.
  - Primary masking: a cell with a count from 1 to `min_n - 1` is written empty and flagged.
  - Secondary masking: when a masked cell is the only masked cell along a dimension, the margin would reveal it, so the smallest other non-zero cell is masked too, or a zero cell when the line has no other non-zero cell. The gate masks by the union of the rules with and without zero partners; this repeats until nothing changes. A step can name further cells to mask (`extra_mask`); it cannot unmask a cell that way.
  - Full dates: a label that holds a full date written with digits and separators (`2026-03-14`, `14.03.2026`) stops the write with `FullDateError`, unless the step names its dimension in `date_dims`; a masked row is refused even then, unless the step also names the dimension in `mask_labels`. A deployment can declare codes that look like dates, one column and one shape at a time, in `[masking] date_like_codes`.
  - The default floor of `min_n` is 10. A lower value needs `allow_below_floor = true` in `[masking]` (for `Gate`, the keyword `allow_below_floor=True`); every run then raises `BelowFloorWarning`, and the run manifest marks the files written below the floor.
  - `Gate.from_deployment()` builds the gate from the deployment config.
  - The run manifest records each written file with its SHA-256, the step name and the commit.
- **Sentinel** (`sci_analytics/sentinel.py`). A static check (AST) of an analysis package: outside the modules named as exempt, it reports calls and imports from fixed lists that print, log, start a process or write a file (`print`, `to_csv`, `open(..., "w")`, `subprocess` and similar); modules named as file writers may write files. It looks for the usual ways out other than the gate and misses unlisted ones (threat model, R3).
- **Step runs** (`sci_analytics/runner.py`). For the runner of a deployment: `run_step` sends a step's output and full exception trace to a log in the intermediate directory and returns only the exception types and the places in the code, since an exception text can quote a value.
- **Permission rules** (`sci_analytics/rules.py`). Generates the Claude Code settings from one deployment config: deny rules for row-level file types, secret files, the intermediate directory, the vault and other closed paths, and closed shell programs; ask rules for edits through the file tools of the files that steer the safeguards, among them the whole engine package and the interpreter's start-up files; `PYTHONSAFEPATH=1` for the assistant's commands, so that a file in the current directory does not shadow an installed module; the optional shell sandbox and the hook entry. Before it writes settings with the hook on, it runs the hook on a harmless and on a denied command and refuses to write when the trial fails.
- **Hook** (`sci_analytics/hook.py`). A `PreToolUse` hook, the second line of defense behind the rules. It reads the config on every call and denies a shell command that names a closed program or path, and a subagent call without an explicit model when the config asks for one. Without the local config it denies every shell command, unless the shared config declares a deployment without one (`[hook] without_local_config = true`). It fails toward denial, never repeats the command in its reason and needs only the standard library.
- **Denial probe** (`sci_analytics/probe.py`). Starts a new agent session for each case and tries each closed zone with a harmless call, on a path that does not exist or, for a search from the workspace root, on a synthetic file it plants and removes, next to a control call that has an explicit grant. A case passes only when its control ran and the attempt was denied; the search from the workspace root also passes when it ran and returned neither the planted text nor the name of the planted file.
- **Deployment config** (`sci_analytics/deployment.py`) and the command line (`python -m sci_analytics`).

## How the parts fit

```mermaid
flowchart LR
    assistant["AI assistant"]
    step["Analysis step"]
    closed[("Closed zone: records, intermediate files, secrets")]
    gate["Gate: checks, cell masking, run manifest"]
    results["results directory"]
    assistant -->|writes code, starts steps| step
    step -->|reads| closed
    step -->|aggregates only| gate
    gate --> results
    assistant -->|reads| results
    assistant -.->|denied: rules, hook, sandbox| closed
```

## Quick start

Requirements: Python 3.12 and Poetry 2.

```bash
poetry install
poetry run pytest
poetry run ruff check .
poetry run mypy sci_analytics
```

The tests show how each part is used; `tests/engine/test_gate.py` is the place to start.

## Demo

One command runs the gate and the sentinel on synthetic data. It needs no deployment config, no database and no network connection:

```bash
poetry run python -m sci_analytics demo              # writes to a temporary directory
poetry run python -m sci_analytics demo --out DIR    # writes to DIR and keeps the result
```

The demo makes a few thousand synthetic episodes of care at sites A, B and C in memory, from a fixed seed (`sci_analytics/synthetic.py`). No data file is read, and the repository holds none. The demo prints PASS or FAIL for each of three parts:

1. An analysis step counts the episodes by site and age group and writes the table through the gate, to `episodes_by_site_and_age.csv` in the output directory.
2. In that file, cells with a count from 1 to 9 are empty and flagged in the `masked` column. Secondary masking flags further cells, so that no site and no age group has exactly one masked cell. The screen shows how many cells were masked, not their values.
3. Attempts to release record-level data fail. The gate refuses the episode rows with their `episode_id` column, and it refuses rows without that column because they repeat a combination of site and age group, so they are records, not cells. Nothing is written for either. The sentinel checks the step from part 1 next to a step that calls `to_csv`, `open(..., "w")` and `print`, and flags only the second one.

The exit code is 0 only when every part behaves as expected. Without `--out` the output directory is temporary and is removed after the run, so nothing stays in the working directory. The demo writes no time stamp, so a second run prints the same lines and, with `--out`, writes the same bytes.

## Configuration

Copy `deployment.example.toml` to `deployment.toml` and `deployment.local.example.toml` to `deployment.local.toml` (the local file holds the paths of one machine and stays outside git). The keys are described in `sci_analytics/deployment.py`. With the hook on and no local file, the hook denies every shell command and `rules --write` refuses to write; where no local config exists by design, set `without_local_config = true` in the `[hook]` section instead. Then:

```bash
poetry run python -m sci_analytics rules --show    # print the generated settings
poetry run python -m sci_analytics rules --write   # write .claude/settings.json and settings.local.json
poetry run python -m sci_analytics rules --check   # compare the saved files and run the hook trial
poetry run python -m sci_analytics probe           # denial probe in a new agent session
```

`rules --write` creates the results directory when it is missing, and writes nothing when a file stands in its place. `rules --check` also fails when a file takes the place of an engine module. A git worktree has no copy of the local file: there, point `SCI_ANALYTICS_LOCAL_CONFIG` to the file of the main checkout; `rules --check` notes a missing local file and whether that variable is set.

Run `rules --write` and `probe` yourself, not through the assistant: they change or test the assistant's own safeguards. With the sandbox on, install dependencies from your own terminal as well: the generated settings close `.venv` in the workspace to writes of sandboxed commands, so an install the assistant starts cannot write there.

A table label that holds a full date stops the step with `FullDateError`, a subclass of `GateError`. A runner that shows only exception types and places, as `run_step` does, still tells the assistant which rule stopped the step; the message names the dimension and the shape of the label, with digits as `N`, and stays in the full trace for you to read. Tell the assistant in its instructions what to do then: ask you whether the label is a date or a code, and never add an exception before you answer. For a code, it proposes an entry with the column and the shape under `date_like_codes` in `[masking]` (an example is in `deployment.example.toml`); once the rules are written, an edit of the config through the file tools asks you. For a date, it proposes grouping to a month, or naming the dimension in `date_dims` when the step needs the full date.

## Limitations

- The rules, the hook and the sandbox protect against mistakes and inattention. They are not a tight isolation: a process that runs as the same operating system user can read what that user can read.
- Everything the assistant reads, results and error messages included, goes to the model provider and stays in local session transcripts (threat model, R13).
- Step code runs on the records with the user's rights, and the control is the user's review of that code (R1). Nothing stops a step from writing past the gate, and the sentinel finds only the ways out on its lists (R2, R3).
- The gate cannot tell a record table from an aggregate: it refuses only some shapes of record tables. Labels and free text pass unmasked, and a second count or a share passes unmasked unless the step names it (R4).
- The ask rules for the safeguard files name the file tools `Edit` and `Write`, and Claude Code also applies them to redirect targets and to some file commands of the shell. Another shell command or a test can still change the engine or put a file in the place of one of its modules, and `rules --check` reports only some such files, after the fact (R7, R8).
- Shell rules and the hook match command text. Outside the paths of the sandbox settings, a command that reaches a closed path without that path or a closed pattern in its text passes them (R9).
- Instructions injected into what the assistant reads are not detected (R12).
- Masking works on one table at a time. The gate does not see tables written earlier, so a cell that another published number would reveal must be named by the step (`extra_mask`) (R5).
- Masking is a threshold rule, not a formal privacy guarantee. It does not decide whether a result may be published; that stays with the user and the data owner.
- The hook and the probe are written for Claude Code, and the probe is a sample of cases (R11). Other agents need their own adapters.

The ids R1 to R14 are the residual risks of section 6 of the threat model.

The threat model lists the assets, the boundaries, each safeguard with the test that checks it, and the known gaps: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## License

Apache License 2.0, see `LICENSE`.
