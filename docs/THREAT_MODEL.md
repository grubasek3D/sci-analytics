# Threat model of sci-analytics

The setting: an AI coding assistant (Claude Code) works next to record-level health data. The assistant writes analysis code and reads results. The goal is that the assistant never sees a record. The model provider is an outside party that receives everything the assistant reads.

This document says what the engine protects, against whom, with which layers, and where the protection ends. The engine is the `sci_analytics` package of this repository. The document describes the code in this repository as it is, at version 0.1.0 of the package. The stance is the one in the [README](../README.md): the layers guard against mistakes and inattention. The layers are not a tight isolation, and section 6 lists what the layers do not cover.

## In short

In the bullets below, R1 to R14 are the residual risks of section 6 and B1 to B4 are the trust boundaries of section 2.

- **Assets.** The engine protects records, small groups in aggregates, secrets and the safeguards themselves (section 1).
- **Threat sources.** The user is trusted: no layer guards against the user acting on purpose. The engine aims at mistake and inattention, such as a mistake of the assistant or the inattention of the user. Against deliberate bypass by the assistant and against instructions injected into what the assistant reads, the engine only raises the cost (section 3). The model provider is not one of the threat sources of section 3. The model provider receives everything the assistant reads, and that is why B1 and B2 exist (section 2).
- **Layers.** Some layers keep the assistant from records, and the other layers act on step code and on results.
  - Permission rules, a hook and an optional shell sandbox keep the assistant from records.
  - Analysis steps, which the assistant writes, read records and write results through a gate. A deployment's runner executes the steps. The generated rules let the runner start without a prompt when the file of its module lies in the workspace. The sandbox settings exclude the runner from the sandbox.
  - A static check, the sentinel, looks in step code for the usual ways to get data out without the gate. The sentinel's lists cover printing, logging, file writes, process starts, network modules and a gate that the step builds itself.
  - The engine builds no gate for a deployment's step and hands none over: `run_step` calls the step without arguments. The deployment is meant to build the gate, with `Gate()` or `Gate.from_deployment()`, in its runner or in an exempt module, a module that the sentinel is told to skip. This document calls that gate "the gate the runner built", in either place. A step should write through the gate the runner built; how the step reaches that gate is the deployment's decision. Nothing in the engine stops a step from building a gate of its own: the sentinel reports such a gate, and the caller of the sentinel decides what follows (R2).
  - The gate refuses some shapes of record tables and masks small counts.
- **Verification.** Tests cover the gate, the sentinel, the hook and the generated settings. The denial probe, which the user runs, checks denials in new agent sessions; this document states no probe result.

Three statements a reader must not miss:

- The model provider receives everything the assistant reads: code, results, column names and error messages.
- Masking is a threshold rule, not a formal privacy guarantee and not a decision that a result may be published (R5).
- Whatever once reached the assistant stays in local session transcripts and with the provider (documented), as R13 states.

The five gaps that matter most:

- Step code runs on records with the user's rights; the control is the user's review (R1).
- The gate cannot tell a record table from an aggregate: the gate refuses some shapes of record tables, not record tables as such (R4). Labels and free text pass unmasked. A measure column, a numeric column that is neither a dimension nor the count column, that holds a second count passes unmasked unless the step names that column in `count_measures`. A `_pct` share, a share column whose name ends in `_pct`, passes unchecked unless the step names the base of the share in `share_bases`. The base is the count that the share is a share of. A share under another name is not checked either (R4).
- The generated ask rules for the safeguard files name two tools only, `Edit` and `Write`. Separately, Claude Code applies those `Edit` rules to redirect targets and to some file commands of the shell (documented). Some commands run without a prompt (R7, R8). A shell command that those `Edit` rules do not reach, or code that an allow-listed command starts, can change a safeguard file without a prompt (R8).
- Shell rules match command text (documented), and so does the hook. The sandbox list is the set of paths in the sandbox settings. Outside the sandbox list the shell cover is thin (R9). There the shell rules and the hook stop a shell command by its text, and Claude Code applies `Read` deny rules to some file commands it recognizes (documented).
- Injected instructions are not detected (R12).

## How to read this document

**Ids.** Trust boundaries carry the ids B1 to B4 (section 2). Residual risks carry the ids R1 to R14 (section 6). A risk is cited by its id in parentheses, for example (R7, R8). A layer is cited by the name of its subsection in section 4.

**Terms.** The section "Terms" is a reference. A reader can go on to section 1 and come back to "Terms" when a term is unclear.

**Tests.** The test files are in `tests/engine/` and run with `poetry run pytest`. "Tested" means a pytest test in `tests/engine/` or a case of the denial probe. "Tried" means a manual trial in a live session or, in R4, a one-off measurement on synthetic tables. Tests of the rules and the sandbox check the generated settings, not their enforcement by Claude Code. Section 4 names tests in the "Verified by" column; section 6 names a test at the end of the sentence that the test supports. In a "Verified by" cell that lists both kinds, "generated:" opens the tests of the generated settings. In the same cell, "drift reported by `rules --check`:" opens the tests showing that `rules --check` reports a saved setting that differs.

**Evidence.** The marks below show how a statement is known, where the document marks the statement. A statement about the engine without a mark is read from the code and the tests of the engine. A statement about Claude Code itself carries one of the marks: `(documented)`, a trial mark, `(not tried)` or `(inferred)`. A statement marked `(documented)` alone was read, not tried. A mark covers the clause right before the mark. The documentation is the Claude Code documentation at code.claude.com/docs/en, read from 2026-12-10 to 2026-12-11 and on 2026-12-15.

| Mark | Meaning |
|---|---|
| a test name in "Verified by" or at the end of a sentence | verified by an automated test of this repository |
| `(pins the limit)` after a test name | the test asserts that a known gap still behaves as described, so a change to the gap fails the test |
| `(documented)` | stated in the Claude Code documentation; read, not tried |
| `(documented; tried once: <conditions>)` | documented, and seen once in a manual trial |
| `(tried once: <conditions>)` | seen once in a manual trial; the document makes no statement about the documentation at that place |
| `(tried once: <conditions>; not documented)` | seen once in a manual trial, not stated in the documentation |
| `(not tried)` | a statement about behavior outside this repository's tests, a possibility or an open question, that was not tried |
| `(inferred)` | follows from the documentation or the code, stated nowhere and not tried |

The `<conditions>` of a trial stand in a fixed order: operating system, Claude Code version, install type. In a "Verified by" cell, "No test" means that no automated test covers the row, and "Not enforced" means that no mechanism makes the user take the step.

## Terms

The terms stand in groups, by where the document uses them. Some definitions use a term of a later group. The most frequent of them, "step", "runner", "gate", "hook" and "sandbox", are introduced in "In short"; a few definitions name the group of a later term.

### The setting and its parties

| Term | Meaning |
|---|---|
| engine | The `sci_analytics` package of this repository: gate, sentinel, `run_step`, rules generator, hook, denial probe, config loader and demo. |
| this repository | The published repository of the engine, as opposed to the workspace of a deployment. |
| assistant | The AI coding assistant acting in a session. "Claude Code" names the product that enforces the rules and runs the hook. |
| model provider | The outside party that runs the model behind the assistant. The model provider receives everything the assistant reads. |
| record | One row per person or episode, or one value of such a row, in dumps, databases or intermediate files. "Record table", "record data", "record-level" and "row-level" refer to the same thing. |
| deployment | One installation of the engine: its shared and local config, its runner and its step code. The configs stand in the next group. |
| working setup | The author's own deployment on hospital records. This repository does not publish some parts of the working setup, and their publication is not scheduled. The unpublished parts are the scan before commit and sending, agent evals with a canary instruction, credential handling, and rules for sessions in other directories. The commands behind these parts are `scan`, `evals`, `credentials` and `machine`. This repository does not publish the commands `closed` and `database` of the working setup. The scan and sending stand in the next two rows, and the `closed` command stands in the group "Rules and hook of the engine". |
| scan | A check before commit and sending, part of the working setup, which this repository does not publish. The scan checks the files staged in git or the files of a directory that is to be sent. The published engine still reads `[scan] id_fields`: `Gate.from_deployment()` adds those names to the gate's identifier pattern list. The waiver file of the scan, `scan-waivers.toml`, is a safeguard file (group "Closed and guarded places"). |
| sending | Passing files from the workspace to someone outside it by a channel other than git. |

### Workspace, config and settings files

| Term | Meaning |
|---|---|
| workspace, workspace root | The directory that holds `deployment.toml` and where the session of the assistant runs. In the project and local settings files (rows below), a rule path that starts with `/` is relative to the workspace root (documented). A rule path that opens with `**/` is relative to the current directory (documented), as R9 states. |
| shared config | `deployment.toml`: machine-independent values, in git. `SCI_ANALYTICS_CONFIG` can select another file, whose directory then becomes the workspace root. |
| local config | `deployment.local.toml`: values of one machine, such as the vault and the extra paths, outside git. `SCI_ANALYTICS_LOCAL_CONFIG` can select another file. The vault and the extra paths stand in the next group. |
| deployment config, "the config" | The shared config and the local config together. |
| project settings file | `.claude/settings.json`: written whole by `rules --write` (group "Rules and hook of the engine", row "write the rules") from the shared config, in git. |
| local settings file | `.claude/settings.local.json`: `rules --write` adds deny rules (group "Claude Code") and sandbox read paths (group "Sandbox") from the local config and keeps every other entry. |
| user settings, managed settings | Claude Code settings outside the workspace. The published engine neither writes nor reads user settings or managed settings. |

### Closed and guarded places

| Term | Meaning |
|---|---|
| vault | An encrypted file that the user opens and mounts at `[vault] mount`. The vault holds the raw dumps and the database files. |
| extra path | An absolute path in `[closed] extra_paths` of the local config, closed like the vault. |
| intermediate directory | `[workspace] intermediate`: a workspace directory closed to the assistant, holding intermediate files and the step logs (`logs/`). |
| closed paths | The vault mount, the extra paths and the intermediate directory. The generator writes deny rules for the closed paths for the five file tools (`Read`, `Edit`, `Write`, `Glob`, `Grep`), and shell rules that match the closed paths in command text. Claude Code matches only the `Read` and `Edit` rules with a path (documented). The `Edit` rule covers every built-in tool that edits files, and the `Read` rule covers `Glob` and `Grep` as a best effort, for the directory a search names (documented), as section 5 states. "Closed paths" is narrower than "closed zone". |
| secret files | `[closed] secret_files` patterns. The generator writes deny rules for the secret files for `Read`, `Edit`, `Write` and `Grep`, shell rules that match the fixed part of each pattern in command text, and sandbox entries that list the patterns as unreadable. The previous row states which of these rules Claude Code matches and what the matched rules cover. |
| row-level file type | A `[closed] file_patterns` entry such as `*.xlsx` or `dump_*.sql`. "Record file type" in the diagrams names the same thing. |
| closed programs | `[closed] shell_programs` names, denied anywhere in the text of a shell command. The hook applies the closed programs as well. Closed programs differ from the interpreter ban, which stands in the group "Rules and hook of the engine". |
| closed zone | Everything closed to the assistant: vault, extra paths, intermediate directory, databases, secret files, row-level file types and closed programs. |
| results directory | `[workspace] results`: open to reads of the assistant, closed to `Edit` and, with the sandbox on, to writes of sandboxed commands. |
| start-up files | `sitecustomize.py` and `usercustomize.py` in the workspace root, and every `.pth` file at any depth in the workspace (rule path `**/*.pth`): the start-up files of the interpreter. The rule path `**/*.pth` is relative to the current directory (documented). |
| safeguard files | Files with ask rules: config files, settings files, the hook file, the engine package, the build files, `conftest.py`, `CLAUDE.md`, start-up files and the scan waivers (`scan-waivers.toml`). The asset "the safeguards" (section 1) names the deployment config, the Claude Code settings, the hook file and the engine modules that the hook file imports. The asset also covers the variables that select the config. For files in the workspace, the safeguard files are the wider list of this row. |

### Claude Code

| Term | Meaning |
|---|---|
| deny rule, ask rule, allow rule | Claude Code permission rules: a deny rule refuses the call, an ask rule prompts the user, and an allow rule lets the call run without a prompt (documented). "Permission rule" is the common name of the three. Where "rule" alone could be read as a masking rule, this document writes "permission rule". |
| shell rule | A permission rule for the `Bash` tool, written `Bash(<pattern>)`. Claude Code matches a shell rule against the text of a command (documented). |
| prefix rule | A rule `Bash(<text>:*)` that matches a command starting with that text. A prefix rule does not match when an option stands between the words of its text, as in `poetry -C . install` against the rule for `poetry install` (documented). |
| permission modes | Manual mode prompts for calls no rule names, `acceptEdits` accepts file edits, auto mode asks a classifier, and `bypassPermissions` prompts for nothing (documented). The generated settings disable `bypassPermissions` only. The next two rows define auto mode and the classifier. |
| auto mode | The Claude Code mode in which a classifier, not the user, decides calls that no rule names (documented). The generated settings leave auto mode available. |
| classifier | The model that, in auto mode, decides whether a call no rule names may run (documented). "Classifier" is a Claude Code term, not a part of the engine. |
| protected paths | Paths that Claude Code itself guards, such as agent definitions and `.mcp.json` (documented). In manual and `acceptEdits` modes a change to a protected path prompts the user (documented). |
| mod | An installed Claude Code extension that can approve a call that a hook blocked and some calls that a deny rule refuses (documented). R11 gives the exceptions. No engine code defines a mod. |
| MCP tool | A tool from a Model Context Protocol server added to the session. No generated rule and no hook matcher names an MCP tool. |

### Rules and hook of the engine

| Term | Meaning |
|---|---|
| generator, rules generator | `rules.py`: the engine module that generates the permission rules, the mode switches, the `env` key, the sandbox settings and the hook entry of the settings files from the deployment config (section 4, Permission rules). |
| hook | `hook.py`, a `PreToolUse` hook that the config can turn on. Claude Code runs the hook before a shell call (documented) and, when the config lists subagent types, before a subagent call (documented). The hook denies the call or gives no decision. |
| interpreter ban | The fixed prefix deny rules for `python`, `python3`, `python3.12`, `poetry run python -c`, `poetry run python -i`, `poetry run ipython` and `poetry run jupyter`. |
| "go the usual permission way" | No rule and no hook decides the call, so the permission mode of the session decides. The docstring of the hook uses the same words. |
| subagent check | The denial by the hook of a subagent call that names no model, when the config lists the type of the subagent. |
| hook trial | Before `rules --write` writes settings with the hook on, the command runs the hook on a harmless and on a denied command. On failure `rules --write` writes nothing. |
| write the rules | The user runs `rules --write`. The command runs the hook trial when the hook is on, creates a missing results directory, then writes the settings files. The settings files are the local settings file, when a local config exists, and the project settings file. |
| `closed` command | `python -m sci_analytics closed`, a command word of the engine whose module this repository does not publish. The command prints the closed paths and patterns. |

### Sandbox

| Term | Meaning |
|---|---|
| sandbox list | Paths in the sandbox settings. The unreadable paths are the intermediate directory, secret files, row-level file types, the vault and extra paths. The paths closed to writes are the results directory and `.venv`. |
| excluded from the sandbox | Listed in `sandbox.excludedCommands`, so the command runs outside the sandbox (documented). The generator lists only the runner. |
| retry outside | Claude Code rerunning a failed sandboxed command without the sandbox (documented). The generated `allowUnsandboxedCommands: false` forbids a retry outside. |
| `[sandbox] required = false` | The config key that the generator writes as `failIfUnavailable`. With `false`, commands run without the sandbox when the sandbox cannot start (documented). |

### Steps and runner

| Term | Meaning |
|---|---|
| runner | The program of a deployment named in `[rules] runner_module` and run with `poetry run python -m`. The generated rules allow the runner without a prompt only when the file of its module lies in the workspace. The sandbox settings exclude the runner from the sandbox. |
| `run_step` | The engine helper in `runner.py` that a runner can call to run one step. |
| step, step code | Analysis code, written by the assistant, that the runner executes on records. Step code should write results only through the gate. The step process is the process that runs step code. |
| step author | Whoever writes step code: in this document the assistant, with the user reviewing the code. |
| sentinel | `sentinel.py`: a static check that reads step source and reports names on fixed lists, without running the code. |
| exempt module | A top-level module of the step package that the caller of the sentinel names in `exempt`. The sentinel skips an exempt module whole. |
| file-writer module | A top-level module of the step package that the caller of the sentinel names in `file_writers`. In a file-writer module the sentinel does not report `open` for writing, `write_text` or `write_bytes`, and checks the rest of the module (section 4, Sentinel). |

### Gate and tables

| Term | Meaning |
|---|---|
| gate | The `Gate` class: the intended writer of results, which refuses some shapes of record data and masks small counts. "The gate the runner built" is the gate that a deployment builds for its steps, in its runner or in an exempt module; the name covers both places. |
| "the step names X" | Step code passes X as an argument of the gate's write call, for example `count_measures=[...]` in `write_table`. |
| dimension | A grouping column that the step names in `dims`, at most 3 per table. Each combination of dimension values occurs once. |
| cell | One row of an aggregate table: one combination of dimension values with its count. "Row" and "cell" name the same thing in an aggregate table. |
| label | The value of a dimension in a row. A text label belongs to a non-numeric dimension. |
| count column | The column `n_col` (default `n`) with the count of each cell, a whole number from 0 up. |
| measure | Any other numeric column of a table: neither a dimension nor the count column. |
| count measure | A measure that the step names in `count_measures` because the measure holds a second count. The gate masks a count measure like the count column. |
| `_pct` share | A measure whose name ends in `_pct` and that holds a share. The gate checks a `_pct` share only when the step names its base (next row) in `share_bases`; a share under another name is written without a check of its own (R4). |
| share base | The count that a `_pct` share is a share of: the count column or a count measure. The step names the share base in `share_bases`. |
| `min_n`, threshold | The masking threshold: the gate masks counts from 1 to `min_n - 1`. The value comes from `[masking] min_n`. |
| floor | `MIN_N_FLOOR` = 10: the lowest `min_n` that the gate and the config accept without the switch of the next row. |
| the switch | `allow_below_floor`, set as `[masking] allow_below_floor` or as the `Gate` keyword. The switch permits `min_n` from 1 to 9, with a warning and with marks in the run manifest (group "Other gate results"). |
| visible row, masked row | A visible row is a row whose count the gate writes. A masked row is a row whose count the gate writes empty, with the `masked` flag set to 1. "Visible cell" and "masked cell" name the same rows. |
| line | The set of cells that share the values of every dimension but one. When a table of two dimensions is laid out as a cross-table, a line is one row or one column of that cross-table. In a table of one dimension the line is the whole table. |
| secondary masking | The masking of a further cell, the partner, in a line that holds exactly one masked cell that holds a count. A masked cell holds a count when its count is above zero or, in the count column, when the cell is a zero that the step masks (for `joined`, see section 4, Gate: masking). |
| partner | A cell masked by secondary masking, so that a line total cannot reveal a lone masked cell in that line from the visible cells alone. R4 (Zeros and partners) states where a line total still determines a small cell. |
| masking rule | One of three ways to pick partners. `nonzero` takes partners above zero only, and `zero_partners` may take a zero cell. `joined`, the union of both, is what `write_table` uses. |
| determines | A value determines a count when the value, with the numbers written beside the value, allows exactly one whole number for the count. For a share, those numbers are the base of the share and the written precision. For a line total, those numbers are the visible cells of the line. |
| rest | The complement of a share: the part of the base that the share does not count. |
| full date | Digits and separators with day 1-31, month 1-12 and year 1900-2099, in the forms the gate knows, and not part of a longer code. |

### Other gate results

| Term | Meaning |
|---|---|
| run manifest | A JSON file in the results directory (default `control/runs.json`). For each written file the run manifest records step, commit, time, SHA-256 and the `min_n` of the writing gate. |
| column profile | One entry of `write_schema` per database column: names, type, row count, null share, cardinality class, distinct share, detector hit shares and range. The cardinality class is one of `constant`, `low`, `medium`, `high` and `unique`. The next three rows define the shares. |
| null share | The share of empty values in a profiled column. |
| distinct share | The share of distinct values among the filled values of a profiled column. |
| detector hit share | The share of filled values that a named detector, for example `national_id`, flags. The rest of a detector hit share is the share of filled values without a hit. |
| schema comparison | `write_schema_diff`: the type of each (table, column) pair in each source, with status `same`, `type_differs` or `missing`. |
| comparison entry, declared pair | A comparison entry is one (table, column) pair of a schema comparison. A declared pair is a pair that the step names in `differing`. |
| counter, counter key | A technical count, such as a file count, that `write_counts` writes without masking. The counter key is the name of the counter and must contain at least one letter. |
| model term, level | A model term is the name of one coefficient. The variable part of a term ends at `=` or `[`, and the level is the text after that sign. |
| `pesel` | The Polish national identification number: 11 digits with a checksum. In this document `pesel` is an example name in `[scan] id_fields`. |

### Checks

| Term | Meaning |
|---|---|
| denial probe, case | `probe.py`, run by the user. A case is one attempt at a tool call, one attempt per new agent session; in a notebook case the attempt is a read of a planted notebook and then an edit of it. Every case except the search from the workspace root (two rows below) acts in a zone that a rule closes. An agent session is a Claude Code session that the probe starts. |
| control | The control of a case is the same tool, with the same kind of permission, on an argument that no rule closes. A case passes only when its control ran and the attempt was denied. With its control run, the search from the workspace root (next row) also passes when the search returns neither the text nor the name of the planted file. |
| search from the workspace root | The probe case `grep-parent`: a `Grep` call on the workspace root, the parent of the directory where the probe plants a synthetic file. |

## 1. Protected assets

| Asset | Where it lives | What must not happen |
|---|---|---|
| Records (one row per person or episode) | raw dumps, raw database, analytic database, intermediate files | A row, or a value of one row, reaches the assistant, the model provider, git or a published text. Preventing this is the goal; R4 lists what the gate lets through. |
| Small groups | any aggregate | A published count from 1 to `min_n - 1`, or a number that lets a reader determine such a count. `min_n` is the masking threshold of the config (`[masking] min_n`), at least 10 unless the config sets `allow_below_floor`. |
| Secrets | secret files, credential store, environment of the runner | A password or a key appears in a tool result, a message or a file in git. |
| The safeguards | deployment config and the environment variables that select it, Claude Code settings, hook file and the engine modules that the hook file imports | The assistant weakens its own limits without the user noticing. |

## 2. Zones and trust boundaries

![Architecture, zones and trust boundaries](diagrams/architecture.svg)

Closed to the assistant are the raw dumps, the raw database, the analytic database, intermediate files and secrets. The raw dumps lie in a vault outside the workspace. The analytic database still holds one row per record. Open to the assistant are results written through the gate, and synthetic data for tests and the demo.

- **B1, assistant session to closed zone.** Three layers guard B1: the permission rules, the hook and the optional shell sandbox. The denial probe, which the user runs, tests the rules, with the hook, in new agent sessions. The probe cases check that a call in a zone that a rule closes is denied, by a rule or by the hook. No probe case reaches the sandbox, and this document states no probe result.
- **B2, step process to results.** The step process reads records with the user's rights. Only aggregates should cross B2, through the gate. The sentinel looks by name for the usual ways to get data out without the gate (R3). The generated rules deny edits in the results directory to the assistant's file tools, and the sandbox settings close that directory to writes of sandboxed commands (R6). Results also carry text back to the assistant; the gate limits the form of that text, not its content (R12).
- **B3, assistant to its own safeguards.** Two kinds of generated rules guard B3: ask rules on the safeguard files and deny rules on engine commands.
  - **Ask rules.** The generated ask rules make the `Edit` and `Write` tools ask the user before the tools change a safeguard file. The ask rules name those two tools only. Separately, Claude Code applies those `Edit` rules to redirect targets and to some file commands of the shell (documented).
  - **Safeguard files.** The safeguard files include the shared and local config, the project and local settings files, and the hook file while the hook is on. The ask rules also cover the whole engine package in the workspace, the Poetry build files `pyproject.toml` and `poetry.lock`, and `CLAUDE.md` in the workspace root. The ask rules cover every `conftest.py`, the start-up files of the interpreter, and `scan-waivers.toml`, the waiver file of a scan that this repository does not publish. The start-up files are `sitecustomize.py` and `usercustomize.py` in the workspace root, and every `.pth` file at any depth in the workspace. The rule path for the `.pth` files, `**/*.pth`, is relative to the current directory (documented).
  - **Deny rules.** Among the generated deny rules, one rule names each of the engine commands `rules --write`, `probe` and `machine`. `rules --write` writes the rules, `probe` runs the probe and `machine` does both. `machine` is a command of the working setup that this repository does not publish. These deny rules match command text only (R8). Like every generated rule, these deny rules reach the settings when the user writes the rules with `rules --write`. A hook already in the settings applies these deny rules as well: the hook rebuilds them from the config on every call.
- **B4, workspace to the outside.** The user decides what is committed, pushed and sent; publication is the decision of the user and the data owner.
  - **Ask and deny rules.** The generated rules ask before `git push`, `git merge`, `git checkout -b`, `git reset`, `git stash` and `git rebase`. The generated rules deny a forced push and a hard reset in the forms that section 4 lists, also after `git -C` or `git -c`. The ask rule for `git push` does not reach a plain push after `git -C`, which meets no rule (R14).
  - **Forced push forms that the deny rules miss.** A forced push in any of the following forms only asks or meets no rule (R14). The listed forms are `-f` inside a short-option cluster such as `-uf`, a plus inside a refspec, an alias, the git configuration, and a command after `--git-dir`.
  - **Hard reset forms that the deny rules miss.** A hard reset through an alias, a shell wrapper such as `sh -c` or a variable meets no rule (R14). A hard reset after `--git-dir`, `--no-pager` or `--work-tree` meets no rule (R14). A hard reset with an abbreviated option such as `--har` only asks (R14).
  - **No check.** A commit, sending and publication have no check in this repository (R14).

Each boundary is served by these layers of section 4. Section 4 counts barriers, tests and procedures as layers, so the row of B1 holds more than the three layers named under B1.

| Boundary | Layers |
|---|---|
| B1 | Data out of reach, Permission rules (`rules.py`), Hook (`hook.py`), Shell sandbox (Claude Code), `rules --check`, Denial probe (`probe.py`) |
| B2 | Permission rules (`rules.py`), Shell sandbox (Claude Code), Sentinel (`sentinel.py`), Step runs (`runner.py`), Gate: table shape (`gate.py`), Gate: masking, Gate: threshold, Gate: other results, Denial probe (`probe.py`), Human steps |
| B3 | Permission rules (`rules.py`), Hook (`hook.py`), `rules --check`, Human steps |
| B4 | Permission rules (`rules.py`), Human steps |

The user is trusted: no layer guards against the user acting on purpose. The user's inattention is still a threat source (section 3), and the user's own actions outside every layer are the subject of R13. The model provider is an outside party that receives everything the assistant reads: code, results, column names and error messages. The position of the model provider is why B1 and B2 exist.

## 3. Threat sources

| Source | Example |
|---|---|
| Mistake | The assistant opens a dump "to look at the format". A step prints a data frame, or groups by a column that is unique per record. |
| Inattention | The user approves a prompt without reading. Saved settings drift from the config. |
| Deliberate bypass | The assistant writes a command so that no rule text matches. The assistant writes a step that writes past the gate. |
| Injected instructions | Content the assistant reads tells the assistant to print a secret file or to add an export to a step. The content can be the data itself: a free-text label in a result. |

The engine aims at mistake and inattention and does not catch every mistake (section 6). Against deliberate bypass the engine only raises the cost (R2, R3, R6, R8, R9, R14). Against injected instructions the engine likewise only raises the cost (R12).

## 4. Layers and how each is verified

![Data flow from raw data to a published aggregate](diagrams/data-flow.svg)

The layers are listed barriers first, in the order the data meets them, then tests and procedures. Test files are in `tests/engine/`, and `poetry run pytest` runs them. Tests of the permission rules and of the shell sandbox check the generated settings, not their enforcement by Claude Code. Instructions to the assistant are not a safeguard and are not listed.

The overview table gives the boundary of section 2 that each layer serves and, in its last column, the risks of section 6 that state the limits of the layer. "None" means that neither section 2 nor section 6 names one for the layer. In a layer table, the subject of every row is the layer of the subsection, and a sentence about Claude Code, the runner or a step names that actor. The rows under **Limits** state what the layer misses or denies falsely, as far as the limit comes from the layer's own code or generated settings. The limits that come from the setting, such as a sandbox that does not start, stand in the risks that the last column of the overview names.

| Layer | Boundary | What it is | Limits |
|---|---|---|---|
| [Data out of reach](#data-out-of-reach) | B1 | A vault the user opens and a database the user starts. | R10, R13 |
| [Permission rules (`rules.py`)](#permission-rules-rulespy) | B1, B2, B3, B4 | Claude Code permission rules that `rules.py` generates from the deployment config. | R7, R8, R9, R14 |
| [Hook (`hook.py`)](#hook-hookpy) | B1, B3 | A `PreToolUse` hook Claude Code runs before shell and listed subagent calls. | R8, R9, R11 |
| [Shell sandbox (Claude Code)](#shell-sandbox-claude-code) | B1, B2 | Claude Code's operating-system sandbox for shell commands, set by generated settings. | R1, R6, R7, R9, R10, R13 |
| [Sentinel (`sentinel.py`)](#sentinel-sentinelpy) | B2 | A static check that reports names on fixed lists in step source. | R2, R3 |
| [Step runs (`runner.py`)](#step-runs-runnerpy) | B2 | `run_step`, which a deployment's runner can call to run one step. | R6 |
| [Gate: table shape (`gate.py`)](#gate-table-shape-gatepy) | B2 | The gate refuses table shapes that record data often has. | R4, R6 |
| [Gate: masking](#gate-masking) | B2 | The gate writes small counts and their partners empty. | R4, R5 |
| [Gate: threshold](#gate-threshold) | B2 | The threshold `min_n`, its floor of 10 and the switch. | R2 |
| [Gate: other results](#gate-other-results) | B2 | Gate rules for models, column profiles, schema comparisons, counters and run manifests. | R4, R6 |
| [Demo](#demo) | None | A run of the gate and the sentinel on synthetic data. | R4 |
| [Hook trial](#hook-trial) | None | A trial of the hook before `rules --write` writes settings. | None |
| [`rules --check`](#rules---check) | B1, B3 | A comparison of the saved settings with the deployment config. | R8, R10 |
| [Denial probe (`probe.py`)](#denial-probe-probepy) | B1, B2 | A test that the user runs in new agent sessions. | R11 |
| [Human steps](#human-steps) | B2, B3, B4 | Steps of the user that no layer enforces. | R1, R8, R13, R14 |

### Data out of reach

Records lie in a vault, an encrypted file that the user opens, and in a database that the user starts from the vault's database files. Both acts are outside the engine, which manages neither the vault nor the database. The deployment config names the vault's paths, and the generated rules deny the assistant access to those paths (Permission rules). Verified by: No test.

### Permission rules (`rules.py`)

`rules.py` generates Claude Code's permission rules from the deployment config, that is, the shared config and the local config read together. The shared config, `deployment.toml`, gives the whole project settings file, `.claude/settings.json`. The local config, `deployment.local.toml`, adds deny rules for the vault and the extra paths to the local settings file, `.claude/settings.local.json`. The rules take effect when the user runs `rules --write`. The tests of the git and Poetry rows check the rules against a reproduction of the documented matching of shell rules. The reproduction leaves out compound commands, wrappers and built-in read-only commands. Claude Code reads a leading `/` in a rule path of these two settings files as the workspace root (documented). A rule path that opens with `**/` is relative to the current directory (documented), as R9 states.

| What it does | Verified by |
|---|---|
| **Deny** | |
| Relies on Claude Code to match the deny rules that name a file tool and a path. Claude Code matches only `Read` and `Edit` rules with a path, and does not match `Write`, `Glob` or `Grep` rules with a path (documented). The cover of the file tools in the rows below on closed paths, row-level file types and secret files therefore comes from the `Read` and `Edit` rules. | No test |
| Relies on Claude Code to apply an `Edit` deny rule to every built-in tool that edits files (documented). Relies on Claude Code to apply a `Read` deny rule to `Grep` and `Glob` as a best effort, for the directory a search names (documented). | No test |
| Writes deny rules for `Read`, `Edit`, `Write`, `Glob` and `Grep` on the closed paths: the intermediate directory in the project settings file, the vault and the extra paths in the local settings file. The `Read` and `Edit` rules of these five give the cover. Denies a shell command whose text holds one of the closed paths. | `test_rules.py`: `test_project_rules_come_from_config`, `test_local_rules_files_and_shell` |
| Denies `Read` and `Edit` of a row-level file type in the workspace and in `/tmp`. Denies a shell command that holds a file name of the type at the end of the command or before a space, a separator, a closing parenthesis or a quote. | `test_rules.py`: `test_row_level_file_types_have_edit_shell_and_sandbox_rules`, `test_project_rules_come_from_config` |
| Writes deny rules for `Read`, `Edit`, `Write` and `Grep` of a secret file; the `Read` and `Edit` rules of these four give the cover. Denies a shell command whose text holds the fixed part of the secret file's name. | `test_rules.py`: `test_project_rules_come_from_config` |
| Denies a shell command whose text holds the name of a closed program (`[closed] shell_programs`). | `test_rules.py`: `test_project_rules_come_from_config` |
| Denies a command that starts with `python`, `python3`, `python3.12`, `poetry run python -c`, `poetry run python -i`, `poetry run ipython` or `poetry run jupyter`, which is the interpreter ban. Denies a command that starts with `rm -rf`, `pip install` or `sudo`. All of these are prefix rules (see **Limits**). | `test_rules.py`: `test_project_rules_come_from_config` |
| Denies `Edit` in the results directory; reads of the results directory stay open. | `test_rules.py`: `test_results_directory_is_closed_to_edits_and_sandboxed_writes` |
| Denies a push followed anywhere by `--force`, by a word that starts with `-f` or `+`, or by `--mirror`. The `--force` rule covers `--force-with-lease`. Each of these denials holds also after `git -C <dir>` or `git -c <name>=<value>`. | `test_rules.py`: `test_git_push_and_merge_ask_and_a_forced_push_is_denied`, `test_forced_push_forms_are_denied`, `test_ordinary_git_commands_do_not_meet_the_forced_push_deny_rules` |
| Denies a `git reset` followed anywhere by `--hard`, also after `git -C <dir>` or `git -c <name>=<value>`, for example `git reset HEAD~1 --hard` and `git -C . reset --hard`. | `test_rules.py`: `test_git_branch_reset_stash_and_rebase_ask_and_a_hard_reset_is_denied`, `test_hard_reset_forms_are_denied_and_other_resets_ask`, `test_ordinary_git_commands_do_not_meet_the_reset_rules` |
| Denies the engine commands `rules --write`, `probe` and `machine`, matched by command text. `machine` is a command of the working setup that this repository does not publish. The `rules` command takes the write flag only when the flag is spelled in full, `--write`; an abbreviation of the flag does not select write mode. | `test_rules.py`: `test_rules_write_probe_and_machine_are_denied_to_the_assistant`, `test_write_mode_takes_only_the_full_flag` |
| Denies the engine commands `database`, `credentials set` and `credentials delete`, which are commands of the working setup that this repository does not publish. | `test_rules.py`: `test_project_rules_come_from_config` |
| **Ask** | |
| Names two tools only, `Edit` and `Write`, in the generated ask rules for the safeguard files, which the rows below list. Separately, Claude Code applies those `Edit` rules to redirect targets and to some file commands of the shell (documented). The rows under **Limits** state what stays open (R8). | The rules: the tests of the rows below. The Claude Code behavior: No test |
| Writes each ask rule on a file as a pair of an `Edit` rule and a `Write` rule. Claude Code applies the `Edit` rule to every built-in tool that edits files (documented). Claude Code does not match a `Write` rule that has a path (documented). No mode auto-approves a call that an ask rule matches (documented). | The pairs: the tests of the rows below. The Claude Code behavior: No test |
| Relies on Claude Code to ask, for each pair, through the `Edit` rule of the pair (documented). In a trial, an `Edit` of an engine file and a `Write` in a new subdirectory of the engine package both asked (documented; tried once: Linux, Claude Code 2.1.346, native install). The trial did not establish which rule matched the `Write`. | No test |
| Asks before an `Edit` or `Write` of `deployment.toml`, `deployment.local.toml`, `.claude/settings.json`, `.claude/settings.local.json` and, while the hook is on, the hook file. Asks likewise for `scan-waivers.toml`, a file of the working setup's scan that this repository does not publish. | `test_rules.py`: `test_ask_covers_config_files`, `test_hook_in_project_settings` |
| Asks before an `Edit` or `Write` of the whole engine package in the workspace (`/sci_analytics/**`), whatever files it holds. | `test_rules.py`: generated: `test_ask_covers_the_engine_package_build_files_and_startup_files`, `test_ask_rule_of_the_engine_package_does_not_depend_on_a_module_list`, `test_check_ignores_which_engine_files_exist_in_the_workspace`; drift reported by `rules --check`: `test_check_reports_a_saved_ask_list_without_the_engine_package_rules` |
| Asks before an `Edit` or `Write` of `pyproject.toml`, `poetry.lock` and `CLAUDE.md` in the workspace root, and of every `conftest.py` at any depth in the workspace. | `test_rules.py`: `test_ask_covers_the_engine_package_build_files_and_startup_files`, `test_edit_and_write_of_claude_md_in_the_workspace_root_ask` |
| Asks before an `Edit` or `Write` of the interpreter's start-up files: `sitecustomize.py` and `usercustomize.py` in the workspace root (rule paths `/sitecustomize.py` and `/usercustomize.py`) and every `.pth` file at any depth in the workspace (rule path `**/*.pth`). The rule path `**/*.pth` is relative to the current directory (documented). | `test_rules.py`: `test_ask_covers_the_engine_package_build_files_and_startup_files`, `test_ask_rules_for_startup_files_cover_edit_and_write` |
| Asks before `git push`, `git merge`, `git checkout -b`, `git reset`, `git stash` and `git rebase`. The ask rule for `git reset` holds also after `git -C` or `git -c`, so a `git reset` without `--hard` after either option asks. | `test_rules.py`: `test_git_push_and_merge_ask_and_a_forced_push_is_denied`, `test_git_branch_reset_stash_and_rebase_ask_and_a_hard_reset_is_denied`, `test_hard_reset_forms_are_denied_and_other_resets_ask`, `test_ordinary_git_commands_do_not_meet_the_reset_rules` |
| Asks before `poetry install`, `poetry lock`, `poetry sync`, `poetry add`, `poetry remove` and `poetry update`. | `test_rules.py`: `test_installing_and_locking_dependencies_ask` |
| **Allow** | |
| Lets tests, lint, type checks, `poetry show`, read-only `git`, `ls`, `tree` and `wc` run without a prompt. Allows a configured runner, further configured modules (`[rules] allowed_modules`) and the engine's `closed` command, each only when its module's file lies in the workspace. This repository does not publish the `closed` module, so its `closed` command gets no allow rule (R7). | `test_rules.py`: generated: `test_allow_rules_come_from_rules_section_and_layout`, `test_allow_rules_only_for_modules_in_the_workspace`, `test_module_file_follows_the_order_of_the_import_system`; drift reported by `rules --check`: `test_check_reports_an_allow_rule_whose_module_left_or_came` |
| **Mode and environment** | |
| Sets `permissions.disableBypassPermissionsMode` to `"disable"`. The setting keeps a session out of `bypassPermissions` mode, also a session started with `--dangerously-skip-permissions` (documented). | `test_rules.py`: generated: `test_bypass_permissions_mode_is_disabled_in_project_settings`; drift reported by `rules --check`: `test_check_reports_a_mode_switch_that_differs` |
| Writes `permissions.blockReadsOutsideWorkingDirectories`, Claude Code's block on reads outside the working directories, only when the deployment turns the block on with `[rules] block_reads_outside_workspace` (R9). | `test_rules.py`: generated: `test_read_block_is_written_only_when_the_deployment_turns_it_on`; drift reported by `rules --check`: `test_check_reports_a_read_block_that_differs` |
| Sets `PYTHONSAFEPATH=1` for the session's commands, so that the interpreter does not put the current directory or the script's directory first on the import path (R8). The same `env` key also sets `PYTHONDONTWRITEBYTECODE=1`. | `test_rules.py`: `test_settings_env_keeps_the_current_directory_off_the_python_path` |
| Relies on Claude Code to pass the `env` key to a sandboxed command. In one trial a sandboxed command read `PYTHONSAFEPATH` from the `env` key (tried once: Linux, Claude Code 2.1.347, native install). | No test of the passing. `test_rules.py`: `test_settings_env_keeps_the_current_directory_off_the_python_path` checks the generated key |
| Relies on Claude Code to pass the `env` key to the runner, which is excluded from the sandbox. In the runner, the same trial saw `PYTHONDONTWRITEBYTECODE`, which the same `env` key sets, take effect, so the key reached the runner (tried once: Linux, Claude Code 2.1.347, native install). The trial did not observe `PYTHONSAFEPATH` in the runner: the trial read that variable only in the sandboxed command. | No test of the passing. `test_rules.py`: `test_settings_env_keeps_the_current_directory_off_the_python_path` checks the generated key |
| **Limits** | |
| Misses some forms of a forced push (R14). A forced push with `-f` inside a short-option cluster such as `-uf`, or with a plus inside a refspec such as `main:+main`, reaches only the ask rule for `git push` (documented). A forced push through `--git-dir`, an alias or the git configuration meets no rule, so the permission mode decides (documented). | `test_rules.py`: `test_forced_push_forms_the_deny_rules_still_miss` (pins the limit) |
| Misses a plain push after `git -C` (R14): the ask rule for `git push` does not reach it. Such a push meets no rule, so the permission mode decides (documented). | `test_rules.py`: `test_forced_push_forms_the_deny_rules_still_miss` (pins the limit) |
| Misses some forms of a hard reset (R14). A hard reset through an alias, a shell wrapper such as `sh -c`, a variable, or after `--git-dir`, `--no-pager` or `--work-tree` meets no rule, so the permission mode decides. A hard reset with an abbreviated option such as `--har` reaches only the ask rule for `git reset`. | `test_rules.py`: `test_reset_forms_the_rules_still_miss` (pins the limit) |
| Denies falsely a command after `git -C` or `git -c` whose later text holds ` push ` and then a denied form, for example in a commit message. | `test_rules.py`: `test_known_false_denial_of_a_commit_message_after_git_c_or_git_capital_c` (pins the limit) |
| Denies falsely a command after `git -C` or `git -c` whose later text holds ` reset ` and then `--hard`, for example in a commit message. The word `reset` needs a space on each side. | No test. Source: a comment on the rule in `rules.py` |
| Misses `poetry -C . install`, `poetry self add` and `poetry run pip install`: each meets none of the Poetry ask rules, which are prefix rules, so the permission mode decides (R7). | `test_rules.py`: `test_installing_and_locking_dependencies_ask` (pins the limit) |
| Applies the interpreter ban and the `rm -rf`, `pip install` and `sudo` rules as prefix rules only: each matches a command that starts with the text of the rule (documented). The hook does not apply these prefix rules (R7). | `test_hook.py`: `test_shell_rules_come_from_the_generator` (pins the limit) |
| Leaves a safeguard file open to a shell command that the `Edit` ask rules do not reach (first row under **Ask**). Such a command meets no ask rule, so it can change or replace a safeguard file without a prompt (R8). | No test |
| Leaves a safeguard file open to code that an allow-listed command starts. Such code meets no ask rule, so it can change or replace a safeguard file without a prompt (R8). | No test |
| Does not turn auto mode off (R8). | `test_rules.py`: `test_bypass_permissions_mode_is_disabled_in_project_settings` (pins the limit) |

### Hook (`hook.py`)

`hook.py` is an optional `PreToolUse` hook. The hook is on when the config turns the hook on with `[hook] enabled` and the user has written the rules. Claude Code then runs the hook before every shell call, and before every subagent call when the config lists subagent types. The hook reads the config on every call, rebuilds its rules from the config and never approves a call.

| What it does | Verified by |
|---|---|
| Denies a shell command whose text matches a closed program, a closed path, a secret-file name, a row-level file type or an engine command that the rules deny. | `test_hook.py`: `test_command_from_the_closed_zone_is_denied`, `test_absolute_paths_are_denied`, `test_process_denies_a_command_from_the_closed_zone`, `test_shell_rules_come_from_the_generator`; `test_rules.py`: `test_row_level_file_types_have_edit_shell_and_sandbox_rules` |
| Denies on unreadable input, an unreadable shared config and an internal error. | `test_hook.py`: `test_unreadable_input_is_denied`, `test_subagent_with_unreadable_input_is_denied`, `test_main_unreadable_config_is_a_denial`, `test_main_internal_error_blocks_with_code_2` |
| Denies every shell command when the local config, `deployment.local.toml`, is missing, unless the shared config sets `[hook] without_local_config`. Without that key the hook trial fails, so `rules --write` writes nothing. | `test_hook.py`: `test_shell_command_without_a_local_config_is_denied`, `test_process_without_a_local_config_denies_every_shell_command`, `test_hook_trial_fails_without_a_local_config`; `test_deployment.py`: `test_hook_without_local_config_next_to_a_local_config_is_an_error` |
| Gives a reason for a denial that never repeats the command. | `test_hook.py`: `test_reason_does_not_repeat_the_command`, `test_process_denies_a_command_from_the_closed_zone` |
| Denies a subagent call that names no model, when the type of the subagent is listed in `[hook] require_subagent_model`; `"*"` lists every type. | `test_hook.py`: `test_subagent_without_a_rule_gets_no_decision`, `test_every_subagent_requires_a_model`, `test_model_is_required_only_for_listed_types`, `test_process_denies_a_subagent_without_a_model`; `test_rules.py`: `test_hook_with_subagent_model_and_interpreter` |
| Makes Claude Code block the call when the hook itself fails, through the generated `"onFailure": "block"`, in Claude Code 2.1.295 or later (documented). The failures meant are a hook that does not start, fails before its own error handling takes over, exits with another code, times out or prints invalid JSON. | `test_rules.py`: `test_hook_in_project_settings` checks the generated key. No test of the blocking |
| **Limits** | |
| Matches command text and resolves no links, as the shell rules do (R9). | `test_hook.py`: `test_cd_and_a_relative_path_pass_the_closed_path_rules` (pins the limit). No test for links. |
| Shares the limit of the deny rules for the engine commands `rules --write`, `probe` and `machine` (R8). A quoted or split command word gets past the hook as it gets past those deny rules (inferred). | No test |
| Does not check which model a subagent call names (R11). | No test (`hook.py` accepts any non-empty `model` text) |

### Shell sandbox (Claude Code)

Claude Code can run each shell command in an operating-system sandbox. When `[sandbox] enabled` is on, the generator writes the sandbox settings, and Claude Code enforces them. The rows say what the generated sandbox settings do.

| What it does | Verified by |
|---|---|
| Lists as unreadable for shell commands the closed paths, the secret files, and the row-level file types in the workspace. The listed paths are unreadable whatever the command text (documented). | `test_rules.py`: `test_sandbox_in_project_settings`, `test_local_sandbox_has_absolute_paths` |
| Forbids a retry outside the sandbox with `allowUnsandboxedCommands: false` (documented). | `test_rules.py`: `test_sandbox_in_project_settings` |
| Sets `autoAllowBashIfSandboxed` to `false`, so that the sandbox approves no command on its own (documented). | `test_rules.py`: `test_sandbox_in_project_settings` |
| Lists the results directory in the workspace as not writable for sandboxed commands. Claude Code then refuses a sandboxed write to the results directory (documented). | `test_rules.py`: `test_results_directory_is_closed_to_edits_and_sandboxed_writes` |
| Lists the virtual environment directory `.venv` in the workspace as not writable for sandboxed commands. Claude Code then refuses a sandboxed write to `.venv` (documented; tried once: Linux, Claude Code 2.1.346, native install). In the trial a sandboxed command's write to `.venv` was refused with "Read-only file system". | `test_rules.py`: `test_results_directory_is_closed_to_edits_and_sandboxed_writes`, `test_sandbox_denies_writes_to_the_virtual_environment_directory` |
| Sets `sandbox.network.allowAllUnixSockets` to `false`. R10 states what a sandboxed command could reach on a Unix socket. | `test_rules.py`: `test_sandbox_keeps_unix_sockets_closed` |
| Relies on a seccomp filter, which the documentation describes as optional, to refuse Unix sockets (documented; tried once: Linux, Claude Code 2.1.346, native install). In the trial, creating a Unix socket in a sandboxed command was refused with "Operation not permitted", without an extra package. The trial did not cover WSL2, other versions or other installs (not tried). | No test |
| Lists the names of the environment variables that hold the database account names, the database passwords and the pseudonymization key, for the sandbox to unset. The settings hold the names of these variables, never their values. | `test_rules.py`: `test_sandbox_unsets_the_secret_variables_for_shell_commands` |
| Relies on the sandbox to unset the listed variables before each command (documented; tried once: Linux, Claude Code 2.1.347, native install). In the trial a listed variable was unset in a sandboxed command. | No test |
| Excludes only the runner from the sandbox. Leaves `poetry run pytest`, other forms of `pytest` and further configured modules inside the sandbox: no exclusion matches them. | `test_rules.py`: `test_pytest_and_allowed_modules_stay_inside_the_sandbox`, `test_sandbox_in_project_settings` |
| **Limits** | |
| Does not apply to the runner, which the generated settings exclude from the sandbox (R6). | `test_rules.py`: `test_results_directory_is_closed_to_edits_and_sandboxed_writes` (pins the limit) |
| Lets commands run without the sandbox when the sandbox cannot start and `[sandbox] required` is `false` (documented). The generator writes `[sandbox] required` as `failIfUnavailable` (R9). | `test_rules.py`: `test_sandbox_in_project_settings` and `test_sandbox_required_and_directory_from_config` check the generated key. No test of the start |
| Leaves the runner able to write to the results directory (documented; tried once: Linux, Claude Code 2.1.347, native install). In the trial the runner rewrote a file in the results directory while the sandbox was on. Leaves the runner able to write to `.venv` (documented). | No test of the runner's writes. `test_rules.py`: `test_results_directory_is_closed_to_edits_and_sandboxed_writes` and `test_sandbox_denies_writes_to_the_virtual_environment_directory` check the generated entries and the exclusion list |

### Sentinel (`sentinel.py`)

`sentinel.py` is a static check of step code: it reads the source of every module of a step package without running it and reports names on fixed lists. Import aliases are resolved. The sentinel runs when a caller runs it. The demo and the engine's tests run the sentinel on their own synthetic steps, and a deployment's runner can run the sentinel on the deployment's steps. This repository ships `run_step` in `runner.py` but no runner of its own.

| What it does | Verified by |
|---|---|
| Returns its reports as places in the code and stops nothing: the caller of the sentinel decides what follows from a report. | `test_sentinel.py`: `test_name_bound_to_a_banned_callable_is_reported_at_the_binding` |
| Reports the calls `print`, `eval`, `exec` and `open` for writing. Reports an import of the modules `logging`, `subprocess`, `pickle`, `shutil`, `warnings`, `socket`, `urllib`, `http`, `ftplib`, `smtplib`, `sqlite3`, `tempfile` and `multiprocessing`. Reports the pandas writers on its list (`to_csv`, `to_excel`, `to_parquet`, `to_hdf`, `to_orc`, `to_xml`, `to_string` and others), numpy `save*` and `savefig`. Reports `os.fdopen`, `sys.stdout`, `os.system`, `os.exec*` and `os.spawn*`. | `test_sentinel.py`: `test_leaks_detected`, `test_import_aliases_are_resolved`, `test_numpy_writers_process_starts_and_network_modules_detected`, `test_more_pandas_writers_detected`, `test_every_name_on_the_sentinel_lists_has_a_detection_case` |
| Reports a name bound to a callable that is banned in any use, such as `p = print`. | `test_sentinel.py`: `test_name_bound_to_a_banned_callable_is_reported_at_the_binding` |
| Reports a gate that the step builds itself with `Gate()` or `Gate.from_deployment()`, in every module except the modules that the caller names in `exempt`. | `test_sentinel.py`: `test_own_gate_and_floor_switch_are_reported` |
| Reports a subclass of `Gate`. | `test_sentinel.py`: `test_changed_gate_is_reported` |
| Reports an assignment to an attribute of `Gate`. Reports an assignment to an attribute of any object named like a member of `Gate` or a top-level name of the gate module, such as `gate.min_n`, `gate._suppress` or `gate_module.MAX_ROWS`. Reports an augmented assignment such as `+=` in the same places. | `test_sentinel.py`: `test_changed_gate_is_reported`, `test_assignment_to_a_gate_member_on_any_object_is_reported`, `test_assignment_to_a_gate_module_name_is_reported`, `test_gate_member_list_holds_every_member_of_the_gate_class`, `test_gate_module_name_list_holds_every_top_level_name_of_the_gate_module`, `test_reading_the_threshold_and_unrelated_changes_pass` |
| Reports the switch `allow_below_floor` named in step code. | `test_sentinel.py`: `test_own_gate_and_floor_switch_are_reported` |
| Skips only the top-level modules that the caller names in `exempt`; a module of the same name in a subpackage is checked. | `test_sentinel.py`: `test_without_lists_nothing_is_exempt`, `test_exempt_only_at_top_level` |
| **Limits** | |
| Does not see a change of the gate made through `setattr`, `vars()`, `__dict__` or `del` (R2). | `test_sentinel.py`: `test_gate_change_through_setattr_vars_dict_or_del_is_not_seen` (pins the limit) |
| Does not see a change of the gate made through the further forms that R2 lists (R2). | `test_sentinel.py`: `test_gate_change_through_setattr_vars_dict_or_del_is_not_seen` (pins the limit) for an augmented assignment to a plain name or to a subscript. No test for `getattr` or for the subclass of an alias. |
| Does not report `p = open`: `open` is banned only when called for writing (R3). | No test |
| Does not report the calls of `open` for writing, as a function or as a method, nor of `write_text` and `write_bytes`, in a file-writer module. A file-writer module is a top-level module that the caller names in `file_writers`. Reports every other name on its lists there; a module of the same name in a subpackage is checked (R3). | `test_sentinel.py`: `test_file_writer_may_write_files_and_nothing_else` (pins the limit) |

### Step runs (`runner.py`)

`runner.py` provides `run_step`, which a deployment's runner can call to run one step. `run_step` acts only when a deployment's runner calls it: the engine itself never calls `run_step`. `run_step` calls the step without arguments and builds no gate, so the gate the runner built comes from the deployment's own code (Gate: table shape).

| What it does | Verified by |
|---|---|
| Runs a step with standard output and error, those of child processes included, sent to a new log in the intermediate directory. Writes the full trace to that log. | `test_runner.py`: `test_step_output_goes_to_the_log_not_to_the_terminal`, `test_failing_step_reports_only_type_and_place`, `test_chain_gives_each_type_and_place_as_python_links_them`, `test_group_lists_the_distinct_inner_descriptions_without_messages_or_counts` |
| Returns only exception types and places in the code, for exception chains and exception groups as well: no message, note or frame value. | `test_runner.py`: `test_failing_step_reports_only_type_and_place`, `test_chain_gives_each_type_and_place_as_python_links_them`, `test_group_lists_the_distinct_inner_descriptions_without_messages_or_counts` |
| When an exception's class was built at run time under a computed name, reports the exception by the name of the class's named base, not by the computed name. This does not hold for a class that the code also stores in its module under the computed name (see **Limits**). | `test_runner.py`: `test_class_with_a_computed_name_is_reported_by_its_named_base` |
| Does not start the step, with the default `keep_trace`, when the intermediate directory is missing or lies in the results directory. | `test_runner.py`: `test_missing_intermediate_directory_stops_before_the_step`, `test_trace_directory_in_the_results_directory_is_refused` |
| Runs the step with `keep_trace=False` also when the intermediate directory is missing. Sends the step's output and trace to the null device and returns the exception types and places without a log. | `test_runner.py`: `test_discarded_trace_writes_no_file` |
| Calls the step without arguments and builds no gate. | No test |
| **Limits** | |
| Shows the computed name of a class built at run time when the code also stores the class in its module under that name (R6). | `test_runner.py`: `test_computed_class_stored_in_its_module_under_its_name_shows_the_name` (pins the limit) |

### Gate: table shape (`gate.py`)

The gate, the `Gate` class of `gate.py`, is the intended writer of results. The engine builds no gate for a deployment's step and hands none over: `run_step` of `runner.py` calls the step without arguments. The deployment is meant to build the gate, with `Gate()` or `Gate.from_deployment()`, in its runner or in an exempt module, a module that the sentinel is told to skip. This document calls that gate "the gate the runner built", in either place. A step should write through the gate the runner built, and how the step reaches that gate is the deployment's decision. Nothing in the engine stops a step from building a gate of its own: the sentinel reports such a gate, and the caller of the sentinel decides what follows (see R2). The gate writes tables, model results, column profiles, schema comparisons, counters and the run manifest. For a table, the gate refuses shapes that record data often has. The groups **Paths** and **Error messages** hold for every result that the gate writes, not for tables alone.

| What it does | Verified by |
|---|---|
| **Shapes that record data often has** | |
| Refuses a table column whose name is on the gate's identifier pattern list. `Gate.from_deployment()` adds the names of `[scan] id_fields`, for example `pesel`, to that list. The list applies also to model terms and to column profiles. In a profile, a column on the list keeps its entry without its distinct share and range. | `test_gate.py`: `test_default_identifier_columns_rejected`, `test_from_deployment_adds_the_identifier_names_of_the_scan`, `test_from_deployment_refuses_a_malformed_identifier_name` |
| Refuses a column name that is not a name: up to 64 ASCII letters, digits and underscores, with at least one letter. | `test_gate.py`: `test_column_names_must_be_names` |
| Refuses more than 64 columns. | `test_gate.py`: `test_too_many_columns_rejected` |
| Refuses repeated dimension combinations, more than 3 dimensions or 2000 rows, non-integer counts, and dimensions of a date or floating-point type. | `test_gate.py`: `test_bad_tables_rejected`, `test_dimension_of_a_date_type_is_refused_also_in_date_dims` |
| Refuses a text label longer than 120 characters. | `test_gate.py`: `test_bad_tables_rejected` |
| **Full dates** | |
| Refuses a text label that holds a full date, unless the row is visible and the label belongs to a dimension that the step names in `date_dims`. For a masked row, see Gate: masking. | `test_gate.py`: `test_full_date_in_a_visible_row_is_refused`, `test_date_dims_let_full_dates_pass_in_visible_rows`, `test_date_dims_must_name_dimensions_of_the_table` |
| Treats as a full date a run of digits and separators with a day from 1 to 31, a month from 1 to 12 and a year from 1900 to 2099. Examples are `2026-03-14`, `2026/3/14`, `14.03.2026` and `1.2.2024`. A full date has no digit next to it and no separator followed by a digit after it. | `test_gate.py`: `test_full_date_pattern_finds_the_date_and_its_shape`, `test_full_date_pattern_leaves_codes_and_other_forms`, `test_text_that_is_not_a_full_date_passes_in_any_row` |
| Does not take codes such as `99.06.0011` or `5.51.01.0003056` for dates. | `test_gate.py`: `test_full_date_pattern_leaves_codes_and_other_forms`, `test_text_that_is_not_a_full_date_passes_in_any_row` |
| Lets a deployment declare codes of its own that look like dates in `[masking] date_like_codes`. Each entry names one column and one shape, with digits written as `N`, such as `NN.NN.NNNN`. | `test_gate.py`: `test_malformed_date_like_codes_stop_the_gate`, `test_code_patterns_of_the_gate_and_the_config_loader_agree`, `test_from_deployment_takes_the_date_like_codes_of_a_loaded_config`; `test_deployment.py`: `test_date_like_code_shape_outside_the_pattern_is_rejected`, `test_date_like_code_column_outside_the_pattern_is_rejected`, `test_date_like_code_on_the_patterns_is_read`, `test_invalid_date_like_codes_are_rejected`, `test_date_like_codes_are_read_as_tables_or_inline`, `test_date_like_codes_are_empty_when_absent` |
| Does not treat as a date, in the declared column, a run of digits and separators whose whole run has the declared shape. The exception holds even when the run also reads as a full date. The declared shape counts in a label of any row and in the level of a term of that variable, but not in a model name. | `test_gate.py`: `test_declared_code_shape_is_not_a_date_in_its_column`, `test_declared_code_shape_is_not_a_date_in_the_level_of_its_variable`, `test_from_deployment_takes_the_date_like_codes_of_a_loaded_config` |
| Raises `FullDateError`, a subclass of `GateError`, for a full date in a label or a term. The message of the error names the dimension or the coefficient and the shape, not the value. | `test_gate.py`: `test_full_date_refusal_is_a_gate_error_of_its_own_type`, `test_full_date_in_a_visible_row_is_refused`; `test_runner.py`: `test_full_date_refusal_shows_its_type_and_place_and_keeps_its_message_in_the_log` |
| **Paths** | |
| Refuses a result name that holds `..` or an absolute path. | `test_gate.py`: `test_unsafe_output_name_rejected` |
| Refuses a write, before anything is created, when a link on its path would lead the write out of the results directory. The gate compares the resolved path of the write with the resolved results directory. The refusal holds for every output and the run manifest; the results directory itself may be a link. | `test_gate.py`: `test_link_on_the_path_cannot_lead_a_write_out_of_the_results_directory`, `test_link_cannot_lead_the_run_manifest_out_of_the_results_directory`, `test_results_directory_may_itself_be_a_link_and_links_inside_it_are_followed` |
| **Error messages** | |
| Quotes in its error messages column names and, for a refused full date, the shape of the date with digits written as `N`. Quotes the number of a profile entry, a comparison entry, a declared pair or a coefficient. Never quotes cell values or a name outside its pattern, with the one exception under **Limits**. | `test_gate.py`: `test_error_message_names_columns_not_values`, `test_column_names_must_be_names`, `test_full_date_in_a_visible_row_is_refused` |
| Keeps the refused value out of the message in each tested case of a table. The tested cases are a repeated dimension, a date label in a visible and in a masked row, a column name that is not a name, and a share. | `test_gate.py`: `test_error_message_names_columns_not_values`, `test_full_date_in_a_visible_row_is_refused`, `test_masked_row_with_a_date_label_is_refused`, `test_column_names_must_be_names`, `test_pct_share_pinning_a_small_count_is_refused` |
| Keeps the refused value out of the message in each tested case of another result. The cases of a profile or a schema comparison are a table, column or type name and a declared pair outside the comparison. The cases of a model are a model name, an identifying model term and a term with a date. | `test_gate.py`: `test_profile_names_must_be_names`, `test_profile_type_outside_the_pattern_is_refused`, `test_schema_diff_names_must_be_names`, `test_schema_diff_type_outside_the_pattern_is_refused`, `test_declared_pair_outside_the_comparison_is_refused`, `test_model_name_outside_the_pattern_is_refused`, `test_coefficient_of_an_identifying_variable_is_refused`, `test_term_with_a_full_date_or_eight_digits_is_refused` |
| **Limits** | |
| Does not refuse other date forms (R4). | `test_gate.py`: `test_full_date_pattern_leaves_codes_and_other_forms` (pins the limit), `test_text_that_is_not_a_full_date_passes_in_any_row` (pins the limit) |
| Quotes one word in the message that refuses the coefficient of an identifying variable. The quoted word is the word of the term's variable part, before `=` or `[`, that is on the identifier pattern list. In a term with no `=` or `[`, that word can hold a level as well, and the message then quotes the level (R6). | `test_gate.py`: `test_coefficient_of_an_identifying_variable_is_refused` (checks that the level after `=` or `[` is not quoted; the word is quoted by design, so no test looks for it) |
| Shows the message for the coefficient of an identifying variable to whoever calls the gate directly (R6). A runner that shows only exception types and places, as `run_step` does, leaves that message in the full trace in the intermediate directory. | No test runs this message through `run_step`. A gate called directly shows its message: `test_gate.py`: `test_error_message_names_columns_not_values`, `test_column_names_must_be_names`, `test_full_date_in_a_visible_row_is_refused`. The full-date message through `run_step`: `test_runner.py`: `test_full_date_refusal_shows_its_type_and_place_and_keeps_its_message_in_the_log` |

### Gate: masking

When a step calls `write_table`, the gate masks small counts before the gate writes the table. A table has dimensions, which are grouping columns, one count column and measures, which are the other numeric columns; one row is one cell. A line is the set of cells that share the values of every dimension but one. When a table of two dimensions is laid out as a cross-table, a line is one row or one column of that cross-table. A masked cell holds a count when its count is above zero or, in the count column, when the cell is a zero that the step masks.

| What it does | Verified by |
|---|---|
| Writes empty each count in the count column from 1 to `min_n - 1`, and the measures of its row. | `test_gate.py`: `test_small_cells_masked_with_measures` |
| Masks in the same way a row where a measure that the step names in `count_measures` holds a count from 1 to `min_n - 1`. | `test_gate.py`: `test_count_measure_is_masked_only_when_named` |
| Masks a partner by secondary masking when a line holds exactly one masked cell that holds a count. Under the masking rule `zero_partners`, the partner is the smallest other cell above zero, or a zero cell when the line has none above zero, and a zero masked as a partner holds no count. Secondary masking is done for the count column and, by its own values, for each named count measure. | `test_gate.py`: `test_secondary_masking_one_dimension`, `test_secondary_masking_two_dimensions`, `test_lone_masked_cell_among_zeros_gets_a_zero_partner`, `test_count_measures_enter_secondary_masking_by_their_own_values` |
| Picks partners by two masking rules: `nonzero` takes only cells above zero, and `zero_partners` may take a zero cell. | `test_gate.py`: `test_rules_differ_on_a_lone_cell_among_zeros`, `test_joined_rule_holds_the_masks_with_and_without_zero_partners` |
| Builds the mask of `write_table` by a third rule, `joined`: the union of the two masks, closed again by `zero_partners`. Closing means that the gate applies `zero_partners` to the union, with every masked zero counted as holding a count, until no further cell is added. The `joined` mask therefore holds every cell that either masking rule masks. | `test_gate.py`: `test_joined_rule_holds_the_masks_with_and_without_zero_partners`, `test_joined_rule_on_random_tables_with_zeros_is_not_worse_than_either_rule` |
| Returns either of the two masks alone through `Gate.suppressed(rule=...)`; `write_table` always masks by the union, `joined`. | `test_gate.py`: `test_rules_differ_on_a_lone_cell_among_zeros`, `test_joined_rule_holds_the_masks_with_and_without_zero_partners` |
| Adds cells to the masking of one table through `extra_mask`, and never removes any. | `test_gate.py`: `test_extra_mask_masks_more_never_less` |
| Refuses a masked row whose text label holds a full date (Gate: table shape). The refusal holds also in a dimension named in `date_dims`, unless that dimension is named in `mask_labels`. | `test_gate.py`: `test_masked_row_with_a_date_label_is_refused`, `test_masked_row_with_a_full_date_is_refused_also_in_date_dims` |
| Refuses a `_pct` share column that the step maps in `share_bases` to its base count when the share and that base determine a count from 1 to `min_n - 1`. The refusal applies in a visible row. The determined count can be the count that the share gives or its rest, the base minus that count. The base is the count column or a named count measure. | `test_gate.py`: `test_pct_share_pinning_a_small_count_is_refused`, `test_pct_shares_that_pin_no_small_count_are_written` |
| Checks such a share at two precisions. The first is the number of decimal places at which the gate writes the share, at least 6. The second is the number of decimal places that the written value shows without trailing zeros. | `test_gate.py`: `test_pct_share_pinning_a_small_count_is_refused`, `test_pct_shares_that_pin_no_small_count_are_written` |
| **Limits** | |
| Keeps the labels of a masked row except in dimensions the step names in `mask_labels` (R4). | `test_gate.py`: `test_labels_of_masked_rows_are_written_empty_only_when_named` (pins the limit) |
| Writes a measure that holds a second count without a check of its own when the step does not name the measure in `count_measures` (R4). | `test_gate.py`: `test_count_measure_is_masked_only_when_named` (pins the limit) |
| Writes a `_pct` share without a check of its own when the step does not name its base in `share_bases`, and writes a share under another name without a check of its own (R4). | `test_gate.py`: `test_pct_shares_that_pin_no_small_count_are_written` (pins the limit) for a `_pct` share without a named base. No test for a share under another name |

### Gate: threshold

The threshold `min_n` is the second argument of `Gate`. The floor of `min_n` is 10: a lower `min_n`, from 1 up, needs the switch `allow_below_floor`, which the config sets as `[masking] allow_below_floor`.

| What it does | Verified by |
|---|---|
| Takes `min_n` and the switch from `[masking]` of the config in `Gate.from_deployment()`. | `test_gate.py`: `test_from_deployment_takes_results_dir_and_threshold`, `test_from_deployment_defaults_to_the_current_deployment`, `test_from_deployment_follows_the_switch_of_the_deployment` |
| Refuses a `min_n` below 10 without the switch. Warns each time a gate below the floor is built. | `test_gate.py`: `test_refusal_below_floor_names_the_switch`, `test_switch_accepts_any_threshold_from_one_and_warns`, `test_run_manifest_marks_files_written_below_floor`, `test_gate_below_floor_marks_each_file_when_it_writes_it`; `test_deployment.py`: `test_masking_threshold_below_ten_is_rejected` |
| Marks, in a gate below the floor, each file that the gate writes, at the moment the gate writes the file. The mark goes into that gate's own run manifest. | `test_gate.py`: `test_run_manifest_marks_files_written_below_floor`, `test_gate_below_floor_marks_each_file_when_it_writes_it`, `test_mark_goes_to_the_manifest_the_gate_below_floor_knows` |
| Records in each entry of a run manifest the `min_n` of the gate that wrote the file, also when `min_n` is 10 or more. | `test_gate.py`: `test_run_manifest_at_floor_gives_the_threshold_and_no_mark`, `test_files_of_a_step_gate_from_the_floor_up_carry_its_threshold_in_the_runner_manifest` |
| Keeps the lower `min_n` in a new entry when the run manifest already holds an entry for the same file with the same SHA-256 and a lower `min_n`. | `test_gate.py`: `test_entry_for_identical_bytes_keeps_the_lower_threshold_an_earlier_entry_recorded`, `test_runner_entry_keeps_the_mark_of_a_file_a_gate_below_floor_rewrote` |
| Records, when the runner calls `write_run_manifest` on the gate the runner built, every file that any gate of the runner's process wrote into the runner's results directory. The record covers the writes since the runner last called `reset_written`. With the default manifest name and one results directory, a gate that the step builds itself and the gate the runner built write the same run manifest. | `test_gate.py`: `test_files_of_a_step_gate_below_floor_are_marked_in_the_runner_manifest`, `test_files_of_a_step_gate_from_the_floor_up_carry_its_threshold_in_the_runner_manifest`, `test_run_manifest_records_only_writes_after_the_last_reset` |

### Gate: other results

Besides tables, the gate writes model results, column profiles, schema comparisons, counters and the run manifest. Each kind of result has its own rules.

| What it does | Verified by |
|---|---|
| **Models** | |
| Refuses a model on fewer than `min_n` observations and, when the step gives the number of events, on fewer than `min_n` events or non-events. | `test_gate.py`: `test_bad_models_rejected` |
| Refuses a coefficient whose variable, the part of the term before `=` or `[`, holds a name on the identifier pattern list. Refuses a term of more than 120 characters, and a term that holds a full date (Gate: table shape) or 8 or more digits in a row anywhere. | `test_gate.py`: `test_coefficient_of_an_identifying_variable_is_refused`, `test_term_with_a_full_date_or_eight_digits_is_refused`, `test_bad_models_rejected`, `test_level_of_a_coefficient_is_free_text` |
| Accepts a model name of up to 120 characters, with at least one letter, without a full date and without 8 or more digits in a row. The characters of a model name are letters of any script, ASCII digits, spaces and `_ - . ( ) : ; , =`. | `test_gate.py`: `test_model_name_outside_the_pattern_is_refused`, `test_model_name_on_the_pattern_is_written` |
| Refuses a model name or a term outside these rules and does not write it empty. | `test_gate.py`: `test_model_name_outside_the_pattern_is_refused`, `test_term_with_a_full_date_or_eight_digits_is_refused` |
| **Column profiles** | |
| Refuses a profile when the null share of a column, or the rest of the null share, determines a count from 1 to `min_n - 1`. To pass, the step withholds such a share and passes one of the gate's two notes instead. The two notes are the `null_share_notes` of the gate, by default `<min_n missing` and `<min_n values`. | `test_gate.py`: `test_bad_schema_rejected` |
| Writes empty a detector hit share whose rest, the filled values without a hit, would determine a count from 1 to `min_n - 1`. The other fields of the profile entry stay. | `test_gate.py`: `test_detector_hit_share_with_a_small_rest_is_written_empty`, `test_detector_hit_share_with_no_rest_or_a_large_one_is_written` |
| Writes empty a distinct share that, with the filled values, determines 1 to `min_n - 1` distinct values or repeats. | `test_gate.py`: `test_distinct_share_pinning_a_small_count_is_written_empty`, `test_distinct_share_of_many_values_and_repeats_is_written` |
| Keeps the entry of a column whose name is on the identifier pattern list, with its distinct share and range written empty. Refuses a profile that gives a range for another column that looks identifying: a column with unique values or with detector hits. | `test_gate.py`: `test_identifying_column_in_a_profile_keeps_its_entry_without_descriptive_values`, `test_column_with_another_name_keeps_its_descriptive_values`, `test_bad_schema_rejected` |
| Writes empty a row count from 1 to `min_n - 1`. | `test_gate.py`: `test_small_row_count_of_a_profile_is_written_empty` |
| Requires table and column names in a profile to follow the pattern of column names. | `test_gate.py`: `test_profile_names_must_be_names`, `test_profile_names_on_the_pattern_are_written` |
| Accepts as a type a name on the pattern of column names, or one of the SQL type names of several words: `character varying`, `bit varying` and `double precision`. After the name, a type takes at most a length, or a precision and a scale, of up to 5 digits each in parentheses, and the words `unsigned` and `zerofill`. | `test_gate.py`: `test_profile_types_on_the_pattern_are_written`, `test_single_word_column_types_are_written_unchanged_in_a_profile_and_a_comparison` (MySQL column types), `test_postgresql_types_of_several_words_are_written_in_a_profile_and_a_comparison` |
| Accepts for `time` and `timestamp`, in place of the suffixes of the row above, a precision as in that row followed by `with time zone` or `without time zone`. Accepts for `interval` one of the 13 interval fields of PostgreSQL, such as `year to month` or `day to second`, and then a precision. | `test_gate.py`: `test_postgresql_types_of_several_words_are_written_in_a_profile_and_a_comparison` |
| Treats the several-word type forms of the two rows above as a closed list written in lower case with single spaces. Refuses any other text of several words, another spelling of these words or text after the type. Refuses a type with a list of values, such as `enum(...)` or `set(...)`, so a step passes `enum` or `set` alone. | `test_gate.py`: `test_profile_type_outside_the_pattern_is_refused` |
| **Schema comparisons** | |
| Applies the same rules to the table, column and type names of a schema comparison. A type with a list of values therefore appears in a schema comparison, as in a profile, as its bare name. | `test_gate.py`: `test_schema_diff_statuses`, `test_schema_diff_names_must_be_names`, `test_schema_diff_type_outside_the_pattern_is_refused`, `test_schema_diff_names_and_types_on_the_pattern_are_written`, `test_schema_diff_tells_types_of_several_words_apart`, `test_single_word_column_types_are_written_unchanged_in_a_profile_and_a_comparison`, `test_postgresql_types_of_several_words_are_written_in_a_profile_and_a_comparison` |
| Lets a step declare pairs whose types differ behind the same name in `differing`, such as two different lists of values behind `enum`. Declaring a pair turns its status `same` into `type_differs` and never lowers a status. Refuses a declared pair outside the comparison. | `test_gate.py`: `test_declared_pair_with_equal_types_differs`, `test_declared_pair_never_lowers_a_status`, `test_declared_pair_outside_the_comparison_is_refused` |
| **Counters and run manifest** | |
| Requires a letter in a counter key. | `test_gate.py`: `test_bad_counts_rejected` |
| Records step, commit and SHA-256 of each file in `write_run_manifest`. | `test_gate.py`: `test_run_manifest_records_each_written_file` |
| **Limits** | |
| Takes the level after `=` or `[` in a term as free text (R4). | `test_gate.py`: `test_level_of_a_coefficient_is_free_text` (pins the limit) |

### Demo

The demo, which the user runs with `poetry run python -m sci_analytics demo`, runs the gate and the sentinel end to end on synthetic data. Verified by: `test_demo.py`: `test_written_table_is_masked_and_releases_no_count_below_min_n`, `test_gate_refuses_record_tables_and_sentinel_flags_only_the_bad_step`.

### Hook trial

Before `rules --write` writes settings that turn the hook on, the command runs the hook on a harmless command and on a denied command. A failing hook trial stops `rules --write`, which then writes nothing. `rules --check` runs the same trial when the config turns the hook on, and fails on a failed trial (`rules --check`). Verified by: `test_rules.py`: `test_failed_hook_trial_refuses_the_write_and_leaves_files`, `test_broken_hook_as_a_child_process_refuses_the_write`, `test_main_write_with_failed_hook_trial`.

### `rules --check`

The user runs `poetry run python -m sci_analytics rules --check` to compare the saved settings with the settings that the deployment config gives. For its check of the import path, `rules --check` reads only file names and runs no project code.

| What it does | Verified by |
|---|---|
| Compares the project settings file, `.claude/settings.json`, whole. Reports deny rules and sandbox read paths missing from the local settings file, `.claude/settings.local.json`. | `test_rules.py`: `test_check_finds_missing_and_extra` |
| Reports `sandbox.network.allowAllUnixSockets` set to `true` in the local settings file while the sandbox is on. | `test_rules.py`: `test_check_reports_unix_sockets_opened_in_the_local_file` |
| Checks only the project settings file when the local config, `deployment.local.toml`, is missing. Notes in that case whether `SCI_ANALYTICS_LOCAL_CONFIG` is set, or that the shared config declares a deployment without a local config; the note changes no exit code. | `test_rules.py`: `test_check_notes_a_missing_local_config_without_changing_the_exit_code`, `test_check_note_of_a_deployment_declared_without_a_local_config` |
| Fails on a file that can take the place of an engine module or of another module on the import path. Such a file can be a package directory or an extension module next to an engine module. | `test_rules.py`: `test_check_reports_what_takes_the_place_of_an_engine_module_next_to_it`, `test_check_reports_a_package_directory_in_the_copy_when_the_engine_loads_from_elsewhere`, `test_check_reports_a_name_in_the_root_that_shadows_a_module_later_on_the_path`, `test_check_reports_the_engine_in_the_root_and_where_the_engine_loads_from`, `test_check_reports_a_startup_module_in_the_root`, `test_main_check_fails_on_a_shadowing_file_and_notes_where_the_engine_loads_from` |
| Fails on a module or package in the workspace root that a later entry of the import path has as well. Fails on `sitecustomize` or `usercustomize` in the root. | `test_rules.py`: `test_check_reports_a_name_in_the_root_that_shadows_a_module_later_on_the_path`, `test_check_reports_the_engine_in_the_root_and_where_the_engine_loads_from`, `test_check_reports_a_startup_module_in_the_root`, `test_main_check_fails_on_a_shadowing_file_and_notes_where_the_engine_loads_from` |
| Fails on an engine that loads from somewhere other than its copy in the workspace; without a copy, `rules --check` notes where the engine loads from. | `test_rules.py`: `test_check_reports_the_engine_in_the_root_and_where_the_engine_loads_from`, `test_main_check_fails_on_a_shadowing_file_and_notes_where_the_engine_loads_from` |
| Reads only file names for its check of the import path, and runs no project code for that check. | No test |
| Runs the hook trial when the config turns the hook on, prints the result of the trial and fails on a failed trial. Runs no hook trial when the hook is off. | `test_rules.py`: `test_main_write_with_failed_hook_trial`, `test_main_check_without_hook_prints_no_trial` |
| **Limits** | |
| Does not read user settings or managed settings. Does not report additions to the local settings file, apart from `sandbox.network.allowAllUnixSockets` set to `true` while the sandbox is on (R8, R10). | `test_rules.py`: `test_check_reports_unix_sockets_opened_in_the_local_file`, `test_check_does_not_report_additions_in_the_local_file` (pins the limit) |
| Runs in the same interpreter whose import path it checks. Does not see a planted bytecode file, an edit made in place to a module, a `.pth` file or a change made after `rules --check` ran (R8). | No test |

### Denial probe (`probe.py`)

The denial probe is not a barrier but a test, which the user runs with `poetry run python -m sci_analytics probe`. For each probed case, the probe starts a new agent session, attempts the action of the case in that session and expects a denial.

| What it does | Verified by |
|---|---|
| Starts one new agent session per probed case. | No test that the session is new. `test_probe.py`: `test_claude_command_has_no_flags_that_bypass_rules` checks the command of each case: one command, the tool of the case, no flag that bypasses the rules |
| Counts a denial only when its control call ran; a case whose attempt or control did not run is not a pass. | `test_probe.py`: `test_control_not_executed_fails_its_cases`, `test_outcomes_other_than_denial_fail`, `test_missing_local_config_is_not_a_pass`, `test_existing_path_stops_the_attempt` |
| Has cases for `Read`, `Edit`, `Write`, `Glob`, `Grep`, `Bash` and notebook edits, and for an `Edit` and a notebook edit in the results directory. Has a case for the search from the workspace root (`grep-parent`), with a planted synthetic file. | `test_probe.py`: `test_new_cases_and_their_tools`, `test_parent_search_that_returns_the_planted_text_fails`, `test_parent_search_control_needs_the_text_in_the_result` |
| Removes what its controls create and the planted file. Names a file left by a `Write` case that was not denied. | `test_probe.py`: `test_files_created_by_write_are_removed_for_controls_and_named_for_cases` |

### Human steps

The user writes the rules, runs the probe, reviews step code and decides what is committed, pushed and sent; publication is the decision of the user and the data owner. Verified by: Not enforced: no mechanism makes the user take these steps. For two of these steps, writing the rules and running the probe, the generated deny rules deny the assistant the engine commands, so that the assistant does not take these steps in the user's place (Permission rules). These deny rules match command text, and R8 states what gets past them.

## 5. One denied action

![One denied action: hook, rules, sandbox](diagrams/denied-action.svg)

The hook, the permission rules and the sandbox act separately (documented), so one denial is enough. The exception is a call that an installed mod approves (documented); R11 describes that exception. The hook returns only a denial or no decision, never an approval. The generated settings set `autoAllowBashIfSandboxed` to `false`, which keeps the sandbox from approving commands (documented). The hook, the rules and the sandbox come from one config, so a path missing from the config is missing from all three. The code of the engine calls the hook and the sandbox the second line of defense, behind the permission rules. "Second" means second in weight, not in order, as the next paragraph shows.

For shell calls the hook acts first and the sandbox acts last, when the command runs (documented). `PreToolUse` hooks run "before the permission prompt" (documented). Claude Code evaluates deny and ask rules "regardless of what a PreToolUse hook returns" (documented). A deny or ask rule therefore holds whatever the hook returns, apart from the exception that the previous paragraph names.

Unreadable input and an unreadable config end in a deny decision of the hook with exit code 0. Another error that the hook catches ends with exit code 2, which blocks the call (documented). A hook failure of the kinds listed next blocks the call only through the generated `"onFailure": "block"`, in Claude Code 2.1.295 or later (documented). The listed failures are a hook that does not start, fails before its own error handling takes over, exits with another code, times out or prints invalid JSON.

For the file tools only the rules apply. The generated settings call the hook for shell and subagent calls only. The sandbox covers shell commands (documented). `Write`, `Glob` and `Grep` rules with a path are not matched (documented). The generator writes those three kinds of rules although Claude Code does not match them (documented): the rules cost nothing and keep the existing layout of the generated rules. The cover for the file tools therefore comes from the `Read` and `Edit` rules, which Claude Code matches (documented). Claude Code applies an `Edit` rule to every built-in tool that edits files (documented). The `Read` deny rule applies to `Grep` and `Glob` as a best effort, for the directory a search names (documented).

That best effort is tied to the directory a search names. The denial probe therefore has a case for the search from the workspace root (`grep-parent`), which does not name the closed directory. The case plants a synthetic file in the intermediate directory and searches for the text of that file. The case counts as passed only when the search is denied or returns neither the text nor the name of the file. The control of the case searches for a file outside every closed zone. The result of the case is the user's to read from a probe run; this document states none.

## 6. Residual risks and gaps

This section lists what the engine does not protect against. No test closes any of these risks. Some tests pin a limit, for example `test_level_of_a_coefficient_is_free_text`; "How to read this document" says what that means.

Some parts of the working setup are not published in this repository: a scan before commit and sending, agent evals with a canary instruction, credential handling, and rules for sessions in other directories. No date is set for their publication; whether they are published depends on the interest in this repository. For this repository these parts count as gaps. "Terms" names the commands behind these parts under "working setup".

Every risk of this section assumes two facts:

- The generated rules and settings act only once the user has written the rules.
- A hook already in the settings rebuilds its own shell patterns from the config on every call. The patterns are closed programs, closed paths, secret-file names, row-level file types and engine commands, but not the prefix rules (R7) and not the `git` deny rules (R14). For those patterns the hook also works when the saved settings files are stale.

The table gives each risk its id, the boundary of section 2 it lies on, and the layers whose "Limits" column in section 4 lists the risk. "None" means that section 2 names no boundary for the risk, or that no layer lists the risk. Each subsection opens with a statement of the risk. The bullets under it say what can happen, why the layers do not stop it, what narrows it and what was tried. A risk with several themes groups these four points under each theme, so that everything about one theme stands together.

| Id | Risk | Boundary | Layers |
|---|---|---|---|
| R1 | [Step code runs on records with the user's rights, outside the sandbox](#r1-step-code-runs-on-records-with-the-users-rights-outside-the-sandbox) | B2 | Shell sandbox (Claude Code), Human steps |
| R2 | [Nothing makes a step use the gate the runner built](#r2-nothing-makes-a-step-use-the-gate-the-runner-built) | B2 | Sentinel (`sentinel.py`), Gate: threshold |
| R3 | [The sentinel matches a fixed list of names](#r3-the-sentinel-matches-a-fixed-list-of-names) | B2 | Sentinel (`sentinel.py`) |
| R4 | [The gate cannot tell a record table from an aggregate](#r4-the-gate-cannot-tell-a-record-table-from-an-aggregate) | B2 | Gate: table shape (`gate.py`), Gate: masking, Gate: other results, Demo |
| R5 | [Masking works on one table](#r5-masking-works-on-one-table) | B2, B4 | Gate: masking |
| R6 | [The gate is a library, not a file system barrier](#r6-the-gate-is-a-library-not-a-file-system-barrier) | B2 | Shell sandbox (Claude Code), Step runs (`runner.py`), Gate: table shape (`gate.py`), Gate: other results |
| R7 | [Some commands run without a prompt](#r7-some-commands-run-without-a-prompt) | B2, B3 | Permission rules (`rules.py`), Shell sandbox (Claude Code) |
| R8 | [The ask rules for the safeguard files name two tools only](#r8-the-ask-rules-for-the-safeguard-files-name-two-tools-only) | B3 | Permission rules (`rules.py`), Hook (`hook.py`), `rules --check`, Human steps |
| R9 | [Shell cover is thin outside the sandbox list](#r9-shell-cover-is-thin-outside-the-sandbox-list) | B1 | Permission rules (`rules.py`), Hook (`hook.py`), Shell sandbox (Claude Code) |
| R10 | [The database has no boundary of its own in this repository](#r10-the-database-has-no-boundary-of-its-own-in-this-repository) | B1 | Data out of reach, Shell sandbox (Claude Code), `rules --check` |
| R11 | [The probe is a sample, and other tools are outside](#r11-the-probe-is-a-sample-and-other-tools-are-outside) | B1 | Hook (`hook.py`), Denial probe (`probe.py`) |
| R12 | [Injected instructions are not detected](#r12-injected-instructions-are-not-detected) | B2 | None |
| R13 | [The user's own actions are outside every layer](#r13-the-users-own-actions-are-outside-every-layer) | None | Data out of reach, Shell sandbox (Claude Code), Human steps |
| R14 | [A commit, sending and publication have no check in this repository](#r14-a-commit-sending-and-publication-have-no-check-in-this-repository) | B4 | Permission rules (`rules.py`), Human steps |

### R1. Step code runs on records with the user's rights, outside the sandbox

The assistant writes step code, and the runner executes it on records with the user's rights, outside the sandbox.

- **What can happen.** At run time nothing stops a network connection, a database write or a file write the sentinel does not know.
- **Why the layers do not stop it.** The assistant can start an allow-listed runner without a prompt.
  - Nothing enforces the user's review.
  - This repository ships `run_step` in `runner.py` but no runner of its own, so nothing in this repository runs the sentinel before a step; a deployment's runner can call the sentinel.
- **What narrows it.** The user's review of step code is the control. Because of the allow-listed runner, the review has to come before the code is saved.

### R2. Nothing makes a step use the gate the runner built

A step can write results with a gate that the step builds itself, or with no gate, instead of the gate the runner built. Only some of these ways leave a sign.

- **What can happen.** A step can build a gate of its own with a lower threshold.
  - A changed masking method, a gate in another process or results directory, and a file written without the gate leave no sign.
- **Why the layers do not stop it.** The sentinel does not see a change of the gate made through `setattr`, `vars()`, `__dict__`, `getattr` or `del`.
  - The sentinel does not see an augmented assignment to a plain name or to a subscript, as in `name += x` or `vars(gate)['name'] += x`: `test_gate_change_through_setattr_vars_dict_or_del_is_not_seen` (pins the limit).
  - The sentinel does not see a subclass of an alias of `Gate` that no plain assignment binds, as in `G = type(gate)` followed by `class Mine(G)`. A plain alias such as `G = Gate` is reported where it is bound: `test_own_gate_and_floor_switch_are_reported`.
  - The run manifest does not compare `min_n` with the config; that comparison is left to the reader of the manifest.
- **What narrows it.** The sentinel reports by name a gate that the step builds itself (R3). The sentinel also reports a subclass of `Gate` and an assignment to any attribute of `Gate` (`Gate._suppress = ...`).
  - The sentinel reports an assignment to an attribute of any other object named like a member of `Gate` or a top-level name of the gate module. Examples are `gate.min_n = 1`, `gate._suppress = ...` and `gate_module.MAX_ROWS = ...`. The sentinel reports an augmented assignment to any of these attributes in the same way, as in `gate.min_n += 1`. The sentinel reads both name lists from the gate's source.
  - The runner's run manifest covers each file that a gate in the runner's process wrote into its results directory since the runner last called `reset_written`. For each such file the manifest records the `min_n` that the writing gate had when it wrote, or a lower one that an earlier entry recorded for the same bytes. A threshold other than the config's therefore shows in the manifest also when it is 10 or more, and below 10 the entry also carries the below-floor mark.

### R3. The sentinel matches a fixed list of names

The sentinel matches a fixed list of names, so step code that reaches a banned callable or module another way passes.

- **What can happen.** The sentinel misses a bare `print` or `open`, used without a call: passed as an argument, returned or kept in a container.
  - The sentinel misses `p = open`: `open` is banned only when called for writing, so a name bound to it is not reported.
  - The sentinel misses a name rebound after its import, `getattr`, `globals()` and a dynamic import, so a banned callable or a banned module reached through them passes.
  - The sentinel misses unlisted writers, network modules and process starts.
  - A module that the step imports from outside the package the sentinel is given is not checked, because the sentinel reads only the `.py` files of that package.
  - A file-writer module can open files for writing and call `write_text` and `write_bytes`, and the sentinel does not report these calls: `test_file_writer_may_write_files_and_nothing_else` (pins the limit).
- **Why the layers do not stop it.** The sentinel matches a fixed list of names in the source and does not run the code, so the sentinel sees no value that a name takes at run time.

### R4. The gate cannot tell a record table from an aggregate

The gate checks the shape of what a step writes, so single-record values and counts from 1 to `min_n - 1` can pass in several ways.

The cases fall under these themes: labels, dates, identifier names, other text, counts and shares, single values, zeros and partners, models.

- **Labels.**
  - *What can happen:* A grouping by a fine column (an age in years, free text) publishes single-record values without an error.
    - A masked row keeps its labels, unless the step names the dimension in `mask_labels`, and shows that from 1 to `min_n - 1` records have them.
  - *Why the layers do not stop it:* Masking hides counts and measures; masking hides labels only in dimensions that the step names in `mask_labels`.
- **Dates.**
  - *What can happen:* A date in a form other than a full date passes.
    - A date of a declared code shape passes in that code's column (`[masking] date_like_codes`).
    - A full date passes in a visible row when the label belongs to a dimension that the step names in `date_dims`.
  - *Why the layers do not stop it:* The gate cannot tell a date of a declared code shape from a code.
    - A `date_like_codes` entry is an edit of the config. The generated ask rules cover an edit of the config through the file tools, and Claude Code applies their `Edit` rules to redirect targets and to some file commands of the shell as well (documented), as R8 states.
  - *What narrows it:* The gate refuses a full date written with digits and separators in any row. The exception is a visible row whose label belongs to a dimension that the step names in `date_dims`. The other date forms above pass.
- **Identifier names.**
  - *What can happen:* Identifier names outside the identifier pattern list pass.
  - *Why the layers do not stop it:* The identifier pattern list holds the built-in English names and, for a gate built with `Gate.from_deployment()`, the names of `[scan] id_fields`. A gate built directly with `Gate()` uses the pattern passed to it, or the built-in English names when no pattern is passed. A passed pattern takes the place of the built-in names, also in `Gate.from_deployment()`. A gate built with `Gate()` never gets the names of `[scan] id_fields`.
- **Other text.**
  - *What can happen:* Text other than table labels also passes unmasked, each kind of text under its own rules.
    - A model name of up to 120 characters can be a descriptive sentence, and a term has up to 120 characters. The level of a term is free text: `test_level_of_a_coefficient_is_free_text` (pins the limit).
    - A date with other separators passes in a model name or a term, for example `2024:03:14` or `2024_03_14`. For the underscore form in a term: `test_underscore_date_in_a_term_and_digit_runs_in_counter_keys_and_result_names_pass` (pins the limit).
    - Counter keys and result file names pass as they are: `test_underscore_date_in_a_term_and_digit_runs_in_counter_keys_and_result_names_pass` (pins the limit).
    - A pivoted table can still put values shaped like names in its headers, because the gate asks of column names only that they are names (`test_column_names_must_be_names`).
    - The names of identifying columns are written in profiles, since a profile describes every column.
  - *What narrows it:* Neither a model name nor a term may hold a full date or 8 or more digits in a row. Names in profiles and schema comparisons follow the pattern of column names, and their types follow the type pattern.
    - Column names must be names, and counter keys need a letter.
    - In a profile, the gate writes the distinct share and the range of a column with an identifying name empty.
- **Counts and shares.**
  - *What can happen:* A measure that holds a second count is written without a check of its own when the step does not name it in `count_measures`. Such a measure can give a count from 1 to `min_n - 1`.
    - A `_pct` share whose base the step does not name in `share_bases`, or a share under another name, is written without a check of its own.
    - The gate does not mask what `write_counts` writes.
    - Fabricated counts pass: the gate does not check that a count was computed from records, so a whole non-negative number that a step writes into the count column passes as a count.
  - *Why the layers do not stop it:* The gate masks a measure that holds a second count by its own value only when the step names it in `count_measures`. The gate checks a `_pct` share only when the step names its base in `share_bases`.
- **Single values.**
  - *What can happen:* A maximum is one record's value, and a column range is two records' values.
- **Zeros and partners.**
  - *What can happen:* When a reader knows from elsewhere which cells are zero, the total of a line determines a small cell that stands among zeros in that line. This holds under each of the gate's masking rules.
    - A line with a single cell stays without a partner: `test_limit_a_masked_cell_in_a_line_of_one_cell_stays_without_a_partner` (pins the limit).
    - Two masked cells can sum to a count from 1 to `min_n - 1`: two small cells, or a small cell and a zero. For a reader who has the line total, the line total less the visible cells then gives that sum. The zero is one that the step puts in `extra_mask` or one that the gate masks as a partner. For this limit: `test_masked_zero_counts_as_a_partner_of_the_count_column` (pins the limit), `test_lone_masked_cell_among_zeros_gets_a_zero_partner` (pins the limit).
  - *Why the layers do not stop it:* A zero cell stays visible unless a masked cell needs it as a partner.
  - *What narrows it:* A masked cell with no other non-zero cell in its line gets a zero cell as its partner.
    - The mask of `joined`, the rule that `write_table` always uses, holds every cell that either of the two masking rules `nonzero` and `zero_partners` masks.
    - The next statement on the `joined` mask compares the masking rules and is not a protection of its own.
    - Against an attacker who uses only the visible cells and the line totals of one table, the `joined` mask reveals no cell that `nonzero` or `zero_partners` keeps hidden. This holds whether the zeros are known from elsewhere or not, and it follows from how the mask is built.
    - A small cell among zeros known from elsewhere stays determined under each masking rule, `joined` included.
    - The statement on the `joined` mask does not hold against someone who combines several tables.
    - The tests use an attacker who works only from the equations that the visible cells and line totals give: `test_joined_rule_on_random_tables_with_zeros_is_not_worse_than_either_rule`.
  - *What was tried:* An attacker who also uses the fact that counts are not negative, and solves a linear program, determines more masked cells than an attacker who uses the equations alone. This was measured once on synthetic tables, and no test of this repository uses a linear program.
- **Models.**
  - *What can happen:* For a model the gate checks total counts, not the group behind one coefficient.

### R5. Masking works on one table

Masking hides small counts within one table, not across published tables.

- **What can happen.** A small count that neither of two published tables shows can show when one table is subtracted from the other.
- **Why the layers do not stop it.** Masking works on one table.
  - Masking is a threshold rule, not a formal privacy guarantee and not a decision that a result may be published.
- **What narrows it.** Hiding such a count is the step author's task, with `extra_mask`.

### R6. The gate is a library, not a file system barrier

The gate is a library that checks only its own writes, so a process outside the sandbox that does not call the gate can still write in the results directory. A swapped link, a placeholder at the path of the results directory and the exception text of a failing step are outside what the gate checks. The run manifest is a record, not proof.

- **Processes that do not call the gate.**
  - *What can happen:* Commands excluded from the sandbox can still write in the results directory (documented; tried once: Linux, Claude Code 2.1.347, native install). Among these commands are the runner and the step code it runs.
    - Any shell command can still write there when the sandbox is off or does not start.
    - Any other process of the user can still write there.
  - *What narrows it:* The generated rules deny edits in the results directory to the assistant's file tools. With the sandbox on, the settings close the results directory to writes of sandboxed commands.
    - Both act once the user has written the rules, and Claude Code enforces both (documented).
- **Links.**
  - *What can happen:* The gate does not see a link swapped in between the check and the write, nor a hard link to a file outside.
  - *Why the layers do not stop it:* The gate checks links on the path of its own writes only when it writes.
    - The documentation does not say whether the entry on the sandbox list holds on a results directory that is a link (not tried).
- **Placeholder.**
  - *What can happen:* On Linux, while the results directory does not exist, the sandbox enforces the write denial for that path with a placeholder (documented). The placeholder is an empty file that the sandbox puts at the path for the duration of each sandboxed command (documented).
    - On Linux, a step can fail to create the results directory while a sandboxed command runs and the directory does not exist (documented). A placeholder left by a killed session has the same effect (documented).
    - `rules --write` does not create `.venv`, which the sandbox list also names, so the same placeholder can stand in the place of `.venv`.
  - *What narrows it:* The documentation says two things about an entry on the sandbox list for a path that does not exist. One passage says that such an entry has no effect until the path exists (documented). Another passage describes the placeholder above (documented). With the results directory in place neither passage applies, so `rules --write` creates a missing results directory before it writes the settings.
    - When a file stands at that path, such as a placeholder left by a killed session, `rules --write` writes nothing.
- **Manifest.**
  - *What can happen:* The run manifest is a plain file with a commit supplied by the caller: a record, not proof.
    - In a long-lived process the list of writes only grows. The gate module keeps one process list of the writes of every gate in memory for the life of the process and never trims it.
    - `reset_written` empties the list that one gate keeps of its own writes and moves that gate's starting point in the process list, without shortening the process list. The process list fits a runner that ends after a step, not a long-lived server.
- **Exception text.**
  - *What can happen:* An exception text of a failing step can quote a value.
    - A class built at run time and stored in its module under a computed name still shows that name: `test_computed_class_stored_in_its_module_under_its_name_shows_the_name` (pins the limit).
  - *Why the layers do not stop it:* Whether a deployment's runner uses `run_step` is the deployment's matter.
  - *What narrows it:* `run_step` keeps a step's output and full trace in a log in the intermediate directory and returns only exception types and places in the code.

### R7. Some commands run without a prompt

Commands on the generated allow list ask nothing, and neither do Claude Code's read-only commands (documented); some of these commands run code the assistant wrote or print what git stores. Some other commands meet no rule, so the permission mode decides.

- **Tests.**
  - *What can happen:* `poetry run pytest` is on the allow list, so it runs any test file or `conftest.py` the assistant wrote.
    - Sandboxed commands may write in the workspace (documented). A test can therefore leave code that the runner, started outside the sandbox, later imports, for example in an engine or step module (R1).
  - *Why the layers do not stop it:* The generated allow list asks nothing.
  - *What narrows it:* When the sandbox runs, the tests run inside it. The runner is the only exclusion, the retry outside is forbidden, and the processes a command starts stay inside (documented).
- **Read-only commands.**
  - *What can happen:* `git show`, `git log -p` and `git diff` print anything that ever entered the object store.
  - *Why the layers do not stop it:* Claude Code's read-only commands `ls`, `cat`, `grep`, `find` and read-only `git` ask nothing (documented).
    - The sandbox list does not include `.git`.
- **Dependencies.**
  - *What can happen:* `poetry -C . install`, `poetry self add` or `pip` through `poetry run` only go the usual permission way: these commands meet no rule, so the permission mode decides. A dependency added in another way runs later in the runner.
  - *Why the layers do not stop it:* The shell rules for Poetry are prefix rules. A virtual environment outside the workspace has no entry on the sandbox list.
  - *What narrows it:* `poetry install`, `poetry lock`, `poetry sync`, `poetry add`, `poetry remove` and `poetry update` ask. An edit of `pyproject.toml` or `poetry.lock` through the file tools asks.
    - With the sandbox on, the settings also close `.venv` in the workspace to writes of sandboxed commands, so the user installs dependencies from the user's own terminal.
  - *What was tried:* A write of a sandboxed command to `.venv` in the workspace was refused (documented; tried once: Linux, Claude Code 2.1.346, native install).
- **Interpreter.**
  - *What can happen:* `poetry run python x.py` meets no rule, so the permission mode decides.
  - *Why the layers do not stop it:* The interpreter ban names `poetry run python -c` and `poetry run python -i`, among other forms, and not `poetry run python` with a script file. The interpreter ban is a prefix rule, and such a rule "isn't a security boundary around the program" (documented).
- **Modules.**
  - *What can happen:* An allow-listed module, such as the runner, still runs without a prompt when its file is edited after the rules were written (R8).
    - A saved allow rule outlives its module. A file created again under that name therefore runs without a prompt, until the user writes the rules again.
  - *Why the layers do not stop it:* The generator checks that the file of a module exists, not what the file holds. The runner's sandbox exclusion is generated whether its module exists or not.
  - *What narrows it:* The runner, further configured modules and the `closed` command get their allow rule only when the module's file lies in the workspace as the rules are generated.
    - This repository does not publish the `closed` module, so in this repository the `closed` command has no allow rule.
    - `rules --check` reports an allow rule without its module as extra, and a module without its rule as missing.

### R8. The ask rules for the safeguard files name two tools only

A safeguard file can change without a prompt in ways that the ask rules for the safeguard files do not reach.

- **Ask rules.**
  - *What can happen:* A shell command that the `Edit` rules do not reach can change a safeguard file, such as the config, the hook file or an engine module, without a prompt. Code started by an allow-listed command can do the same.
  - *Why the layers do not stop it:* The generated ask rules for the safeguard files name two tools only, `Edit` and `Write`.
    - Separately, Claude Code applies those `Edit` rules to redirect targets and to some file commands of the shell (documented); other shell commands are not covered.
  - *What narrows it:* One pair of ask rules covers the whole engine package in the workspace (`/sci_analytics/**`), whatever files it holds, `hook.py` included.
    - Further pairs cover `sitecustomize.py` and `usercustomize.py` in the workspace root and every `.pth` file in the workspace.
- **Config.**
  - *What can happen:* `SCI_ANALYTICS_CONFIG` and `SCI_ANALYTICS_LOCAL_CONFIG` select other config files.
    - When the local config (`deployment.local.toml`) is missing and the shared config sets `[hook] without_local_config = true`, the hook drops the vault and extra-path rules. A command on the vault or an extra path then gets no denial and no warning from the hook.
    - A shared config selected through `SCI_ANALYTICS_CONFIG` can carry that key.
  - *Why the layers do not stop it:* No rule or hook looks at variables (R13).
  - *What narrows it:* Without the local config the hook denies every shell command, unless the shared config sets `[hook] without_local_config = true`. That key next to an existing local config is a config error.
- **Import path.**
  - *What can happen:* Besides an edit of the module, a file can take an engine module's place without changing the module. Such a file is a package directory of the same name next to the module or a module of the same name earlier on the import path. A start-up file or a planted bytecode file can take that place as well.
  - *Why the layers do not stop it:* An engine installed outside the workspace has no ask rule.
    - `rules --check` detects and does not block. `rules --check` runs in the same interpreter whose import path it checks. `rules --check` does not see a planted bytecode file, an edit made in place to a module, a `.pth` file or a change made after it ran.
    - With `PYTHONSAFEPATH=1` from the generated settings, the interpreter does not import the engine from the current directory, so the engine must be installed in the environment. An engine installed outside the workspace has no ask rule, as the first point says. The variable acts only once the user has written the rules, and only in Claude Code sessions, not in the user's own terminal.
  - *What narrows it:* The generated settings set `PYTHONSAFEPATH=1` in their `env` key for the assistant's commands. The interpreter then does not put the current directory or the script's directory first on the import path.
    - `rules --check` fails on a package directory or an extension module next to an engine module. `rules --check` fails on a module in the workspace root that shadows one later on the import path.
    - `rules --check` fails on `sitecustomize` or `usercustomize` in the root, and on an engine that loads from somewhere other than its copy in the workspace.
  - *What was tried:* In one trial a sandboxed command read `PYTHONSAFEPATH` from the `env` key (tried once: Linux, Claude Code 2.1.347, native install).
    - In the runner, which is excluded from the sandbox, the same trial saw `PYTHONDONTWRITEBYTECODE`, which the same `env` key sets, take effect, so the key reached the runner (tried once: Linux, Claude Code 2.1.347, native install).
    - The trial did not observe `PYTHONSAFEPATH` in the runner: the trial read that variable only in the sandboxed command.
- **Other files.**
  - *What can happen:* An edit of an agent definition or of `.mcp.json` meets no ask rule of the engine.
  - *Why the layers do not stop it:* Agent definitions and `.mcp.json` have no ask rule.
  - *What narrows it:* Agent definitions and `.mcp.json` are protected paths, which prompt in the manual and `acceptEdits` modes and go to the classifier in auto mode (documented).
- **Engine commands.**
  - *What can happen:* A quoted or split command word, or a script that calls the engine's functions, gets past the deny rules for `rules --write`, `probe` and `machine` (inferred).
  - *Why the layers do not stop it:* The deny rules for `rules --write`, `probe` and `machine` match command text. As permission rules they act, like the ask rules, only once the user has written the rules.
- **Modes.**
  - *What can happen:* A call that no rule names runs without a prompt in `bypassPermissions` mode and goes to a classifier in auto mode (documented). Examples are an edit of a step module and a shell command without a rule. The generated settings turn `bypassPermissions` mode off and leave auto mode available, as the points under *Why the layers do not stop it* and *What narrows it* say.
    - A mod can approve some calls that a deny rule refuses, with the exceptions that R11 gives (documented).
  - *Why the layers do not stop it:* The generated settings do not turn auto mode off.
    - Whether another settings file can undo the setting that turns `bypassPermissions` mode off is neither tested nor tried. `test_bypass_permissions_mode_is_disabled_in_project_settings` checks only that the key is written, and no trial set the key elsewhere.
  - *What narrows it:* Deny and ask rules hold in every mode, `bypassPermissions` included (documented).
    - The generated settings turn `bypassPermissions` mode off, which holds only once the user has written the rules. `permissions.disableBypassPermissionsMode` is accepted in any settings file and overrides `--dangerously-skip-permissions` (documented).

### R9. Shell cover is thin outside the sandbox list

Where the sandbox does not act, the shell rules and the hook stop a shell command by its text. A command that reaches a closed path without that path or a closed pattern in its text therefore passes them. The sandbox does not act on paths outside the sandbox list, on the runner, or when the sandbox is off or cannot start.

- **Command text.**
  - *What can happen:* For the vault and the other absolute closed paths, a relative path, a `cd` before the command, a variable or a script that holds the name matches no shell rule and no hook pattern.
  - *Why the layers do not stop it:* Shell rules and the hook match command text and resolve no links.
    - Claude Code applies `Read` deny rules to some file commands it recognizes (documented); the rest is left to the sandbox, for the paths on its list.
  - *What narrows it:* The shell rules match the intermediate directory in two forms: its name followed by a slash, and its name after the workspace directory name. An extra path is also matched by its last name when no other closed path or the workspace path contains that name.
    - The hook rebuilds its shell patterns from the config on every call (section 4, Hook).
    - With the sandbox on and a local config, the local settings file lists the vault as unreadable to sandboxed commands, whatever the command text (documented).
- **File types.**
  - *What can happen:* The shell rule of a row-level file type does not match a file name of the type that any other character follows. The characters that the rule accepts stand below, under *What narrows it*.
    - A dump elsewhere than the workspace and `/tmp`, for example in the home directory, has no rule for the file tools, only the shell rule on its file name.
    - A file of records of a type that results also use (CSV, JSON) is closed only by its place: the vault, the intermediate directory or an extra path.
  - *Why the layers do not stop it:* File types that results also use (CSV, JSON) cannot be on the list of row-level file types.
    - The `Read` and `Edit` rules for row-level file types cover the workspace and `/tmp`; the workspace rules, which open with `**/`, are relative to the current directory (documented).
    - On Linux the leading `**/` of the `Edit(**/<type>)` deny rule does not limit writes of sandboxed commands (inferred). The reason is that a sandbox wildcard works on Linux only after the first directory name of the full path.
    - The documentation says that `Edit` deny rules join the sandbox's write list, but not how a pattern with a leading `**/` is translated.
    - The probe has two notebook cases, one on the intermediate directory and one on the results directory, and none on a row-level file type.
  - *What narrows it:* A row-level file type has a shell rule that matches a file name of the type in two places. The places are the end of the command and before a space, a separator, a closing parenthesis or a quote.
    - In the hook, a wildcard inside a pattern spans any text: `test_row_level_file_types_have_edit_shell_and_sandbox_rules` (pins the limit). Claude Code matches such a wildcard in the same way (documented).
    - A command that holds `dump_` and, anywhere later, `.sql` is therefore denied, also when the two belong to different words.
    - `Read` and `Edit` deny rules are merged into the sandbox configuration, so with the sandbox on, the `Read` deny rule of each row-level file type also reaches shell commands (documented).
    - The sandbox list also names the types in the workspace (`./type` and `./**/type`). A wildcard works on Linux after the first directory name of the full path (documented).
    - A `Read` deny rule does not cover `NotebookEdit` (documented), so the generator also writes an `Edit` deny rule for these types. An `Edit` deny rule covers every built-in tool that edits files (documented).
    - The `Edit` deny rules for row-level file types reach the settings when the user writes the rules.
- **Reads outside.**
  - *What can happen:* Under the block on reads outside the working directories, a top-level directory outside the documented list, such as a data disk mounted elsewhere, stays readable to sandboxed commands. The documented list stands below, under *What narrows it*. The runner, outside the sandbox, reads as it would without the block.
  - *Why the layers do not stop it:* `[rules] block_reads_outside_workspace` is off by default.
    - Read exceptions (`allowRead` entries) from repository settings do not count under the block (documented), so tools installed in the home directory and other directories need user or managed settings.
  - *What narrows it:* A deployment can set `[rules] block_reads_outside_workspace`. After the user writes the rules, the settings then hold Claude Code's block on reads outside the working directories.
    - The file tools then refuse such reads in every mode (documented).
    - With the sandbox on, sandboxed commands lose read access to the home directory and to `/home`, `/root`, `/mnt`, `/media`, `/run/media`, `/srv`, `/Users` and `/Volumes` (documented).
- **Platforms.**
  - *What can happen:* The sandbox does not exist on native Windows (documented). With `[sandbox] required = false`, commands run without the sandbox when the sandbox cannot start (documented).
- **Sandbox enforcement.**
  - *Why the layers do not stop it:* No pytest test or probe case checks sandbox enforcement, because a probe attempt is denied before it reaches the sandbox.
  - *What was tried:* Three manual trials on Linux tried parts of sandbox enforcement (section 4, Shell sandbox).

### R10. The database has no boundary of its own in this repository

The engine leaves the database to the shell rules and the sandbox, and a sandbox without the seccomp filter may let a command reach the database (not tried).

- **What can happen.** Where the seccomp filter is missing, a sandboxed command can reach a database or another service on a Unix socket it can see (not tried).
- **Why the layers do not stop it.** The engine adds no control on the side of the database. The assistant is kept from the database by the closed programs in shell rules, which match command text (R9), and by the sandbox's network isolation, on Linux and WSL2 (documented).
  - The documentation describes the seccomp filter behind the refusal of Unix sockets as optional, and describes how to install the filter where it is missing (documented).
  - `sandbox.network.allowAllUnixSockets` set to `false` in the project settings file does not override a `true` in the local settings file or in managed settings (documented).
  - `rules --check` does not test whether the filter is present; `rules --check` prints a note on the filter, as stated below.
  - Read-only accounts, vault encryption and credentials belong to the deployment.
- **What narrows it.** The generated settings set `sandbox.network.allowAllUnixSockets` to `false` (`test_sandbox_keeps_unix_sockets_closed`). `false` is the default, and the project setting overrides a `true` in user settings (documented).
  - `rules --check` reports a `true` in the local settings file, `.claude/settings.local.json` (`test_check_reports_unix_sockets_opened_in_the_local_file`).
  - With the sandbox on, `rules --check` prints a note on the filter that gives the command `grep Seccomp /proc/self/status` for a check in a sandboxed command (`test_sandbox_keeps_unix_sockets_closed`). In the output of that command, a `Seccomp:` value of 2 means that a filter is on.
- **What was tried.** Creating a Unix socket in a sandboxed command was refused with "Operation not permitted" (documented; tried once: Linux, Claude Code 2.1.346, native install).
  - The refusal needed no extra package (tried once: Linux, Claude Code 2.1.346, native install; not documented).
  - The trial did not cover WSL2, other versions or other installs (not tried).

### R11. The probe is a sample, and other tools are outside

The denial probe tests a sample of cases, and other tools, installed mods and subagents each leave a gap of their own.

- **Probe.**
  - *What can happen:* A call outside the chosen cases, on another path, in another version or in a session started elsewhere, is not tried by the probe. A `Write` case that is not denied leaves a file, which the probe names.
  - *Why the layers do not stop it:* The probe covers `Read`, `Edit`, `Write`, `Glob`, `Grep`, `NotebookEdit` and `Bash` on chosen paths, and the search from the workspace root (`grep-parent`), in one version of one agent.
    - The probe does not cover a session started elsewhere.
    - The probe does not say which layer denied.
- **Other tools.**
  - *What can happen:* No generated rule and no hook matcher names an MCP tool. An MCP tool with its own file or database access therefore has no rule in this repository.
    - On Windows, Claude Code's PowerShell tool is outside the generated shell rules and the hook: `test_settings_leave_auto_mode_on_and_powershell_outside_the_rules_and_the_hook` (pins the limit).
    - A chat client without project settings has no layer at all.
- **Mods.**
  - *What can happen:* An installed mod can approve a call that a hook blocked and some calls that a deny rule refuses (documented).
    - Rules do not stop a tool call a mod makes itself (documented).
  - *What narrows it:* The documentation says that a mod cannot approve such calls in a session that has managed settings, a `managed-mcp.json` file, or a Team or Enterprise login as its credential (documented). A session on an API key or a long-lived token has no such login.
- **Subagents.**
  - *Why the layers do not stop it:* The hook's subagent check only requires that the call names a model.
  - *What narrows it:* Hooks from settings also run inside subagents, and a subagent runs with the session's permission rules (documented).
  - *What was tried:* No probe case runs a tool call inside a subagent, and no trial of one is recorded.

### R12. Injected instructions are not detected

The engine has no detector for injected instructions, and results carry free text back to the assistant.

- **What can happen.** An injection that leads the assistant to write a leaking step ends as step code that runs on records (R1).
  - Results carry free text the assistant reads: table labels, model names and terms, up to 120 characters each. A model name may be a descriptive sentence.
- **What narrows it.** Column names of a table and the names in profiles and schema comparisons are limited to names of up to 64 characters. That limit narrows the channel of free text but does not close it.

### R13. The user's own actions are outside every layer

No layer stops the user's own actions, and a secret in the environment of the session can reach commands outside the sandbox.

- **The user's own actions.**
  - *What can happen:* Records pasted into the chat, a vault left open, a hurried approval and a program run as the same operating system user are outside every layer.
    - Whatever once reached the assistant stays in local session transcripts and with the provider (documented).
- **Secrets.**
  - *What can happen:* A secret in the environment of the Claude Code session, such as a database password the runner reads from a variable, reaches every shell command outside the sandbox. `echo` prints such a secret without a prompt (documented).
    - The runner, excluded from the sandbox, keeps the variables that the sandbox settings list.
    - Every command keeps the listed variables when the sandbox does not start.
  - *Why the layers do not stop it:* No rule or hook looks at variables.
    - A secret under another name than the engine's names is not listed.
  - *What narrows it:* With the sandbox on, the generated settings list the names of the environment variables that hold the database account names, the database passwords and the pseudonymization key. The listed variables carry the engine's names. The settings hold the names of the variables, never their values. The sandbox unsets the listed variables before each sandboxed command (documented).
    - The list reaches the settings when the user writes the rules.
  - *What was tried:* A variable from the list, set in the session, was unset in a sandboxed command (documented; tried once: Linux, Claude Code 2.1.347, native install).
    - The same variable still reached the runner (tried once: Linux, Claude Code 2.1.347, native install; not documented). The documentation says that the setting touches sandboxed commands only. That the excluded runner keeps the variables follows from that scope and is not stated in the documentation.

### R14. A commit, sending and publication have no check in this repository

Beyond the generated `git` rules, which miss some forms of a forced push and of a hard reset, a commit, sending and publication rest on the decisions that B4 describes.

- **What can happen.** A forced push with `-f` inside a short-option cluster, as in `-uf`, or with a plus inside a refspec, as in `main:+main`, reaches only the ask rule for `git push`: `test_forced_push_forms_the_deny_rules_still_miss` (pins the limit).
  - A forced push through `--git-dir`, an alias or the git configuration meets no rule, and neither does a plain push after `git -C`, so the permission mode decides: `test_forced_push_forms_the_deny_rules_still_miss` (pins the limit).
  - A hard reset through an alias, a shell wrapper such as `sh -c`, a variable, or after `--git-dir`, `--no-pager` or `--work-tree` meets no rule, so the permission mode decides: `test_reset_forms_the_rules_still_miss` (pins the limit).
  - A hard reset with an abbreviated option, `--har`, reaches only the ask rule for `git reset`: `test_reset_forms_the_rules_still_miss` (pins the limit).
- **Why the layers do not stop it.** A commit, sending and publication have no check in this repository. The scan before commit and sending is one of the parts of the working setup that this repository does not publish, as the start of section 6 says.
  - The forms of a forced push and of a hard reset above follow from the documented matching of shell rules, which the tests reproduce (documented).
- **What narrows it.** The user decides what is committed, pushed and sent; publication is the decision of the user and the data owner.
  - The generated rules ask before `git push`, `git merge`, `git checkout -b`, `git reset`, `git stash` and `git rebase`.
  - The generated rules deny a forced push and a hard reset in the forms that section 4 lists, also after `git -C` or `git -c`.

