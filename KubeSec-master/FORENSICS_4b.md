# Activity 4.b: Forensics Integration (10 methods)

## Status
Complete. 10 methods are instrumented, and the logging runs end to end on sample manifests and on fuzzer-style bad input. The scan results are identical to the original, uninstrumented code (checked by comparing `runScanner` output before and after the change).

## What forensics means here
Every instrumented method writes to one append-only log, `forensics.log`, through a shared logger (`forensics_logger.py`). Each line records the time, the level, `module.method:line`, and an event tag (`START`, `END`, `REJECT`, `SECRET_FOUND`, `BAD_INPUT`, ...). After a bad scan or a crash, the log shows which files were read, why each was accepted or skipped, what was found, and what input caused a failure.

**Secrets never reach the log.** SLI-KUBE's job is to find hard-coded passwords, so a naive log would become a second copy of them. `scanForSecrets` logs only key names and counts, never values, and `readBashAsStr` logs only how many characters it read. The demo files contain a password and a username, and `grep` finds each of them 0 times in `forensics.log`.

## The 10 methods

**Group 1: the path one file takes through a scan**

| # | File | Method | What it logs |
|---|------|--------|--------------|
| 1 | `scanner.py` | `runScanner` | target folder, YAML files found, each file scanned/skipped, totals, SARIF result count, elapsed time |
| 2 | `parser.py` | `loadMultiYAML` | file opened, missing-file check, documents loaded, **parse errors with line and column** (originally the code only printed `skipping`) |
| 3 | `parser.py` | `checkIfValidK8SYaml` | the accept/reject decision **and the reason** (forbidden `kind`, or missing `apiVersion`/`kind`) |
| 4 | `scanner.py` | `scanSingleManifest` | which branch ran (K8s / Helm), secret and taint counts, and any failure in the `yq` line-number lookup |
| 5 | `scanner.py` | `scanForSecrets` | keys scanned, and each key flagged as a username/password/key secret (values withheld) |

**Group 2: methods the 4.a fuzzer targets**, instrumented so the log explains each fuzzer crash

| # | File | Method | Fuzzer result (4.a) | What it logs |
|---|------|--------|---------------------|--------------|
| 6 | `scanner.py` | `getItemFromSecret` | `AttributeError` | input type and position; `BAD_INPUT expected=dict got=str` before the crash |
| 7 | `graphtaint.py` | `constructHelmString` | `ValueError` | input type and length; `BAD_INPUT expected=3-item tuple` before the failed unpack |
| 8 | `graphtaint.py` | `readBashAsStr` | `FileNotFoundError` | path and whether it exists; `READ_FAILED` with the error type; characters read (never the contents) |
| 9 | `scanner.py` | `scanForTruePID` | `FileNotFoundError` | path and whether it exists; `HOSTPID_TRUE` with the line number; findings count |
| 10 | `scanner.py` | `scanForHostAliases` | `FileNotFoundError` | path and whether it exists; `HOST_ALIASES_FOUND` with the entry count and line number; findings count |

## How to identify the implementation
- New file: `forensics_logger.py`
- Every added line ends with the comment `# FORENSICS (4.b)`. To find them all, run `grep -n "FORENSICS (4.b)" parser.py scanner.py graphtaint.py` (12 in parser.py, 27 in scanner.py, 11 in graphtaint.py).
- Evidence: `forensics.log` (demo run), `fuzz_forensics.log` (fuzzer run), `run_output.txt`, `screenshots/forensics_run.png`, `screenshots/fuzz_forensics_integration.png`
- Demo inputs in `FORENSICS_DEMO/`: a privileged pod using plain HTTP, a Secret with a hard-coded username and password, a pod with `hostPID: true` and `hostAliases`, a ConfigMap plus the shell script that applies it, a malformed YAML file, and a non-Kubernetes Ansible file
- `forensics_bad_inputs.py` feeds the same kinds of bad input the fuzzer produces into methods 6–10

## How to replicate
```bash
pip install ruamel.yaml==0.17.21 sarif-om jschema-to-python numpy pandas
# SLI-KUBE shells out to mikefarah yq v4 (NOT the Python "yq" wrapper)
#   Mac: brew install yq      Windows: winget install MikeFarah.yq
./run_forensics_demo.sh       # writes forensics.log and prints the key events
```
On Windows, run the two Python commands inside `run_forensics_demo.sh` directly.

## Problems the forensics log exposed
1. **Undeclared `yq` dependency.** `parser.show_line_for_paths` runs `yq` through `subprocess`, but `yq` isn't in `requirements.txt`, `environment.yml`, or the Dockerfile. With the wrong `yq` installed, the scan dies with `CalledProcessError`.
2. **Empty folder crashes `runScanner`.** `sarif_json` is only assigned inside the file loop, so a folder with no YAML files raises `UnboundLocalError`. `runScanner` now logs a `NO_YAML_FILES` warning first.
3. **`main.py` cannot start.** It uses `typer` and `Path` without importing them (`NameError: name 'typer' is not defined`).
4. **No input validation.** `getItemFromSecret` and `constructHelmString` crash on input of the wrong type instead of rejecting it cleanly. The fuzzer found the crashes, and the `BAD_INPUT` log records show the cause. In a 139-run fuzz session, `constructHelmString` logged `BAD_INPUT` 139 times but crashed only 116 times: random 3-character strings unpack without error and silently produce a meaningless Helm path, a failure only the forensics log reveals.
5. **Silent parse failures.** Malformed YAML used to print only `skipping`. The log now records the exact line and column.

## Lessons learned (draft, edit into your own words)
Forensics logging is only useful if it answers "why", not just "what": a line saying a file was rejected helped much less than one saying it was rejected because it had no `apiVersion`. When the tool under test is a secret scanner, the logging itself can become a vulnerability, so deciding what *not* to log was as important as deciding what to log. Fuzzing and forensics worked best together: the fuzzer showed *that* a method crashed, and the forensics log showed *what input* caused it.
