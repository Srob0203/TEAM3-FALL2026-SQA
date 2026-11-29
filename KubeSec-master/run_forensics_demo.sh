#!/usr/bin/env bash
# Activity 4.b demo. Needs mikefarah yq v4 on PATH (SLI-KUBE shells out to it).
#  1) runs the instrumented scanner on FORENSICS_DEMO/
#  2) feeds fuzzer-style bad inputs to the instrumented methods
# Both write to forensics.log.
set -e
cd "$(dirname "$0")"
rm -f forensics.log
python3 -W ignore -c "import scanner; scanner.runScanner('FORENSICS_DEMO')" > run_output.txt 2>&1
python3 -W ignore forensics_bad_inputs.py
echo "forensics.log: $(wc -l < forensics.log) lines"
grep -E "SECRET_FOUND|PARSE_ERROR|REJECT|HOSTPID_TRUE|HOST_ALIASES_FOUND|readBashAsStr END|BAD_INPUT|READ_FAILED|runScanner (START|END)" forensics.log | cut -d'|' -f2-
