"""
Activity 4.b companion: feeds the kinds of bad input the 4.a fuzzer produces
into the instrumented methods, so forensics.log shows the BAD_INPUT / READ_FAILED
records that explain each fuzzer crash. Exceptions are expected and caught here.
"""
import scanner, graphtaint

cases = [
    ("getItemFromSecret",   lambda: scanner.getItemFromSecret("not-a-dict", 0)),        # fuzzer: AttributeError
    ("constructHelmString", lambda: graphtaint.constructHelmString("ab")),              # fuzzer: ValueError
    ("readBashAsStr",       lambda: graphtaint.readBashAsStr("no/such/script.sh")),     # fuzzer: FileNotFoundError
    ("scanForTruePID",      lambda: scanner.scanForTruePID("no/such/manifest.yaml")),   # fuzzer: FileNotFoundError
    ("scanForHostAliases",  lambda: scanner.scanForHostAliases("no/such/manifest.yaml")),
]
for name, call in cases:
    try:
        call()
        print(f"{name}: no exception")
    except Exception as e:
        print(f"{name}: {type(e).__name__}: {e}")
