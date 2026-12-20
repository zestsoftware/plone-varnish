"""Every call volto-form-block 3.20.0 makes to the REST API of Plone, with
collective.volto.formsupport 3.3.3 and collective.volto.otp 1.1.0.

From its actions (src/actions/index.js), as volto_calls.py for Volto.
drive_formblock.js makes each of them once; gen_vtc.py fails when one is
missing from a recording.  The calls of Volto itself in the same recording
are left out: volto_traffic.vtc has them.

    python3 formblock_calls.py out/requests.jsonl     coverage of a recording

Not here: @validate-email-token of collective.volto.otp, which
volto-form-block doesn't call.
"""
import json
import sys

import volto_calls
from volto_calls import C, ID, Q  # noqa: F401 (gen_vtc.py)

CALLS = [
    ("submitForm", "POST", C + r"/@submit-form"),
    ("sendOTP", "POST", C + r"/@validate-email-address"),
    ("getFormData", "GET", C + r"/@form-data" + Q),
    ("exportCsvFormData", "GET", C + r"/@form-data-export" + Q),
    ("clearFormData", "DELETE", C + r"/@form-data-clear"),
]

# For gen_vtc.py.
NAME = "volto-form-block"
VTC = "formblock_traffic.vtc"
INVENTORY = "formblock_calls.md"
VERSIONS = "volto-form-block 3.20.0 with collective.volto.formsupport 3.3.3 (Volto 19.8.3, Plone 6.2.4)"
# Only the API calls: the pages and files are those of volto_traffic.vtc.
OTHER_REQUESTS = False


def match(method, path):
    """The calls a recorded request (method, path behind /++api++) can be."""
    return volto_calls.match(method, path, CALLS)


def ignore(method, path):
    """A call of Volto itself."""
    return bool(volto_calls.match(method, path))


if __name__ == "__main__":
    seen = {}
    for line in open(sys.argv[1]):
        r = json.loads(line)
        t = r["target"]
        if t.startswith("/++api++"):
            for h in match(r["method"], t[len("/++api++"):] or "/"):
                seen.setdefault(h, r["status"])
    missing = [name for name, m, rx in CALLS if name not in seen]
    print("%d of %d calls recorded" % (len(CALLS) - len(missing), len(CALLS)))
    for name in missing:
        print("  missing:", name)
