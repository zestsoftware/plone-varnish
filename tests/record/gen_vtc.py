"""Turn the recorded Volto requests into tests/volto_traffic.vtc and
tests/record/volto_calls.md.

    python3 gen_vtc.py out/requests.jsonl out/steps.jsonl ../volto_traffic.vtc
    python3 gen_vtc.py out/requests.jsonl out/steps.jsonl ../formblock_traffic.vtc formblock_calls

The test replays every call of volto_calls.py once for each form Volto
sends it in (content type, keys of the JSON body, names of the query
parameters, anonymous or logged in), and of the other requests of the browser the first one for each
Referer and every one with a Range header.  None may be blocked.  The
Markdown file lists those forms per call: what the rules may allow.

Fails when a call of volto_calls.py is not in the recording, or when the
recording has an API request that is not one of them: a new Volto or Plone,
or a step of drive.js that broke.

With a module of calls other than volto_calls (formblock_calls, for an
add-on): only its calls, without the other requests of the browser, and the
calls of Volto itself left out.

Secrets (cookies, tokens, passwords) are replaced; base64 file data over
4 KB is shortened, with the real size in a comment.
"""
import base64
import collections
import importlib
import json
import os
import re
import sys
import textwrap

src, steps_file, out = sys.argv[1:4]
calls = importlib.import_module(sys.argv[4] if len(sys.argv) > 4 else "volto_calls")
steps = [json.loads(line) for line in open(steps_file)]
reqs = [json.loads(line) for line in open(src)]
inventory_file = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              getattr(calls, "INVENTORY", "volto_calls.md"))

DROP = {"x-forwarded-for", "x-forwarded-host", "x-forwarded-port", "x-forwarded-proto",
        "x-forwarded-server", "x-real-ip", "content-length", "host"}
# What every request of the browser has: not listed in the inventory.
COMMON = {"user-agent", "accept", "accept-encoding", "accept-language", "authorization",
          "content-type", "cookie", "origin", "referer", "priority"}


def step_of(t):
    for s in steps:
        if s["start"] <= t <= s["end"] + 1:
            return s["step"]
    return "login"


def esc(b):
    s = b.decode("utf-8")
    return (s.replace("\\", "\\\\").replace('"', '\\"')
            .replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t"))


def raw_only(b):
    """Bytes that txreq can't send: control characters, and ${ (a macro)."""
    return b"${" in b or re.search(rb"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", b)


def scrub_body(body):
    note = ""
    body = re.sub(rb'("[a-z_]*pass(?:word)?"\s*:\s*")[^"]*"', rb'\1secret"', body)
    big = [m for m in re.finditer(rb'"data"\s*:\s*"([A-Za-z0-9+/=]{4096,})"', body)]
    if big:
        sizes = [len(m.group(1)) for m in big]
        body = re.sub(rb'("data"\s*:\s*")([A-Za-z0-9+/=]{4096})[A-Za-z0-9+/=]*"', rb'\1\2"', body)
        note = "base64 data of %s bytes shortened to 4096" % ", ".join(str(s) for s in sizes)
    if b"data:image" in body:
        body2 = re.sub(rb'(data:[a-z/+.-]+;base64,)([A-Za-z0-9+/=]{4096})[A-Za-z0-9+/=]*', rb'\1\2', body)
        if body2 != body:
            note = (note + "; " if note else "") + "data: URL shortened"
            body = body2
    return body, note


def scrub_header(k, v):
    lk = k.lower()
    if lk == "cookie":
        return re.sub(r"((?:auth_token|__ac)=)[^;]+", r"\1x", v)
    if lk == "authorization":
        return re.sub(r"(?i)^(bearer|basic)\s+.*$", r"\1 x", v)
    return v


def headers(r):
    return [(k, scrub_header(k, v)) for k, v in r["headers"] if k.lower() not in DROP]


def body_of(r):
    return base64.b64decode(r["body"]) if r["body"] else b""


def keys_of(body):
    if not body:
        return "-"
    try:
        data = json.loads(body)
    except ValueError:
        return "(not JSON)"
    if isinstance(data, dict):
        return ", ".join(sorted(data)) or "{}"
    return "(%s)" % type(data).__name__


def params_of(target):
    if "?" not in target:
        return "-"
    query = target.split("?", 1)[1]
    return ", ".join(sorted({p.split("=", 1)[0] for p in query.split("&") if p}))


def anonymous(r):
    h = {k.lower(): v for k, v in r["headers"]}
    return "authorization" not in h and not re.search(r"(^|;\s*)(auth_token|__ac)=", h.get("cookie", ""))


def shape(r):
    h = {k.lower(): v for k, v in r["headers"]}
    return (h.get("content-type", "-").split(";")[0], keys_of(body_of(r)), params_of(r["target"]),
            "yes" if anonymous(r) else "-")


# The API calls, one request for each form.
forms = collections.OrderedDict((name, collections.OrderedDict()) for name, _, _ in calls.CALLS)
other_api = set()
for r in reqs:
    if not r["target"].startswith("/++api++") or r["status"] == 413:
        continue
    path = r["target"][len("/++api++"):] or "/"
    names = calls.match(r["method"], path)
    if not names and hasattr(calls, "ignore") and calls.ignore(r["method"], path):
        continue
    if not names:
        other_api.add("%s %s" % (r["method"], r["target"][:120]))
    for name in names:
        f = forms[name].setdefault(shape(r), {"first": r, "count": 0, "largest": 0, "extra": set()})
        f["count"] += 1
        f["largest"] = max(f["largest"], len(body_of(r)))
        f["extra"] |= {k for k, _ in r["headers"] if k.lower() not in COMMON | DROP
                       and not k.lower().startswith("sec-")}
missing = [name for name, f in forms.items() if not f]
if missing or other_api:
    for name in missing:
        print("not recorded:", name)
    for o in sorted(other_api):
        print("not a call of %s.py:" % calls.__name__, o)
    sys.exit(1)

# The other requests of the browser: pages, files, images, static.
chosen_other = []
seen_ref = set()
for r in reqs if getattr(calls, "OTHER_REQUESTS", True) else []:
    if r["target"].startswith("/++api++") or r["status"] == 413:
        continue
    h = {k.lower(): v for k, v in r["headers"]}
    ref = h.get("referer")
    why = "range" in h or body_of(r)
    if ref and ref not in seen_ref:
        seen_ref.add(ref)
        why = True
    if why:
        chosen_other.append(r)

lines = []
w = lines.append


def replay(r, note=""):
    h = {k.lower(): v for k, v in r["headers"]}
    body, scrubbed = scrub_body(body_of(r))
    for n in (note, scrubbed):
        if n:
            w("    # %s" % n)
    hs = headers(r)
    if raw_only(body) or raw_only(r["target"].encode()):
        # txreq can't send it: the raw request.
        raw = ("%s %s HTTP/1.1\r\nHost: plone.localhost:8090\r\n" % (r["method"], r["target"])).encode()
        raw += b"".join(("%s: %s\r\n" % (k, v)).encode() for k, v in hs)
        if body:
            raw += b"Content-Length: %d\r\n" % len(body)
        raw += b"\r\n" + body
        for i in range(0, len(raw), 64):
            w('    sendhex "%s"' % raw[i:i + 64].hex())
    else:
        args = ["-req %s" % r["method"], '-url "%s"' % esc(r["target"].encode())]
        args += ['-hdr "%s: %s"' % (k, esc(v.encode())) for k, v in hs]
        if body:
            args.append('-body "%s"' % esc(body))
        w("    txreq " + " ".join(args))
    w("    rxresp")
    # Varnish answers a range of the synthetic 200 with a 206.
    w("    expect resp.status == %d" % (206 if "range" in h else 200))
    if "range" in h:
        w('    expect resp.http.x-range == "%s"' % esc(h["range"].encode()))


if calls.__name__ == "volto_calls":
    w('varnishtest "Every call of Volto 19 to Plone passes the rules"')
    w("")
    w("# Requests that a real Volto 19.8.3 sent from Chromium through Traefik to")
    w("# Varnish, recorded in front of Varnish (example/volto, Plone 6.2.4), while")
    w("# tests/record/drive.js made every call of tests/record/volto_calls.py:")
    w("# each call once for each form Volto sends it in (content type, keys of the")
    w("# JSON body, names of the query parameters, anonymous or logged in;")
    w("# tests/record/volto_calls.md lists them).  Then of the other requests of")
    w("# the browser the first one for each Referer and every Range request.")
    w("# Cookies, tokens and passwords are replaced, and file data over 4 KB is")
    w("# shortened.  None may be blocked.")
    w("#")
    w("# Generated by `make record` (tests/record): record again after a Volto or")
    w("# Plone upgrade, and look at what a change in this file means.")
else:
    w('varnishtest "Every call of %s to Plone passes the rules"' % calls.NAME)
    w("")
    w(textwrap.fill(
        "Requests that %s sent from Chromium through Traefik to Varnish, recorded in "
        "front of Varnish (example/volto with tests/record/formblock), while "
        "tests/record/drive_formblock.js made every call of tests/record/%s.py: each "
        "call once for each form it is sent in (content type, keys of the JSON body, "
        "names of the query parameters, anonymous or logged in; tests/record/%s lists "
        "them).  The calls of Volto itself are in volto_traffic.vtc.  Cookies, tokens "
        "and passwords are replaced, and file data over 4 KB is shortened.  None may "
        "be blocked." % (calls.VERSIONS, calls.__name__, calls.INVENTORY),
        76, initial_indent="# ", subsequent_indent="# ", break_on_hyphens=False))
    w("#")
    w("# Generated by `make record-formblock` (tests/record): record again after")
    w("# an upgrade, and look at what a change in this file means.")
w("")
w('varnish v1 -arg "-p vcc_feature=-err_unref" -arg "-p http_req_size=64k" -vcl {')
w("    backend default none;")
w('    include "plone/client.vcl";')
w('    include "plone/protection.vcl";')
w("")
w('    acl plone_proxies { "127.0.0.1"; }')
w("    sub plone_strip_proxies { call plone_strip_proxy; }")
w('    acl plone_purge { "127.0.0.1"; }')
w("")
w("    sub vcl_init {")
w('        var.global_set("plone_body_limit", "10MB");')
w("    }")
w("")
w("    sub vcl_recv {")
w("        call plone_detect_client_ip;")
w("        call plone_block_junk;")
w('        return (synth(200, "allowed"));')
w("    }")
w("")
w("    sub vcl_synth {")
w("        set resp.http.x-range = req.http.Range;")
w("    }")
w("} -start")
w("")
w("client c1 {")
count = 0
statuses = collections.Counter()
for name, fs in forms.items():
    for f in fs.values():
        replay(f["first"], "%s (step %s)" % (name, step_of(f["first"]["t"])))
        statuses[f["first"]["status"]] += 1
        count += 1
if chosen_other:
    w("")
    w("    # Not the API: pages, files, images and static files.")
for r in chosen_other:
    replay(r, "step %s" % step_of(r["t"]))
    statuses[r["status"]] += 1
w("} -run")
open(out, "w").write("\n".join(lines) + "\n")

# The inventory.
PRETTY = [(calls.C, "{path}"), (calls.ID, "{id}"), (calls.Q, "[?query]"),
          ("(?:/", "[/"), (")?", "]"), ("/?", "[/]"), ("\\.", ".")]


def pretty(rx):
    for a, b in PRETTY:
        rx = rx.replace(a, b)
    return rx or "/"


md = []
m = md.append
if calls.__name__ == "volto_calls":
    m("# What Volto 19.8.3 sends to Plone")
    m("")
    m("Generated by `make record` with `gen_vtc.py` from a recording: every call")
    m("of `volto_calls.py`, in each form Volto sent it.  `{path}` is the path of")
    m("a content item, or nothing for the site root; all paths are behind")
    m("`/++api++`.  Extra headers are those other than User-Agent, Accept*,")
    m("Authorization, Content-Type, Cookie, Origin, Referer, Priority and Sec-*.")
    m("Anonymous: sent without a token or login cookie.  This is what the rules")
    m("may allow; `tests/volto_traffic.vtc` replays it.")
else:
    m("# What %s sends to Plone" % calls.NAME)
    m("")
    m(textwrap.fill(
        "%s.  Generated by `make record-formblock` with `gen_vtc.py` from a "
        "recording: every call of `%s.py`, in each form it was sent in.  `{path}` "
        "is the path of a content item, or nothing for the site root; all paths are "
        "behind `/++api++`.  Extra headers are those other than User-Agent, Accept*, "
        "Authorization, Content-Type, Cookie, Origin, Referer, Priority and Sec-*.  "
        "Anonymous: sent without a token or login cookie.  This is what the rules may "
        "allow; `tests/%s` replays it." % (calls.VERSIONS, calls.__name__, calls.VTC),
        76, break_on_hyphens=False))
m("")
m("| Call | Method and path | Anonymous | Content-Type | JSON keys | Query parameters | Extra headers | Largest body |")
m("|---|---|---|---|---|---|---|---|")
for name, method, rx in calls.CALLS:
    for (ctype, keys, params, anon), f in forms[name].items():
        m("| %s | `%s %s` | %s | %s | %s | %s | %s | %s |" % (
            name, method, pretty(rx), anon, ctype, keys.replace("|", "\\|"), params,
            ", ".join(sorted(f["extra"])) or "-", f["largest"] or "-"))
open(inventory_file, "w").write("\n".join(md) + "\n")

print("%d calls in %d forms, %d other requests; statuses recorded: %s" % (
    len(forms), count, len(chosen_other), dict(sorted(statuses.items()))))
