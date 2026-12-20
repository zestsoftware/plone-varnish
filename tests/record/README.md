# Recording Volto traffic

`tests/volto_traffic.vtc` replays every call a real Volto makes to Plone,
so that the rules are tested against Volto and Plone as they are, not
against guesses.  This directory makes it:

```sh
make record
```

That runs `example/volto` (built from this checkout) with a recorder between
Traefik and Varnish, drives Volto in Chromium (Playwright) through every
call of `volto_calls.py`, writes `tests/volto_traffic.vtc` and
`volto_calls.md`, and takes the stack down again.  Run `make test` after it,
and look at the diff of both: a new form of a request is what Volto or Plone
changed.  Record again after a Volto or Plone upgrade (the versions are in
`example/volto/docker-compose.yml`).

It needs Docker, Node.js and Python 3, and port 8090 and the name
`plone.localhost` free (the example itself must not be running).  Playwright
downloads its Chromium once; set `PLAYWRIGHT_BROWSERS_PATH` to keep it
somewhere else.

| File | What it does |
|---|---|
| `volto_calls.py` | Every call Volto 19 makes to the REST API from the browser: action, method and path, from Volto's source.  `python3 volto_calls.py out/requests.jsonl` shows what a recording misses. |
| `prepare.py` | Makes the upload files (images just below and above the 10 MB body limit, PDF, WAV, CSV, a file name with `é`) and `out/default.vcl`: the example's, with the recorder as a proxy. |
| `override.yml` | Adds the recorder to the example: Traefik sends public requests to it, it sends them on to Varnish.  Mounts `allow/`, which opens the REST API (`^api: -> allow`): the recording is what Volto sends, not what the rules let through; the test checks it against them. |
| `recorder.py` | The recorder: a reverse proxy that writes each request (headers in order, body, the status of Varnish) to `out/requests.jsonl`. |
| `pending_upgrades.py` | Runs in the backend before the steps: sets two profile versions one upgrade step back, so that there are upgrades to run. |
| `drive.js` | The editor and site administrator, and a visitor who doesn't log in: one step per screen, in order.  `node drive.js listing search` runs only those steps.  A failed step leaves `out/fail-<step>.png`. |
| `gen_vtc.py` | Writes the test: each call once for each form (content type, JSON keys, query parameters, anonymous or logged in), then of the other requests the first one for each Referer and every Range request.  Cookies, tokens and passwords are replaced, file data over 4 KB is shortened.  Fails when a call is missing or the recording has an API request that is not in `volto_calls.py`. |
| `volto_calls.md` | Written by `gen_vtc.py`: the forms per call, what the rules may allow. |
| `drive_classic.js` | Classic UI through the rules: see below. |
| `formblock/`, `formblock_calls.py`, `drive_formblock.js`, `formblock_calls.md` | The same for the form block: see below. |

The steps upload in every place Volto has: the add form of Image and File,
Upload and a drop in Contents, the Image block, an image pasted in text, the
site logo, the aliases CSV, the portrait of a new user and in Personal
information.  The image over the limit gets its 413 and is left out of the
test.  Changing Volto's UI may break a step: its screenshot shows where.

Some calls need care:

- `page.goto` renders on Volto's server, which asks Plone directly, not
  through Varnish.  Steps that need a call from the browser follow links
  (`clientnav`, the More menu) instead.
- Four calls default Volto only makes with other settings or in add-ons
  (`getBreadcrumbs`, `getNavroot`, `getContextNavigation`, the GET of
  `getQueryStringResults`): `dispatched` sends them through Volto's own
  store, so its API client makes them as it would.
- `loginRenew` comes at 90 % of the token's lifetime: `renew` moves the
  browser's clock 11 hours on.
- There is no mail server: the contact form and password reset get a 500
  from Plone, and the reset link has a made-up token.  Only the form of the
  request matters here.
- What a visitor sends without logging in (`visitor`): a second browser
  context without the login, which opens the site once and then follows
  links, as `page.goto` would hide its calls.  Default Volto has no link to
  `/register`; `anonymous` opens it and the password reset.
- Multilingual goes last: after it, Volto moves everything under `/en`.

## The form block

```sh
make record-formblock
```

That records volto-form-block with collective.volto.formsupport, which
`plone_block_api` allows by default, into `tests/formblock_traffic.vtc` and
`formblock_calls.md`: the same stack as `make record`, with a Volto built
with volto-form-block (`formblock/Dockerfile`, takes a few minutes) and
the add-ons installed in Plone (`formblock/override.yml`).
`drive_formblock.js` makes a page with two forms through the REST API,
sends them as a visitor (one with a list of choices and a file, one with
a code by mail), and as the editor gets the stored data, exports and
clears it: every call of `formblock_calls.py`.  The editor's calls are
volto-form-block's actions, dispatched to Volto's store: the edit form of
the block fails on Volto 19, as volto-subblocks 2.1.1 asks for the lazy
lib `reactDnd`, which Volto 19 no longer has.  The test has only those
calls; those of Volto itself are in `volto_traffic.vtc`.  Without a mail
server Plone answers the code and the form with it with an error, and the
made-up code is wrong: only the form of the request matters.  The
versions are in `formblock_calls.py`, `formblock/Dockerfile` and
`formblock/override.yml`: record again after an upgrade.

## Classic UI

```sh
make drive-classic
```

That runs `example/classic` (built from this checkout) and drives Classic UI
in Chromium as an editor and site administrator, and as a visitor: live
search, the add and edit forms, TinyMCE links and images, folder contents
(upload, copy, cut, paste, rename, state, tags, delete, rearrange),
collections, sharing, comments, portlets, aliases, users and groups, content
types and fields, rules, control panels and the contact form.  Nothing is
recorded into a test: the rules are on, and the run fails when a step fails
or a request is blocked.  `out/classic` has `drive.log`, `requests.log`
(every request with its Accept and Content-Type) and `waf.log` (the blocks,
from `varnishncsa`).  `node drive_classic.js out/classic folder_contents`
runs only that step against a running example.

It needs port 8091 and the name `plone.localhost` free.  The steps work on
Plone 6.0, 6.1 and 6.2: change the backend image in
`example/classic/docker-compose.yml` to try another release.  Without a mail
server, the contact form and password reset get a 500 from Plone, and the
caching control panel a 503 without plone.app.caching: these are not blocks.
