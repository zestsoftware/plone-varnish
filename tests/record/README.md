# Recording Volto traffic

`tests/volto_traffic.vtc` replays what a real Volto sends, so that the rules
are tested against Volto and Plone as they are, not against guesses.  This
directory makes it:

```sh
make record
```

That runs `example/volto` (built from this checkout) with a recorder between
Traefik and Varnish, drives Volto in Chromium (Playwright) through what an
editor does, writes `tests/volto_traffic.vtc` and takes the stack down
again.  Run `make test` after it, and look at the diff of the `.vtc`: a new
request shape is what Volto or Plone changed.  Record again after a Volto or
Plone upgrade (the versions are in `example/volto/docker-compose.yml`).

It needs Docker, Node.js and Python 3, and port 8090 and the name
`plone.localhost` free (the example itself must not be running).  Playwright
downloads its Chromium once; set `PLAYWRIGHT_BROWSERS_PATH` to keep it
somewhere else.

| File | What it does |
|---|---|
| `prepare.py` | Makes the upload files (images just below and above the 10 MB body limit, PDF, WAV, CSV, a file name with `é`) and `out/default.vcl`: the example's, with the recorder as a proxy. |
| `override.yml` | Adds the recorder to the example: Traefik sends public requests to it, it sends them on to Varnish. |
| `recorder.py` | The recorder: a reverse proxy that writes each request (headers in order, body, the status of Varnish) to `out/requests.jsonl`. |
| `drive.js` | The editor: one step per thing an editor does, in order.  `node drive.js listing search` runs only those steps.  A failed step leaves `out/fail-<step>.png`. |
| `gen_vtc.py` | Writes the test: every request with a body, the first one for each Referer and every Range request.  Cookies, tokens and passwords are replaced, file data over 4 KB is shortened. |

The steps upload in every place Volto has: the add form of Image and File,
Upload and a drop in Contents, the Image block, an image pasted in text, the
site logo, the aliases CSV, the portrait of a new user and in Personal
information.  The image over the limit gets its 413 and is left out of the
test.  Changing Volto's UI may break a step: its screenshot shows where.
