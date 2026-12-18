---
myst:
  html_meta:
    "description": "News fragments, release notes and making a release of plone-varnish."
    "property=og:description": "News fragments, release notes and making a release of plone-varnish."
    "property=og:title": "Make a release"
    "keywords": "Plone, Varnish, plone-varnish, Make a release"
---

# Make a release

Each change gets a news fragment in `news/`, named after its issue and the
kind of change: `news/<issue>.<type>`, such as `news/32.bugfix`.  The types
are `breaking` (a site has to do something), `feature`, `bugfix`,
`documentation` and `internal`.  One or two sentences in Markdown, for
maintainers; towncrier adds the link to the issue.

Before a release, add a section to `RELEASE_NOTES.md`: what the release
means for a site, in plain terms, and what a site has to do.  `make release`
stops when the version in `version.txt` has no section there.  Then, on an up
to date `main` or support branch (`1.3.x`):

```
make release
```

This runs `uvx --from zest.releaser --with zestreleaser.towncrier fullrelease`
([zest.releaser](https://zestreleaser.readthedocs.io/),
[towncrier](https://towncrier.readthedocs.io/)).  It takes the version from
`version.txt` (`1.1.0.dev0` becomes `1.1.0`), puts the news fragments in
`CHANGES.md` under that version and removes them, commits, tags (`1.1.0`, no
`v`), goes back to development (`1.1.1.dev0`) and pushes.  This is no
Python package, so it builds and uploads nothing.

A pre-release, such as `2.0.0b1`, from the branch of the coming release
(`2.0.x`): set `version.txt` to `2.0.0b1.dev0` first, and give its section in
`RELEASE_NOTES.md` that version.  `make release` then tags `2.0.0b1` and
goes back to `2.0.0b2.dev0`.  CI pushes its image as `2.0.0b1` only, not as
`2.0` or `2`, and the nightly rebuild skips it.

A new release of collective.matomoaitracker that changes
`varnish/matomoaitracker.vcl` needs a release here:
`make update-matomoaitracker VERSION=<release>` takes the file from PyPI and
sets the version in the `Dockerfile`; CI checks that they match.  The same
for `vcl/csp-reporting.vcl` of plone-csp-reporting:
`make update-csp-reporting VERSION=<release>` takes it from GitHub.  On the tag, CI checks that the
tag matches `version.txt`, tests, and pushes the image with the tags
`1.1.0`, `1.1` and `1`.
