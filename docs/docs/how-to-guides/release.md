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
to date `main` or support branch (`1.4.x`):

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

The final release of a new major version, such as `2.0.0` after its betas:
on its branch (`2.0.x`), set `version.txt` to `2.0.0.dev0`, write its section
in `RELEASE_NOTES.md` for a site that comes from the last final release
(`1.4.x`), and change the image in the docs and the examples to the new
major (`:2`).  Make the release there, then the same day make `main` that
branch (`git push origin origin/2.0.x:main`), with the links to the
repository in the docs back on `main`: the docs are published from `main`,
and the nightly rebuild runs the `rebuild.yml` of `main`.  A support branch
for the old major (`1.4.x`) can be made from its last release at any time.
Add the old major to `MAJORS` in `rebuild.yml` while sites still use it.

A new release of collective.matomoaitracker that changes
`varnish/matomoaitracker.vcl` needs a release here:
`make update-matomoaitracker VERSION=<release>` takes the file from PyPI and
sets the version in the `Dockerfile`; CI checks that they match.  The same
for `vcl/csp-reporting.vcl` of plone-csp-reporting:
`make update-csp-reporting VERSION=<release>` takes it from GitHub.  On the tag, CI checks that the
tag matches `version.txt`, tests, and pushes the image with the tags
`1.1.0`, `1.1` and `1`.  It then points `latest` to the newest final release,
which a pre-release or a release of a support branch does not change.  To do
only that by hand: Actions, "Latest", "Run workflow".
