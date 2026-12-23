---
myst:
  html_meta:
    "description": "Using the image, its tags, and its rebuilds for security updates."
    "property=og:description": "Using the image, its tags, and its rebuilds for security updates."
    "property=og:title": "The image"
    "keywords": "Plone, Varnish, plone-varnish, The image"
---

# The image

The image, with your `default.vcl` on top:

```dockerfile
FROM ghcr.io/zestsoftware/plone-varnish:2
COPY etc/varnish.vcl /etc/varnish/default.vcl
```

or use the image as it is, with `default.vcl` as a bind mount
(`./varnish.vcl:/etc/varnish/default.vcl:ro`) or a Swarm config with target
`/etc/varnish/default.vcl`.

Tags: `1.2.3`, `1.2`, `1` and `latest`, only for releases.  Pin a release;
Dependabot or Renovate opens the update.  A pre-release, such as `2.0.0b1`, is only
published under its own tag, and is not rebuilt.  `latest` is the newest
final release, also when that is a new major version, which may need changes
in your site: use it to try the image, not for a site.  `main` is an old image
and not kept up to date.

The official varnish image is rebuilt for Varnish updates, and when its
Debian base image is, about once a month.  So the image installs the Debian
updates itself, security fixes included.  Every night CI checks whether the
image of the latest final release of each major version (2, and 1 while sites
move to 2) is still built on the current base image,
and whether a Debian update is pending in it.  If so, it rebuilds the image from
the release tag, tests it and pushes it under the same tags.  So a tag does not
always give the same image: pin it with its digest
(`ghcr.io/zestsoftware/plone-varnish:1.2.3@sha256:...`) and Renovate or
Dependabot also opens a pull request for the rebuild.  Older releases are not
rebuilt.  To rebuild by hand: Actions, "Rebuild", "Run workflow" with
"force".

## Versions

| Version | Tags | Branch | Status |
|---|---|---|---|
| 2 | `:latest`, `:2`, `:2.1`, `:2.1.0` | `main` | Current: new rules and fixes. |
| 1.4 | `:1`, `:1.4`, `:1.4.4` | `1.4.x` | Support branch: security fixes, and the nightly rebuild for updates of Varnish and Debian, while sites move to 2.  No new rules. |
| 2.0, 1.3 and older | | | No fixes, no rebuilds. |

A new major version is not published under the tags of the one before: a site
on `:1` or `:1.4` stays on 1.4.  Update it to `:2` or `:2.1`, pinned with its
digest.  2.0 changes what Varnish allows in the REST API and the names in the
log: read "Before you update" of 2.0.0b1 and 2.0.0b2 in the
[release notes](https://github.com/zestsoftware/plone-varnish/blob/main/RELEASE_NOTES.md),
and try it on a test server first.

