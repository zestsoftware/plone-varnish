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
FROM ghcr.io/zestsoftware/plone-varnish:1
COPY etc/varnish.vcl /etc/varnish/default.vcl
```

or use the image as it is, with `default.vcl` as a bind mount
(`./varnish.vcl:/etc/varnish/default.vcl:ro`) or a Swarm config with target
`/etc/varnish/default.vcl`.

Tags: `1.2.3`, `1.2`, `1`, only for releases.  Pin a release; Dependabot or
Renovate opens the update.  A pre-release, such as `2.0.0b1`, is only
published under its own tag, and is not rebuilt.  `latest` and `main` are
the image of 1.0.0 and not kept up to date: pin a release.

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
