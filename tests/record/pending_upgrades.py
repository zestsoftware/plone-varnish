"""Give the site upgrades to run, for the upgrades step of drive.js.

Runs in the backend container (make record): sets the profile versions of
plone.app.caching and of Plone one upgrade step back.  Both steps are
harmless to run again (the icon of a control panel, and a step that does
nothing).  Only for profiles that are installed: GenericSetup takes a
profile with a version for installed.  Straight to Plone, so the recording
doesn't see it.
"""
import base64
import urllib.request

SITE = "http://localhost:8080/Plone"
HEADERS = {"Authorization": "Basic " + base64.b64encode(b"admin:admin").decode()}


def call(path, method="GET"):
    request = urllib.request.Request(SITE + path, headers=HEADERS, method=method)
    return urllib.request.urlopen(request).read().decode().strip()


# plone.protect drops a write without this token.
HEADERS["X-CSRF-TOKEN"] = call("/@@authenticator/token")
for profile, version in (("plone.app.caching:default", "2"), ("Products.CMFPlone:plone", "6206")):
    call("/portal_setup/setLastVersionForProfile?profile_id=%s&version=%s" % (profile, version), "POST")
    print(profile, call("/portal_setup/getLastVersionForProfile?profile_id=" + profile))
