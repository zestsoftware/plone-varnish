# Application-specific WAF rules (virtual patching) and rate limiting for
# Plone: requests answered without the backend.
#
# The comments name each rule with the terms of the OWASP Core Rule Set (CRS),
# the CWE or CAPEC of the weakness or attack, and the OWASP Automated Threats
# (OAT).  The terms classify the rules; the rules themselves are not those of
# the CRS.  They see the URL, the method, the User-Agent and the Referer, and
# in the request body a form, and the JSON of an API request
# (plone_block_junk_body).  docs/docs/reference/security-terms.md has a
# table of all rules.
#
# The rules are in plone/waf/, one file per part of the request; this file
# includes them, and has the allow list (vcl_init) and the log.
#
#     include "plone/client.vcl";
#     include "plone/protection.vcl";
#
# req.url must be the public path of the site: the VirtualHostMonster
# rewrite happens behind Varnish.  Call plone_block_junk in vcl_recv after
# plone_detect_client_ip, and plone_ratelimit in vcl_miss and vcl_pass.
#
# Each blocked request logs the rule that blocked it, and the type of attack
# in standard terms (see plone_waf_log):
#   varnishlog -g request -q 'VCL_Log ~ "^waf:"'
vcl 4.1;

import bodyaccess;
import cfg;
import rers;
import std;
import var;
import vsthrottle;

sub vcl_init {
    # Paths that skip the path rules of plone_block_junk, for false
    # positives.  One regular expression per line, matched against the path
    # without the query string:
    #
    #     (?i)^/downloads/backup\.zip$ -> allow
    #
    # Only exactly "allow" allows a path, software:, addon: or query: line;
    # methods (allow:GET) and allow-token are for api: lines
    # (plone_block_api).
    #
    # No comments: a line that is not "<regexp> -> <value>" makes vmod_cfg
    # ignore the whole file and keep the rules it had (a VCL_Error in
    # varnishlog).  Changes are picked up within 10 seconds, without a reload.
    # The image has an empty file; a site mounts a directory over
    # /etc/varnish/allow/ (not the file itself: editors replace a file, and a
    # bind mount of a file keeps showing the old one).
    new plone_allow = cfg.rules("file:///etc/varnish/allow/plone.rules", period=10);

    # For plone_block_junk_multipart, whose regular expressions have the
    # boundary of the request in them: bodyaccess only takes those that are
    # known when the VCL is compiled.  It keeps one: every form has a boundary
    # of its own.
    new plone_multipart = rers.init(1);
}

# Logs the rule in req.http.x-plone-waf, and removes it.  x-plone-waf has
# the rule, then the type of attack in standard terms: "query-attack
# attack-sqli CWE-89 CAPEC-66".  Each gets a log line of its own:
#
#     waf:query-attack          the rule of plone-varnish, as in the allow list
#     waf-attack:attack-sqli    the attack tag of the OWASP Core Rule Set (CRS)
#                               for that kind of rule
#     waf-cwe:CWE-89            the weakness (CWE)
#     waf-capec:CAPEC-66        the attack pattern (CAPEC)
#     waf-oat:OAT-014           the OWASP Automated Threat
#     waf-cve:CVE-2021-44228    the vulnerability, for rules against one exploit
#     waf-client:192.0.2.10     the client address of plone_detect_client_ip
#
# A term that doesn't apply is not logged.  varnishncsa writes each with
# %{VCL_Log:waf-cwe}x and the like: one line per field, so that a JSON log
# of varnishncsa -j can have a field for each (see
# docs/docs/how-to-guides/blocked-requests.md).
sub plone_waf_log {
    std.log("waf:" + regsub(req.http.x-plone-waf, " .*$", ""));
    if (req.http.x-plone-waf ~ " attack-") {
        std.log("waf-attack:" + regsub(req.http.x-plone-waf, "^.* (attack-[a-z-]+).*$", "\1"));
    }
    if (req.http.x-plone-waf ~ " CWE-") {
        std.log("waf-cwe:" + regsub(req.http.x-plone-waf, "^.* (CWE-[0-9]+).*$", "\1"));
    }
    if (req.http.x-plone-waf ~ " CAPEC-") {
        std.log("waf-capec:" + regsub(req.http.x-plone-waf, "^.* (CAPEC-[0-9]+).*$", "\1"));
    }
    if (req.http.x-plone-waf ~ " OAT-") {
        std.log("waf-oat:" + regsub(req.http.x-plone-waf, "^.* (OAT-[0-9]+).*$", "\1"));
    }
    if (req.http.x-plone-waf ~ " CVE-") {
        std.log("waf-cve:" + regsub(req.http.x-plone-waf, "^.* (CVE-[0-9]+-[0-9]+).*$", "\1"));
    }
    if (req.http.x-client-ip) {
        std.log("waf-client:" + req.http.x-client-ip);
    }
    unset req.http.x-plone-waf;
}

# Through the search path, as a site includes this file: a copy of this file
# with another allow list (in the tests) still finds them.
include "plone/waf/junk.vcl";
include "plone/waf/path.vcl";
include "plone/waf/api.vcl";
include "plone/waf/query.vcl";
include "plone/waf/body.vcl";
include "plone/waf/login.vcl";
include "plone/waf/ratelimit.vcl";
