# HTTP Cache Groups (RFC 9875): expire only the pages that show what changed.
#
#     include "plone/client.vcl";
#     include "plone/protection.vcl";
#     include "plone/caching.vcl";
#     include "plone/cache-groups.vcl";
#
# Plone gives each page a Cache-Groups header with a label for everything that
# the page shows.  After a change it sends the labels that expire, in two ways:
#
# - in the Cache-Group-Invalidation header of the response to the change, so
#   the pages have expired before the editor sees that response;
# - in a PURGE of /@@purge-labels/<label>,<label>, for other Varnish servers,
#   and for changes that were not made by a request through this one.
#
# An expired page stays in the cache, for when Plone is down.  While Plone is
# healthy, a visitor never gets it.  Call:
#
# - plone_groups_recv in vcl_recv, after plone_block_junk, before plone_recv;
# - plone_groups_hit in vcl_hit;
# - plone_groups_backend_response in vcl_backend_response, before
#   plone_backend_response;
# - plone_groups_deliver in vcl_deliver.
vcl 4.1;

import std;
import xkey;

sub plone_groups_recv {
    # Only plone_groups_hit may set this.
    if (req.restarts == 0) {
        unset req.http.x-plone-fresh;
    }
    if (req.method == "PURGE" && req.url ~ "^/@@purge-labels/") {
        call plone_purge_allowed;
        set req.http.x-plone-labels = regsuball(regsub(req.url, "^/@@purge-labels/", ""), "[^a-z0-9]+", " ");
        set req.http.x-plone-expired = xkey.softpurge(req.http.x-plone-labels);
        return (synth(200, "Expired " + req.http.x-plone-expired));
    }
}

sub plone_groups_hit {
    # Expired by a label, or old: plone_recv allows a stale page for a minute,
    # but not one that we know has changed.
    if (obj.http.xkey && obj.ttl <= 0s && req.restarts == 0 &&
        std.healthy(req.backend_hint)) {
        set req.http.x-plone-fresh = "1";
        return (restart);
    }
}

sub plone_groups_backend_response {
    # "a", "b" -> a b
    if (beresp.http.Cache-Groups) {
        set beresp.http.xkey = regsuball(beresp.http.Cache-Groups, "[^a-z0-9]+", " ");
        unset beresp.http.Cache-Groups;
    }
    # As in the RFC: not on the response to a GET or HEAD.
    if (beresp.http.Cache-Group-Invalidation &&
        bereq.method != "GET" && bereq.method != "HEAD") {
        set beresp.http.x-plone-expired = xkey.softpurge(
            regsuball(beresp.http.Cache-Group-Invalidation, "[^a-z0-9]+", " "));
    }
    unset beresp.http.Cache-Group-Invalidation;
}

sub plone_groups_deliver {
    unset resp.http.xkey;
    unset resp.http.x-plone-expired;
}
