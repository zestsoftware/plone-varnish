# Part of plone/protection.vcl, which includes it: the rules on the body of
# a request, a form (also multipart) and JSON.
vcl 4.1;

import bodyaccess;
import std;
import var;

# Protocol enforcement: a multipart form that Zope can't read (CWE-20), which
# gives a BadRequest or a server error in Plone.  Three rules:
#
#     body-multipart           no boundary, other text right in front of the
#                              first one, or something else than a line break
#                              (CRLF) after one
#     body-multipart-header    the headers of a part
#     body-multipart-end       cut off: no boundary with -- after it
#
# The form is right, so Zope gets it, when it is only too big for Zope: more
# than 1024 parts, or more than 1 MB in small fields.
#
# These are regular expressions of Rust (vmod_rers), with the boundary of the
# request in them.  They take a time that is linear in the size of the body, and
# have no lookahead: "not this word" is written out, letter by letter.  Side by
# side, not nested: they are compiled for each form, on the stack of a worker
# thread, and nested 19 deep that overflows (80k by default) and Varnish
# crashes.  One that can't be compiled matches nothing, without an error: every
# line has a test in tests/multipart.vtc.
sub plone_block_junk_multipart {
    # plone_block_junk_body has checked the boundary: there is one, a token or
    # printable ASCII in quotes without a backslash.
    set req.http.x-plone-boundary = regsub(req.http.Content-Type,
        "(?i)^.*; *boundary *= *(?:([A-Za-z0-9!#$%&'*+.^_`|~-]+)|\x22([ !#-\[\]-~]+)\x22).*$", "\1\2");
    set req.http.x-plone-boundary = regsuball(req.http.x-plone-boundary,
        "([.*+?()|{}^$\[\]])", "\\\1");

    # The first boundary, with what is in front of it in group 1 when that is
    # right: the start of the body, or a CRLF.
    if (!plone_multipart.capture_req_body("(?-u)(?:(\A--|\r\n--)|--)" + req.http.x-plone-boundary)) {
        set req.http.x-plone-waf = "body-multipart-end attack-protocol CWE-20";
    } elseif (plone_multipart.group(1) !~ "--") {
        set req.http.x-plone-waf = "body-multipart attack-protocol CWE-20";
    } elseif (!plone_multipart.capture_req_body("(?-u)(?:\A|\r\n)--" + req.http.x-plone-boundary + "--")) {
        set req.http.x-plone-waf = "body-multipart-end attack-protocol CWE-20";
    }
    # After a boundary: no line break and no --.  Or a line break (group 1)
    # and a header section that is not right.
    elseif (plone_multipart.capture_req_body("(?-u)(?:\A|\r\n)--" + req.http.x-plone-boundary +
        "(?:[^\r-]|\r[^\n]|-[^-]|(\r\n)(?i:" +
            # A line of more than 4224 characters: the limit of Zope.  Or more
            # than 32 lines.  These come first: they end the search, and
            # without them a long header section takes a second for each 5 MB.
            "(?:[^\r\n]+\r\n){0,31}?[^\r\n]{4225}|(?:[^\r\n]+\r\n){32}[^\r\n]|" +
            # The first line is a continuation of a header.
            "[ \t]|" +
            # No Content-Disposition: only headers with another name.
            "(?:(?:[-0-9A-Za-z_&&[^c]][-0-9A-Za-z_]*|c(?:[-0-9A-Za-z_&&[^o]][-0-9A-Za-z_]*)?|co(?:[-0-9A-Za-z_&&[^n]][-0-9A-Za-z_]*)?|con(?:[-0-9A-Za-z_&&[^t]][-0-9A-Za-z_]*)?|cont(?:[-0-9A-Za-z_&&[^e]][-0-9A-Za-z_]*)?|conte(?:[-0-9A-Za-z_&&[^n]][-0-9A-Za-z_]*)?|conten(?:[-0-9A-Za-z_&&[^t]][-0-9A-Za-z_]*)?|content(?:[0-9A-Za-z_][-0-9A-Za-z_]*)?|content-(?:[-0-9A-Za-z_&&[^d]][-0-9A-Za-z_]*)?|content-d(?:[-0-9A-Za-z_&&[^i]][-0-9A-Za-z_]*)?|content-di(?:[-0-9A-Za-z_&&[^s]][-0-9A-Za-z_]*)?|content-dis(?:[-0-9A-Za-z_&&[^p]][-0-9A-Za-z_]*)?|content-disp(?:[-0-9A-Za-z_&&[^o]][-0-9A-Za-z_]*)?|content-dispo(?:[-0-9A-Za-z_&&[^s]][-0-9A-Za-z_]*)?|content-dispos(?:[-0-9A-Za-z_&&[^i]][-0-9A-Za-z_]*)?|content-disposi(?:[-0-9A-Za-z_&&[^t]][-0-9A-Za-z_]*)?|content-disposit(?:[-0-9A-Za-z_&&[^i]][-0-9A-Za-z_]*)?|content-dispositi(?:[-0-9A-Za-z_&&[^o]][-0-9A-Za-z_]*)?|content-dispositio(?:[-0-9A-Za-z_&&[^n]][-0-9A-Za-z_]*)?|content-disposition[-0-9A-Za-z_]+)[ \t]*:[^\x00-\x08\x0a-\x1f\x7f]*\r\n(?:[ \t][^\x00-\x08\x0a-\x1f\x7f]*\r\n)*)*\r\n|" +
            # After zero or more headers that are right:
            "(?:[-0-9A-Za-z_]+[ \t]*:[^\x00-\x08\x0a-\x1f\x7f]*\r\n(?:[ \t][^\x00-\x08\x0a-\x1f\x7f]*\r\n)*)*(?:" +
                # A line without a name and a colon.
                "[^-0-9A-Za-z_\r \t]|\r[^\n]|[-0-9A-Za-z_]+(?:[^-0-9A-Za-z_: \t]|[ \t]+[^: \t])|" +
                # A control character or half a line break in a value, or an
                # empty continuation (at the first line, see above).
                "[-0-9A-Za-z_]+[ \t]*:[^\x00-\x08\x0a-\x1f\x7f]*(?:[\x00-\x08\x0a-\x0c\x0e-\x1f\x7f]|\r[^\n])|[ \t][^\x00-\x08\x0a-\x1f\x7f]*(?:[\x00-\x08\x0a-\x0c\x0e-\x1f\x7f]|\r[^\n])|[ \t]+\r\n|" +
                # A Content-Disposition that is not form-data.
                "content-disposition[ \t]*:(?:[ \t]|\r\n[ \t])*(?:(?:[^f \t\r]|f[^o]|fo[^r]|for[^m]|form[^-]|form-[^d]|form-d[^a]|form-da[^t]|form-dat[^a]|form-data[ \t]*[^; \t\r])|\r\n[^ \t])|" +
                # A name of a field or file that is not UTF-8.
                "content-disposition[ \t]*:(?:(?u:[^\r\n])|\r\n[ \t])*(?:[\x80-\xc1\xf5-\xff]|[\xc2-\xdf][^\x80-\xbf]|\xe0[^\xa0-\xbf]|\xed[^\x80-\x9f]|[\xe1-\xec\xee\xef][^\x80-\xbf]|[\xe0-\xef][\x80-\xbf][^\x80-\xbf]|\xf0[^\x90-\xbf]|\xf4[^\x80-\x8f]|[\xf1-\xf3][^\x80-\xbf]|[\xf0-\xf4][\x80-\xbf][^\x80-\xbf]|[\xf0-\xf4][\x80-\xbf]{2}[^\x80-\xbf])|" +
                # A Content-Length that is not a number.
                "content-length[ \t]*:[ \t]*(?:[^0-9 \t]|0[0-9]|[0-9]+[^0-9\r]))|" +
            # More than 8 headers: the limit of Zope.
            "(?:[-0-9A-Za-z_]+[ \t]*:[^\x00-\x08\x0a-\x1f\x7f]*\r\n(?:[ \t][^\x00-\x08\x0a-\x1f\x7f]*\r\n)*){8}[-0-9A-Za-z_]))")) {
        if (plone_multipart.group(1) ~ "\r") {
            set req.http.x-plone-waf = "body-multipart-header attack-protocol CWE-20";
        } else {
            set req.http.x-plone-waf = "body-multipart attack-protocol CWE-20";
        }
    }
    # Protocol enforcement: the charset of a part (CWE-172).  Zope decodes the
    # value of a part with the charset of its own Content-Type, and in UTF-7,
    # UTF-16 or EBCDIC (cp037) the rules for the fields don't see it.  The
    # same charsets as for the request: UTF-8, ASCII and Latin-1, written out
    # letter by letter.  Browsers send none.
    elseif (plone_multipart.capture_req_body("(?-u)(?:\A|\r\n)--" + req.http.x-plone-boundary +
        "\r\n(?:[^\r\n]+\r\n)*?(?i:content-type)[ \t]*:(?:[^\r\n]|\r\n[ \t])*?(?i:charset)[ \t]*=[ \t]*(?i:\x22\x22|\x22?(?:" +
            "[-0-9A-Za-z!#$%&'*+.^_`|~&&[^ailu]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "[; \t\r]|" +
            "a[-0-9A-Za-z!#$%&'*+.^_`|~&&[^s]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "a[\x22; \t\r]|" +
            "i[-0-9A-Za-z!#$%&'*+.^_`|~&&[^s]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "i[\x22; \t\r]|" +
            "l[-0-9A-Za-z!#$%&'*+.^_`|~&&[^a]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "l[\x22; \t\r]|" +
            "u[-0-9A-Za-z!#$%&'*+.^_`|~&&[^st]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "u[\x22; \t\r]|" +
            "as[-0-9A-Za-z!#$%&'*+.^_`|~&&[^c]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "as[\x22; \t\r]|" +
            "is[-0-9A-Za-z!#$%&'*+.^_`|~&&[^o]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "is[\x22; \t\r]|" +
            "la[-0-9A-Za-z!#$%&'*+.^_`|~&&[^t]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "la[\x22; \t\r]|" +
            "us[-0-9A-Za-z!#$%&'*+.^_`|~&&[^-]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "us[\x22; \t\r]|" +
            "ut[-0-9A-Za-z!#$%&'*+.^_`|~&&[^f]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "ut[\x22; \t\r]|" +
            "asc[-0-9A-Za-z!#$%&'*+.^_`|~&&[^i]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "asc[\x22; \t\r]|" +
            "iso[-0-9A-Za-z!#$%&'*+.^_`|~&&[^-8_]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso[\x22; \t\r]|" +
            "lat[-0-9A-Za-z!#$%&'*+.^_`|~&&[^i]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "lat[\x22; \t\r]|" +
            "us-[-0-9A-Za-z!#$%&'*+.^_`|~&&[^a]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "us-[\x22; \t\r]|" +
            "utf[-0-9A-Za-z!#$%&'*+.^_`|~&&[^-8_]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "utf[\x22; \t\r]|" +
            "asci[-0-9A-Za-z!#$%&'*+.^_`|~&&[^i]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "asci[\x22; \t\r]|" +
            "iso-[-0-9A-Za-z!#$%&'*+.^_`|~&&[^8]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso-[\x22; \t\r]|" +
            "iso8[-0-9A-Za-z!#$%&'*+.^_`|~&&[^8]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso8[\x22; \t\r]|" +
            "iso_[-0-9A-Za-z!#$%&'*+.^_`|~&&[^8]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso_[\x22; \t\r]|" +
            "lati[-0-9A-Za-z!#$%&'*+.^_`|~&&[^n]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "lati[\x22; \t\r]|" +
            "us-a[-0-9A-Za-z!#$%&'*+.^_`|~&&[^s]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "us-a[\x22; \t\r]|" +
            "utf-[-0-9A-Za-z!#$%&'*+.^_`|~&&[^8]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "utf-[\x22; \t\r]|utf8[-0-9A-Za-z!#$%&'*+.^_`|~]+|" +
            "utf_[-0-9A-Za-z!#$%&'*+.^_`|~&&[^8]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "utf_[\x22; \t\r]|ascii[-0-9A-Za-z!#$%&'*+.^_`|~]+|" +
            "iso-8[-0-9A-Za-z!#$%&'*+.^_`|~&&[^8]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso-8[\x22; \t\r]|" +
            "iso88[-0-9A-Za-z!#$%&'*+.^_`|~&&[^5]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso88[\x22; \t\r]|" +
            "iso_8[-0-9A-Za-z!#$%&'*+.^_`|~&&[^8]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso_8[\x22; \t\r]|" +
            "latin[-0-9A-Za-z!#$%&'*+.^_`|~&&[^-1_]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "latin[\x22; \t\r]|" +
            "us-as[-0-9A-Za-z!#$%&'*+.^_`|~&&[^c]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "us-as[\x22; \t\r]|utf-8[-0-9A-Za-z!#$%&'*+.^_`|~]+|" +
            "utf_8[-0-9A-Za-z!#$%&'*+.^_`|~]+|" +
            "iso-88[-0-9A-Za-z!#$%&'*+.^_`|~&&[^5]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso-88[\x22; \t\r]|" +
            "iso885[-0-9A-Za-z!#$%&'*+.^_`|~&&[^9]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso885[\x22; \t\r]|" +
            "iso_88[-0-9A-Za-z!#$%&'*+.^_`|~&&[^5]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso_88[\x22; \t\r]|" +
            "latin-[-0-9A-Za-z!#$%&'*+.^_`|~&&[^1]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "latin-[\x22; \t\r]|latin1[-0-9A-Za-z!#$%&'*+.^_`|~]+|" +
            "latin_[-0-9A-Za-z!#$%&'*+.^_`|~&&[^1]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "latin_[\x22; \t\r]|" +
            "us-asc[-0-9A-Za-z!#$%&'*+.^_`|~&&[^i]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "us-asc[\x22; \t\r]|" +
            "iso-885[-0-9A-Za-z!#$%&'*+.^_`|~&&[^9]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso-885[\x22; \t\r]|" +
            "iso8859[-0-9A-Za-z!#$%&'*+.^_`|~&&[^-_]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso8859[\x22; \t\r]|" +
            "iso_885[-0-9A-Za-z!#$%&'*+.^_`|~&&[^9]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso_885[\x22; \t\r]|latin-1[-0-9A-Za-z!#$%&'*+.^_`|~]+|" +
            "latin_1[-0-9A-Za-z!#$%&'*+.^_`|~]+|" +
            "us-asci[-0-9A-Za-z!#$%&'*+.^_`|~&&[^i]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "us-asci[\x22; \t\r]|" +
            "iso-8859[-0-9A-Za-z!#$%&'*+.^_`|~&&[^-_]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso-8859[\x22; \t\r]|" +
            "iso8859-[-0-9A-Za-z!#$%&'*+.^_`|~&&[^1]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso8859-[\x22; \t\r]|" +
            "iso8859_[-0-9A-Za-z!#$%&'*+.^_`|~&&[^1]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso8859_[\x22; \t\r]|" +
            "iso_8859[-0-9A-Za-z!#$%&'*+.^_`|~&&[^-_]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso_8859[\x22; \t\r]|us-ascii[-0-9A-Za-z!#$%&'*+.^_`|~]+|" +
            "iso-8859-[-0-9A-Za-z!#$%&'*+.^_`|~&&[^1]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso-8859-[\x22; \t\r]|" +
            "iso-8859_[-0-9A-Za-z!#$%&'*+.^_`|~&&[^1]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso-8859_[\x22; \t\r]|iso8859-1[-0-9A-Za-z!#$%&'*+.^_`|~]+|" +
            "iso8859_1[-0-9A-Za-z!#$%&'*+.^_`|~]+|" +
            "iso_8859-[-0-9A-Za-z!#$%&'*+.^_`|~&&[^1]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso_8859-[\x22; \t\r]|" +
            "iso_8859_[-0-9A-Za-z!#$%&'*+.^_`|~&&[^1]][-0-9A-Za-z!#$%&'*+.^_`|~]*|" +
            "iso_8859_[\x22; \t\r]|iso-8859-1[-0-9A-Za-z!#$%&'*+.^_`|~]+|" +
            "iso-8859_1[-0-9A-Za-z!#$%&'*+.^_`|~]+|" +
            "iso_8859-1[-0-9A-Za-z!#$%&'*+.^_`|~]+|" +
            "iso_8859_1[-0-9A-Za-z!#$%&'*+.^_`|~]+" +
        "))")) {
        set req.http.x-plone-waf = "body-charset attack-protocol CWE-172";
    }
    unset req.http.x-plone-boundary;
    # A match keeps a copy of the whole body until the end of the request:
    # another match replaces it.
    if (plone_multipart.capture("", "")) {
    }
}

# The rules of plone_block_junk_query for a form in the request body
# (virtual patching of Plone Security Hotfix 20261215).  Zope reads the fields
# of a form body like those of the query string, so a :method in the body
# calls a tool just the same:
#
#     POST /    plone_utils/deleteObjectsByPaths:method=1&paths:list=/Plone
#
# Zope reads the body of a POST, PUT or PATCH as a form when it is
# urlencoded or multipart/form-data, or has no Content-Type.  plone.restapi
# reads any other body of an API request as JSON, whatever its Content-Type,
# and the field data of a multipart form too: the rules for JSON below.  Not
# a TUS upload (application/offset+octet-stream), which is a file.
#
# The body is buffered in Varnish to read it, up to 10 MB, and a bigger one
# is refused.  A site where editors upload bigger files raises the limit in
# its own vcl_init (Volto sends files as JSON):
#
#     sub vcl_init {
#         var.global_set("plone_body_limit", "100MB");
#     }
#
# bodyaccess.rematch_req_body gives 1 for a match, 0 for none, and -1 when
# the regular expression fails (match limit, JIT stack: a body made for
# that).  So an error blocks: a rule that blocks on a match tests != 0, a
# positive model (the body must match) != 1.  Only a signal for a limit or
# another rule (x-plone-login, x-plone-nomail, x-plone-fts) tests == 1.
sub plone_block_junk_body {
    unset req.http.x-plone-json;
    # Protocol enforcement: a multipart form without a body, or without one
    # boundary that the rules can check (CWE-20), see
    # plone_block_junk_multipart.  Zope reads the parameters from left to
    # right ("; *name *= *"), so the rules take the same boundary only when
    # there is one boundary parameter, with no quote in front of it (a
    # "; boundary=" inside a quoted value is no parameter for Zope), and it is
    # a token or printable ASCII in quotes without a backslash.  Browsers and
    # HTTP libraries send one token (----WebKitFormBoundary...).
    if (req.method ~ "^(POST|PUT|PATCH|DELETE)$" &&
        req.http.Content-Type ~ "(?i)^\s*multipart/form-data\s*(;|$)" &&
        ((req.method != "DELETE" && !req.http.Transfer-Encoding && std.integer(req.http.Content-Length, 0) == 0) ||
         req.http.Content-Type !~ "(?i); *boundary *= *(?:[A-Za-z0-9!#$%&'*+.^_`|~-]+|\x22[ !#-\[\]-~]+\x22) *(?:;|$)" ||
         req.http.Content-Type ~ "(?i); *boundary *=[\s\S]*; *boundary *=" ||
         req.http.Content-Type ~ "\x22[\s\S]*; *(?i:boundary) *=")) {
        set req.http.x-plone-waf = "body-multipart attack-protocol CWE-20";
        call plone_waf_log;
        return (synth(400, "Bad Request"));
    }
    # Zope keeps the body of every method but GET, and the login of
    # plone.restapi (JWT) reads a login and password from a JSON body
    # whatever the method: for the other methods (OPTIONS, HEAD, ...) only
    # that is read, below.
    if (req.method == "GET" ||
        (!req.http.Transfer-Encoding && std.integer(req.http.Content-Length, 0) == 0)) {
        return;
    }
    # The type up to the ;, as Zope takes it.  Two Content-Type headers are
    # joined, as the WSGI server does (std.collect in plone_block_junk).
    set req.http.x-plone-form = std.tolower(regsuball(
        regsub(req.http.Content-Type, ";.*$", ""), "^\s+|\s+$", ""));
    # An API request, as plone.rest sees it: /++api++, or JSON in Accept.
    # plone.restapi reads the body as JSON whatever the type, also without
    # one or as an urlencoded form (and Zope reads those as a form: they get
    # both rules).  Not the chunks of a TUS upload, which are a file.  Not a
    # view (@@): plone.rest has no service there, and Classic UI uploads
    # files to one with JSON in Accept (pat-upload).  A body of JSON on any
    # other path is read for a login and password: the login of
    # plone.restapi (JWT) parses it (plone_block_junk_json_parse).
    if (req.url ~ "^[^?]*/(\+|%2[bB]){2}api(\+|%2[bB]){2}(/|\?|$)" ||
        (req.http.Accept ~ "(?i)application/json" &&
         req.url !~ "^[^?]*/(@|%40){2}")) {
        if (req.http.x-plone-form != "application/offset+octet-stream") {
            set req.http.x-plone-json = "1";
        }
    } elseif (req.http.x-plone-form == "application/json") {
        # Only for the login and password below.
        set req.http.x-plone-json = "login";
    }
    if (req.method !~ "^(POST|PUT|PATCH|DELETE)$") {
        if (req.http.x-plone-form != "application/json") {
            unset req.http.x-plone-form;
            unset req.http.x-plone-json;
            return;
        }
        set req.http.x-plone-json = "login";
    }
    if (req.http.x-plone-form !~ "^(multipart/form-data|application/x-www-form-urlencoded|application/x-url-encoded)?$" &&
        !req.http.x-plone-json) {
        unset req.http.x-plone-form;
        return;
    }

    # Protocol enforcement: the charset of a form (CWE-172, encoding error).
    # Zope decodes an urlencoded form with the charset of the Content-Type,
    # and in UTF-7, UTF-16 or EBCDIC (cp037) the rules below don't find the
    # names.  A multipart form is decoded part by part, with the charset of
    # each part (plone_block_junk_multipart); the one of the request counts
    # too.  Browsers send none, or UTF-8.  Not for JSON: plone.restapi takes
    # the encoding from the body (plone_block_junk_json).
    if (req.http.x-plone-form ~ "^(multipart/form-data|application/x-www-form-urlencoded|application/x-url-encoded)?$" &&
        req.http.Content-Type ~ "(?i)charset\s*+=\s*+\x22?+(?!(utf[-_]?8|(us-)?ascii|iso[-_]?8859[-_]1|latin[-_]?1)\x22?\s*(;|,|$))") {
        set req.http.x-plone-waf = "body-charset attack-protocol CWE-172";
        call plone_waf_log;
        return (synth(415, "Unsupported Media Type"));
    }

    # Resource exhaustion (CWE-770): Varnish keeps the body in memory while
    # it reads it.  A bigger body can't be read, and is refused: by its
    # Content-Length with a 413, and a chunked one, when it turns out too big,
    # with a 400 from Varnish itself.
    if (std.bytes(req.http.Content-Length, 0B) > std.bytes(var.global_get("plone_body_limit"), 10MB) ||
        !std.cache_req_body(std.bytes(var.global_get("plone_body_limit"), 10MB))) {
        set req.http.x-plone-waf = "body-size attack-protocol CWE-770";
        call plone_waf_log;
        return (synth(413, "Content Too Large"));
    }

    if (req.http.x-plone-json == "1") {
        call plone_block_junk_json;
    } elseif (req.http.x-plone-json == "login") {
        call plone_block_junk_json_parse;
    }
    # A login and a password anywhere but in POST @login: the login of
    # plone.restapi (JWT) reads them from any JSON body (ratelimit-login).
    # On another path a body with a letter as an escape (\u0070assword)
    # counts too: the rule of plone_block_junk_json that refuses it is for
    # the REST API only.
    if (req.http.x-plone-json && !req.http.x-plone-waf &&
        req.http.x-plone-api-keys != "login" &&
        ((bodyaccess.rematch_req_body("\x22login\x22\s*+:") == 1 &&
          bodyaccess.rematch_req_body("\x22password\x22\s*+:") == 1) ||
         (req.http.x-plone-json == "login" &&
          bodyaccess.rematch_req_body("(?i)(?<!\\)(?:\\\\)*+\\u00(?:3[0-9]|[46][1-9a-f]|[57][0-9a]|5f)") == 1))) {
        set req.http.x-plone-login = "1";
    }
    if (req.http.x-plone-waf) {
    } elseif (req.http.x-plone-form == "multipart/form-data") {
        # Exposed dangerous methods (CWE-749): a part named with :method or
        # :action.  Zope decodes no other characters in these names.
        # Plone's own forms with :action are urlencoded, those with :method
        # are in the ZMI.
        if (bodyaccess.rematch_req_body("(?im)^content-disposition\s*:(?:[^\r\n]|\r?\n[ \t])*:(default_)?(method|action)\b") != 0) {
            set req.http.x-plone-waf = "body-system CWE-749 CAPEC-1";
        }
        # The security filter of the catalog (CWE-639), as a field name, and
        # as the start of a value (query.i:records=allowedRolesAndUsers_range
        # for @@querybuilder_html_results), as for an urlencoded form.
        elseif (bodyaccess.rematch_req_body("(?im)^content-disposition\s*:(?:[^\r\n]|\r?\n[ \t])*allowedRolesAndUsers") != 0 ||
                bodyaccess.rematch_req_body("(?m)^(?i:content-disposition)\s*:(?:[^\r\n]|\r?\n[ \t])*\r?\n(?:[^\r\n]++\r?\n)*?\r?\n(?i:allowedRolesAndUsers)") != 0) {
            set req.http.x-plone-waf = "body-catalog CWE-639";
        }
        else {
            call plone_block_junk_multipart;
        }
    } elseif (req.http.x-plone-form ~ "^(application/x-www-form-urlencoded|application/x-url-encoded)?$") {
        # Exposed dangerous methods (CWE-749): any field with :method in its
        # name, whatever it calls: only the forms of the ZMI have one, and
        # those are used on the backend itself.  A field with :action, when
        # that field (name or value) has a system object of
        # plone_block_junk_system or a letter, digit or _ URL encoded: Plone's
        # own fields with :action (portlets, content rules) name a view.  And
        # a name with one encoded, which would hide the marker: browsers
        # never encode them (URL encoding abuse, CWE-177).
        if (bodyaccess.rematch_req_body("(?:^|&)[^&=]*?(?::|%3[aA])(?:default_)?method(?:[=&:.]|%3[aAdD]|%2[eE]|$)") != 0 ||
            bodyaccess.rematch_req_body("(?:^|&)(?=[^&]*?(?::|%3[aA])(?:default_)?action(?:[=&:.]|%3[aAdD]|%2[eE]|$))[^&]*?(?:(?:^|(?<=[&=/:])|%2[fF]|%3[aAdD])(?:portal_[A-Za-z0-9_]+|acl_users|caching_policy_manager|content_type_registry|error_log|mimetypes_registry|plone_utils|translation_service|HTTPCache|MailHost|RAMCache|ResourceRegistryCache|browser_id_manager|session_data_manager|virtual_hosting|Control_Panel|manage(?:_[A-Za-z0-9_]+)?)(?:[/:=&]|%2[fF]|%3[aAdD]|$)|%(?i:3[0-9]|[46][1-9a-f]|[57][0-9a]|5f))") != 0) {
            set req.http.x-plone-waf = "body-system CWE-749 CAPEC-1";
        }
        # The same with a view of an add-on that plone_block_junk_path blocks
        # (metrics:action=1).
        elseif (bodyaccess.rematch_req_body("(?:^|&)(?=[^&]*?(?::|%3[aA])(?:default_)?action(?:[=&:.]|%3[aAdD]|%2[eE]|$))[^&]*?(?:^|(?<=[&=/:@])|(?<=%40|%2[bBfF]|%3[aAdD]))(?:metrics|captcha(?:-|%2[dD])verify)(?:(?:/|%2[fF])(?:\.|%2[eE])?)*+(?:[:=&]|%3[aAdD]|$)") != 0) {
            set req.http.x-plone-waf = "body-system CWE-749 CAPEC-1";
        }
        # A service of plone.rest by its view name in a field with :action,
        # which Zope publishes (see plone_block_api), as its value or as its
        # name (POST_application_json_@workflow/publish:action=1): the rules
        # for the REST API would not see it.  Also when the body is JSON as
        # well (plone.restapi reads it).
        elseif (bodyaccess.rematch_req_body("(?:^|&)(?=[^&]*?(?::|%3[aA])(?:default_)?action(?:[=&:.]|%3[aAdD]|%2[eE]|$))[^&]*?(?:(?<![A-Za-z0-9_])|(?<=%40|%2[bBdDfF]|%3[dD]))(?:GET|POST|PUT|PATCH|DELETE|OPTIONS)_(?:application|text|multipart|\*)_") != 0) {
            set req.http.x-plone-waf = "api-service attack-protocol CWE-436";
        }
        elseif (bodyaccess.rematch_req_body("(?i)(?:^|&)(?>[^&=%]*+(?:%(?!(?:3[0-9]|[46][1-9a-f]|[57][0-9a]|5f))[^&=%]*+)*+)%(?:3[0-9]|[46][1-9a-f]|[57][0-9a]|5f)") != 0) {
            set req.http.x-plone-waf = "body-system attack-protocol CWE-177";
        }
        # The security filter of the catalog (CWE-639): the same as in the
        # query string.
        elseif (bodyaccess.rematch_req_body("(?i)allowedRolesAndUsers") != 0) {
            set req.http.x-plone-waf = "body-catalog CWE-639";
        }
        # URL encoding abuse (CWE-177): a letter, digit or _ URL encoded in a
        # value, which hides a name from the rules above, such as
        # query.i:records=%61llowedRolesAndUsers_range.  Browsers never
        # encode them.
        elseif (bodyaccess.rematch_req_body("(?i)%(?:3[0-9]|[46][1-9a-f]|[57][0-9a]|5f)") != 0) {
            set req.http.x-plone-waf = "body-encoded attack-protocol CWE-177";
        }
    }
    # The virtual patches of plone_block_junk for sort_on (sort_on-text),
    # the other sort parameters (sort-param), the operator of an index
    # (operator) and SearchableText, in a form in the body: Zope reads it
    # like the query string (a POST to @@search).
    # SearchableText also counts once in the query string (x-plone-text).
    # In multipart, Zope decodes nothing in a name.
    if (req.http.x-plone-waf) {
    } elseif (req.http.x-plone-form == "multipart/form-data") {
        if (bodyaccess.rematch_req_body("(?m)^(?i:content-disposition)\s*:(?:[^\r\n]|\r?\n[ \t])*?[;\s](?i:name)[ \t]*=[ \t]*\x22?sort_on(?::[A-Za-z0-9_-]+)*+(?=[\x22;\s]|$)(?:[^\r\n]|\r?\n[ \t])*\r?\n(?:[^\r\n]++\r?\n)*?\r?\n(?:Title|Description|SearchableText)\r?\n--") != 0 ||
            bodyaccess.rematch_req_body("(?m)^(?i:content-disposition)\s*:(?:[^\r\n]|\r?\n[ \t])*?[;\s](?i:name)[ \t]*=[ \t]*\x22?sort_on(?::[A-Za-z0-9_-]+)*?:(?:tokens|lines)(?::[A-Za-z0-9_-]+)*+(?=[\x22;\s]|$)(?:[^\r\n]|\r?\n[ \t])*\r?\n(?:[^\r\n]++\r?\n)*?\r?\n(?:(?!(?:Title|Description|SearchableText)\s)\S*+\s++(?!(?<=\n)--))*+(?:Title|Description|SearchableText)\s") != 0) {
            set req.http.x-plone-waf = "sort_on-text CWE-20";
        } elseif (bodyaccess.rematch_req_body("(?m)^(?i:content-disposition)\s*:(?:[^\r\n]|\r?\n[ \t])*?[;\s](?i:name)[ \t]*=[ \t]*\x22?sort(?:-(?:on|order|limit)(?=[\x22;\s:.]|$)|_(?:order|limit)[:.])") != 0 ||
                  bodyaccess.rematch_req_body("(?m)^(?i:content-disposition)\s*:(?:[^\r\n]|\r?\n[ \t])*?[;\s](?i:name)[ \t]*=[ \t]*\x22?query\.i(?::[A-Za-z0-9_-]+)*+(?=[\x22;\s]|$)(?:[^\r\n]|\r?\n[ \t])*\r?\n(?:[^\r\n]++\r?\n)*?\r?\nsort[-_](?:on|order|limit)\r?\n--") != 0) {
            set req.http.x-plone-waf = "sort-param CWE-20";
        } elseif (bodyaccess.rematch_req_body("(?m)^(?i:content-disposition)\s*:(?:[^\r\n]|\r?\n[ \t])*?[;\s](?i:name)[ \t]*=[ \t]*\x22?[A-Za-z0-9_]++\.operator(?::[A-Za-z0-9_-]+)*+(?=[\x22;\s]|$)(?:[^\r\n]|\r?\n[ \t])*\r?\n(?:[^\r\n]++\r?\n)*?\r?\n(?!(?i:and|or)\r?\n--)") != 0) {
            set req.http.x-plone-waf = "operator CWE-20";
        } elseif (bodyaccess.rematch_req_body("(?m)^(?i:content-disposition)\s*:(?:[^\r\n]|\r?\n[ \t])*?[;\s](?i:name)[ \t]*=[ \t]*\x22?SearchableText(?:(?::[A-Za-z0-9_-]+)*?:(?:list|tokens|lines)|\.[^\x22;\s]*?:records?)(?=[\x22;\s]|$)") != 0 ||
                  bodyaccess.rematch_req_body("(?m)^(?i:content-disposition)\s*:(?:[^\r\n]|\r?\n[ \t])*?[;\s](?i:name)[ \t]*=[ \t]*\x22?SearchableText(?!:default(?=[\x22;\s]|$))(?=[\x22;\s:]|$)[\s\S]*?(?m)^(?i:content-disposition)\s*:(?:[^\r\n]|\r?\n[ \t])*?[;\s](?i:name)[ \t]*=[ \t]*\x22?SearchableText(?!:default(?=[\x22;\s]|$))(?=[\x22;\s:]|$)") != 0 ||
                  (req.http.x-plone-text && bodyaccess.rematch_req_body("(?m)^(?i:content-disposition)\s*:(?:[^\r\n]|\r?\n[ \t])*?[;\s](?i:name)[ \t]*=[ \t]*\x22?SearchableText(?!:default(?=[\x22;\s]|$))(?=[\x22;\s:]|$)") != 0)) {
            set req.http.x-plone-waf = "SearchableText attack-protocol CWE-235 CAPEC-460";
        }
    } elseif (req.http.x-plone-form ~ "^(application/x-www-form-urlencoded|application/x-url-encoded)?$") {
        if (bodyaccess.rematch_req_body("(?:\A|&)sort_on(?:(?::|%3[aA])[A-Za-z0-9_-]+)*+=(?:Title|Description|SearchableText)(?:&|\z)") != 0 ||
            bodyaccess.rematch_req_body("(?:\A|&)sort_on(?:(?::|%3[aA])[A-Za-z0-9_-]+)*?(?::|%3[aA])(?:tokens|lines)(?:(?::|%3[aA])[A-Za-z0-9_-]+)*+=(?:[^&]*?(?:\+|%20|%09|%0[aAdD]))?(?:Title|Description|SearchableText)(?:\+|%20|%09|%0[aAdD]|&|\z)") != 0) {
            set req.http.x-plone-waf = "sort_on-text CWE-20";
        } elseif (bodyaccess.rematch_req_body("(?:\A|&)sort(?:(?:-|%2[dD])(?:on|order|limit)(?:[:.=&]|%3[aA]|%2[eE]|\z)|_(?:order|limit)(?:[:.]|%3[aA]|%2[eE]))") != 0 ||
                  bodyaccess.rematch_req_body("(?:\A|&)query(?:\.|%2[eE])i(?:(?::|%3[aA])[A-Za-z0-9_-]+)*+=sort(?:[-_]|%2[dD])(?:on|order|limit)(?:&|\z)") != 0) {
            set req.http.x-plone-waf = "sort-param CWE-20";
        } elseif (bodyaccess.rematch_req_body("(?:\A|&)[A-Za-z0-9_]++(?:\.|%2[eE])operator(?:(?::|%3[aA])[A-Za-z0-9_-]+)*+(?:=(?!(?i:and|or)(?:&|\z))|&|\z)") != 0) {
            set req.http.x-plone-waf = "operator CWE-20";
        } elseif (bodyaccess.rematch_req_body("(?:\A|&)SearchableText(?:(?:(?::|%3[aA])[A-Za-z0-9_-]+)*?(?::|%3[aA])(?:list|tokens|lines)(?::|%3[aA]|=|&|\z)|(?:\.|%2[eE])[^&=]*?(?::|%3[aA])records?(?::|%3[aA]|=|&|\z))") != 0 ||
                  bodyaccess.rematch_req_body("(?:\A|&)SearchableText(?!(?::|%3[aA])default(?::|%3[aA]|=|&|\z))(?=[:=&]|%3[aA]|\z)[\s\S]*?&SearchableText(?!(?::|%3[aA])default(?::|%3[aA]|=|&|\z))(?=[:=&]|%3[aA]|\z)") != 0 ||
                  (req.http.x-plone-text && bodyaccess.rematch_req_body("(?:\A|&)SearchableText(?!(?::|%3[aA])default(?::|%3[aA]|=|&|\z))(?=[:=&]|%3[aA]|\z)") != 0)) {
            set req.http.x-plone-waf = "SearchableText attack-protocol CWE-235 CAPEC-460";
        }
    }
    # A password in a form on any page: PAS takes __ac_name and
    # __ac_password from every request (ratelimit-login).  Also with a
    # converter, its : URL encoded too (Zope decodes the name).
    if (!req.http.x-plone-waf &&
        ((req.http.x-plone-form == "multipart/form-data" &&
          bodyaccess.rematch_req_body("(?im)^content-disposition\s*:(?:[^\r\n]|\r?\n[ \t])*name[ \t]*=[ \t]*\x22?__ac_password") != 0) ||
         (req.http.x-plone-form ~ "^(application/x-www-form-urlencoded|application/x-url-encoded)?$" &&
          bodyaccess.rematch_req_body("(?:^|&)__ac_password(?:(?:[:.]|%3[aA]|%2[eE])[^=&]*)?=") != 0))) {
        set req.http.x-plone-login = "1";
    }
    unset req.http.x-plone-form;
    unset req.http.x-plone-json;
    unset req.http.x-plone-api-keys;
    if (req.http.x-plone-waf ~ "^body-charset ") {
        call plone_waf_log;
        return (synth(415, "Unsupported Media Type"));
    } elseif (req.http.x-plone-waf) {
        call plone_waf_log;
        return (synth(400, "Bad Request"));
    }
}

# The rules for any body that Python parses as JSON: on the REST API, and
# application/json on any path (the login of plone.restapi, JWT).  Sets
# x-plone-waf, or returns a 415.
sub plone_block_junk_json_parse {
    # Protocol enforcement: the encoding of JSON (CWE-172).  Python reads
    # JSON in UTF-16 and UTF-32 too, by its first bytes, and in those the
    # rules don't find a name.  Browsers and Volto send UTF-8.
    if (bodyaccess.rematch_req_body("\A(?:\xfe\xff|\xff\xfe|\x00|[^\x00]\x00)") != 0) {
        set req.http.x-plone-waf = "body-charset attack-protocol CWE-172";
        call plone_waf_log;
        return (synth(415, "Unsupported Media Type"));
    }
    # Uncontrolled recursion (CWE-674): arrays or objects 100 or more levels
    # deep, as Python's json reads them: from the start of the body (or of a
    # line, for the field data of a multipart form), with keys, text,
    # numbers and closed arrays and objects before the next level ([[[[,
    # {"a":{"a":, [0,[0, [[],[[], or [{"a":0},[).  Brackets in a string
    # don't count.  Python reads JSON recursively: too deep a body gives a
    # server error in Plone, which neither plone.restapi nor PAS catches
    # (RecursionError, at about 1000 levels with Python 3.11 and 10000 with
    # 3.12 and 3.13).  Blocks in Volto, even in grids and columns, nest a
    # few levels.
    # The 100 levels are a chain.  A level that k levels more must follow
    # skips the closed arrays and objects at most k-1 deep (c1 to c98, a
    # named group each), and enters the next open one: one that deep can
    # hold the rest of the chain.  Possessive and anchored, so each
    # character is read a few times at most, and a page of Volto of 10 MB
    # stays below pcre2_match_limit.  Made with Python:
    #     a = r'(?<a>[^\[\]{}\x22]++|\x22(?:[^\x22\\]++|\\.)*+\x22)'
    #     c = [r'(?<c1>[\[{](?&a)*+[\]}])'] + [
    #         rf'(?<c{k}>[\[{{](?:(?&a)|(?&c{k-1}))*+[\]}}])' for k in range(2, 99)]
    #     chain = ''.join(rf'[\[{{](?:(?&a)|(?&c{k-2}))*+' for k in range(100, 2, -1))
    #     (r'(?:\A(?:\xef\xbb\xbf)?|\n)\s*+' + chain + r'[\[{](?&a)*+[\[{]'
    #      + '(?(DEFINE)' + a + ''.join(c) + ')')
    if (bodyaccess.rematch_req_body("(?:\A(?:\xef\xbb\xbf)?|\n)\s*+[\[{](?:(?&a)|(?&c98))*+[\[{](?:(?&a)|(?&c97))*+[\[{](?:(?&a)|(?&c96))*+[\[{](?:(?&a)|(?&c95))*+[\[{](?:(?&a)|(?&c94))*+[\[{](?:(?&a)|(?&c93))*+[\[{](?:(?&a)|(?&c92))*+[\[{](?:(?&a)|(?&c91))*+[\[{](?:(?&a)|(?&c90))*+[\[{](?:(?&a)|(?&c89))*+[\[{](?:(?&a)|(?&c88))*+[\[{](?:(?&a)|(?&c87))*+[\[{](?:(?&a)|(?&c86))*+[\[{](?:(?&a)|(?&c85))*+[\[{](?:(?&a)|(?&c84))*+[\[{](?:(?&a)|(?&c83))*+[\[{](?:(?&a)|(?&c82))*+[\[{](?:(?&a)|(?&c81))*+[\[{](?:(?&a)|(?&c80))*+[\[{](?:(?&a)|(?&c79))*+[\[{](?:(?&a)|(?&c78))*+[\[{](?:(?&a)|(?&c77))*+[\[{](?:(?&a)|(?&c76))*+[\[{](?:(?&a)|(?&c75))*+[\[{](?:(?&a)|(?&c74))*+[\[{](?:(?&a)|(?&c73))*+[\[{](?:(?&a)|(?&c72))*+[\[{](?:(?&a)|(?&c71))*+[\[{](?:(?&a)|(?&c70))*+[\[{](?:(?&a)|(?&c69))*+[\[{](?:(?&a)|(?&c68))*+[\[{](?:(?&a)|(?&c67))*+[\[{](?:(?&a)|(?&c66))*+[\[{](?:(?&a)|(?&c65))*+[\[{](?:(?&a)|(?&c64))*+[\[{](?:(?&a)|(?&c63))*+[\[{](?:(?&a)|(?&c62))*+[\[{](?:(?&a)|(?&c61))*+[\[{](?:(?&a)|(?&c60))*+[\[{](?:(?&a)|(?&c59))*+[\[{](?:(?&a)|(?&c58))*+[\[{](?:(?&a)|(?&c57))*+[\[{](?:(?&a)|(?&c56))*+[\[{](?:(?&a)|(?&c55))*+[\[{](?:(?&a)|(?&c54))*+[\[{](?:(?&a)|(?&c53))*+[\[{](?:(?&a)|(?&c52))*+[\[{](?:(?&a)|(?&c51))*+[\[{](?:(?&a)|(?&c50))*+[\[{](?:(?&a)|(?&c49))*+[\[{](?:(?&a)|(?&c48))*+[\[{](?:(?&a)|(?&c47))*+[\[{](?:(?&a)|(?&c46))*+[\[{](?:(?&a)|(?&c45))*+[\[{](?:(?&a)|(?&c44))*+[\[{](?:(?&a)|(?&c43))*+[\[{](?:(?&a)|(?&c42))*+[\[{](?:(?&a)|(?&c41))*+[\[{](?:(?&a)|(?&c40))*+[\[{](?:(?&a)|(?&c39))*+[\[{](?:(?&a)|(?&c38))*+[\[{](?:(?&a)|(?&c37))*+[\[{](?:(?&a)|(?&c36))*+[\[{](?:(?&a)|(?&c35))*+[\[{](?:(?&a)|(?&c34))*+[\[{](?:(?&a)|(?&c33))*+[\[{](?:(?&a)|(?&c32))*+[\[{](?:(?&a)|(?&c31))*+[\[{](?:(?&a)|(?&c30))*+[\[{](?:(?&a)|(?&c29))*+[\[{](?:(?&a)|(?&c28))*+[\[{](?:(?&a)|(?&c27))*+[\[{](?:(?&a)|(?&c26))*+[\[{](?:(?&a)|(?&c25))*+[\[{](?:(?&a)|(?&c24))*+[\[{](?:(?&a)|(?&c23))*+[\[{](?:(?&a)|(?&c22))*+[\[{](?:(?&a)|(?&c21))*+[\[{](?:(?&a)|(?&c20))*+[\[{](?:(?&a)|(?&c19))*+[\[{](?:(?&a)|(?&c18))*+[\[{](?:(?&a)|(?&c17))*+[\[{](?:(?&a)|(?&c16))*+[\[{](?:(?&a)|(?&c15))*+[\[{](?:(?&a)|(?&c14))*+[\[{](?:(?&a)|(?&c13))*+[\[{](?:(?&a)|(?&c12))*+[\[{](?:(?&a)|(?&c11))*+[\[{](?:(?&a)|(?&c10))*+[\[{](?:(?&a)|(?&c9))*+[\[{](?:(?&a)|(?&c8))*+[\[{](?:(?&a)|(?&c7))*+[\[{](?:(?&a)|(?&c6))*+[\[{](?:(?&a)|(?&c5))*+[\[{](?:(?&a)|(?&c4))*+[\[{](?:(?&a)|(?&c3))*+[\[{](?:(?&a)|(?&c2))*+[\[{](?:(?&a)|(?&c1))*+[\[{](?&a)*+[\[{](?(DEFINE)(?<a>[^\[\]{}\x22]++|\x22(?:[^\x22\\]++|\\.)*+\x22)(?<c1>[\[{](?&a)*+[\]}])(?<c2>[\[{](?:(?&a)|(?&c1))*+[\]}])(?<c3>[\[{](?:(?&a)|(?&c2))*+[\]}])(?<c4>[\[{](?:(?&a)|(?&c3))*+[\]}])(?<c5>[\[{](?:(?&a)|(?&c4))*+[\]}])(?<c6>[\[{](?:(?&a)|(?&c5))*+[\]}])(?<c7>[\[{](?:(?&a)|(?&c6))*+[\]}])(?<c8>[\[{](?:(?&a)|(?&c7))*+[\]}])(?<c9>[\[{](?:(?&a)|(?&c8))*+[\]}])(?<c10>[\[{](?:(?&a)|(?&c9))*+[\]}])(?<c11>[\[{](?:(?&a)|(?&c10))*+[\]}])(?<c12>[\[{](?:(?&a)|(?&c11))*+[\]}])(?<c13>[\[{](?:(?&a)|(?&c12))*+[\]}])(?<c14>[\[{](?:(?&a)|(?&c13))*+[\]}])(?<c15>[\[{](?:(?&a)|(?&c14))*+[\]}])(?<c16>[\[{](?:(?&a)|(?&c15))*+[\]}])(?<c17>[\[{](?:(?&a)|(?&c16))*+[\]}])(?<c18>[\[{](?:(?&a)|(?&c17))*+[\]}])(?<c19>[\[{](?:(?&a)|(?&c18))*+[\]}])(?<c20>[\[{](?:(?&a)|(?&c19))*+[\]}])(?<c21>[\[{](?:(?&a)|(?&c20))*+[\]}])(?<c22>[\[{](?:(?&a)|(?&c21))*+[\]}])(?<c23>[\[{](?:(?&a)|(?&c22))*+[\]}])(?<c24>[\[{](?:(?&a)|(?&c23))*+[\]}])(?<c25>[\[{](?:(?&a)|(?&c24))*+[\]}])(?<c26>[\[{](?:(?&a)|(?&c25))*+[\]}])(?<c27>[\[{](?:(?&a)|(?&c26))*+[\]}])(?<c28>[\[{](?:(?&a)|(?&c27))*+[\]}])(?<c29>[\[{](?:(?&a)|(?&c28))*+[\]}])(?<c30>[\[{](?:(?&a)|(?&c29))*+[\]}])(?<c31>[\[{](?:(?&a)|(?&c30))*+[\]}])(?<c32>[\[{](?:(?&a)|(?&c31))*+[\]}])(?<c33>[\[{](?:(?&a)|(?&c32))*+[\]}])(?<c34>[\[{](?:(?&a)|(?&c33))*+[\]}])(?<c35>[\[{](?:(?&a)|(?&c34))*+[\]}])(?<c36>[\[{](?:(?&a)|(?&c35))*+[\]}])(?<c37>[\[{](?:(?&a)|(?&c36))*+[\]}])(?<c38>[\[{](?:(?&a)|(?&c37))*+[\]}])(?<c39>[\[{](?:(?&a)|(?&c38))*+[\]}])(?<c40>[\[{](?:(?&a)|(?&c39))*+[\]}])(?<c41>[\[{](?:(?&a)|(?&c40))*+[\]}])(?<c42>[\[{](?:(?&a)|(?&c41))*+[\]}])(?<c43>[\[{](?:(?&a)|(?&c42))*+[\]}])(?<c44>[\[{](?:(?&a)|(?&c43))*+[\]}])(?<c45>[\[{](?:(?&a)|(?&c44))*+[\]}])(?<c46>[\[{](?:(?&a)|(?&c45))*+[\]}])(?<c47>[\[{](?:(?&a)|(?&c46))*+[\]}])(?<c48>[\[{](?:(?&a)|(?&c47))*+[\]}])(?<c49>[\[{](?:(?&a)|(?&c48))*+[\]}])(?<c50>[\[{](?:(?&a)|(?&c49))*+[\]}])(?<c51>[\[{](?:(?&a)|(?&c50))*+[\]}])(?<c52>[\[{](?:(?&a)|(?&c51))*+[\]}])(?<c53>[\[{](?:(?&a)|(?&c52))*+[\]}])(?<c54>[\[{](?:(?&a)|(?&c53))*+[\]}])(?<c55>[\[{](?:(?&a)|(?&c54))*+[\]}])(?<c56>[\[{](?:(?&a)|(?&c55))*+[\]}])(?<c57>[\[{](?:(?&a)|(?&c56))*+[\]}])(?<c58>[\[{](?:(?&a)|(?&c57))*+[\]}])(?<c59>[\[{](?:(?&a)|(?&c58))*+[\]}])(?<c60>[\[{](?:(?&a)|(?&c59))*+[\]}])(?<c61>[\[{](?:(?&a)|(?&c60))*+[\]}])(?<c62>[\[{](?:(?&a)|(?&c61))*+[\]}])(?<c63>[\[{](?:(?&a)|(?&c62))*+[\]}])(?<c64>[\[{](?:(?&a)|(?&c63))*+[\]}])(?<c65>[\[{](?:(?&a)|(?&c64))*+[\]}])(?<c66>[\[{](?:(?&a)|(?&c65))*+[\]}])(?<c67>[\[{](?:(?&a)|(?&c66))*+[\]}])(?<c68>[\[{](?:(?&a)|(?&c67))*+[\]}])(?<c69>[\[{](?:(?&a)|(?&c68))*+[\]}])(?<c70>[\[{](?:(?&a)|(?&c69))*+[\]}])(?<c71>[\[{](?:(?&a)|(?&c70))*+[\]}])(?<c72>[\[{](?:(?&a)|(?&c71))*+[\]}])(?<c73>[\[{](?:(?&a)|(?&c72))*+[\]}])(?<c74>[\[{](?:(?&a)|(?&c73))*+[\]}])(?<c75>[\[{](?:(?&a)|(?&c74))*+[\]}])(?<c76>[\[{](?:(?&a)|(?&c75))*+[\]}])(?<c77>[\[{](?:(?&a)|(?&c76))*+[\]}])(?<c78>[\[{](?:(?&a)|(?&c77))*+[\]}])(?<c79>[\[{](?:(?&a)|(?&c78))*+[\]}])(?<c80>[\[{](?:(?&a)|(?&c79))*+[\]}])(?<c81>[\[{](?:(?&a)|(?&c80))*+[\]}])(?<c82>[\[{](?:(?&a)|(?&c81))*+[\]}])(?<c83>[\[{](?:(?&a)|(?&c82))*+[\]}])(?<c84>[\[{](?:(?&a)|(?&c83))*+[\]}])(?<c85>[\[{](?:(?&a)|(?&c84))*+[\]}])(?<c86>[\[{](?:(?&a)|(?&c85))*+[\]}])(?<c87>[\[{](?:(?&a)|(?&c86))*+[\]}])(?<c88>[\[{](?:(?&a)|(?&c87))*+[\]}])(?<c89>[\[{](?:(?&a)|(?&c88))*+[\]}])(?<c90>[\[{](?:(?&a)|(?&c89))*+[\]}])(?<c91>[\[{](?:(?&a)|(?&c90))*+[\]}])(?<c92>[\[{](?:(?&a)|(?&c91))*+[\]}])(?<c93>[\[{](?:(?&a)|(?&c92))*+[\]}])(?<c94>[\[{](?:(?&a)|(?&c93))*+[\]}])(?<c95>[\[{](?:(?&a)|(?&c94))*+[\]}])(?<c96>[\[{](?:(?&a)|(?&c95))*+[\]}])(?<c97>[\[{](?:(?&a)|(?&c96))*+[\]}])(?<c98>[\[{](?:(?&a)|(?&c97))*+[\]}]))") != 0) {
        set req.http.x-plone-waf = "body-depth CWE-674 CAPEC-230";
    }
}

# The rules for JSON in a body of the REST API that plone_block_junk_body
# has read.  Sets x-plone-waf, or returns a 415.  Regular expressions on the
# raw body: a name may be anywhere in it, also more than once (Python keeps
# the last).
sub plone_block_junk_json {
    call plone_block_junk_json_parse;
    if (req.http.x-plone-waf) {
        return;
    }
    # The security filter of the catalog (CWE-639), as in a form:
    # {"query": [{"i": "allowedRolesAndUsers_range", ...}]} for
    # @querystring-search (Plone Security Hotfix 20261215).  Only where a
    # JSON string starts with the name: a quote with no backslash before it
    # (or an even number).  The name in the text of a page is no index.
    if (bodyaccess.rematch_req_body("(?i)(?<!\\)(?:\\\\)*+\x22allowedRolesAndUsers") != 0) {
        set req.http.x-plone-waf = "body-catalog CWE-639";
    }
    # URL encoding abuse (CWE-177), in the form of JSON: a letter, digit or _
    # as an escape (\u0061), which hides a name from the rule above.
    # JSON.stringify of Volto escapes only control characters, and other
    # JSON libraries no letters or digits.  An escaped backslash before it
    # (\\u0041, an editor writing about JSON) is text, no escape.
    elseif (bodyaccess.rematch_req_body("(?i)(?<!\\)(?:\\\\)*+\\u00(?:3[0-9]|[46][1-9a-f]|[57][0-9a]|5f)") != 0) {
        set req.http.x-plone-waf = "body-encoded attack-protocol CWE-177";
    }
    # Input validation (CWE-20): Volto sends an object or an array to the
    # REST API; anything else gives a server error in plone.restapi.
    elseif (req.http.x-plone-api-keys &&
            bodyaccess.rematch_req_body("\A\s*+[\[{]") != 1) {
        set req.http.x-plone-waf = "api-body-json CWE-20";
    }
    # Mass assignment (CWE-915): the calls that a visitor makes and whose
    # body Volto fixes (plone_block_api_body) take an object with only its
    # keys, and only text, numbers, true, false or null as values (the form
    # block: any value).
    elseif (req.http.x-plone-api-keys == "login") {
        if (bodyaccess.rematch_req_body("\A\s*+\{\s*+(?:\x22(?:login|password)\x22\s*+:\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+)(?:\s*+,\s*+\x22(?:login|password)\x22\s*+:\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+))*+)?\s*+\}\s*+\z") != 1) {
            set req.http.x-plone-waf = "api-body-keys CWE-915";
        }
    } elseif (req.http.x-plone-api-keys == "reset-password") {
        # A body with a key changes or sets a password, without a mail: only
        # one without keys asks Plone to mail a link (ratelimit-mail).
        if (bodyaccess.rematch_req_body("\x22") == 1) {
            set req.http.x-plone-nomail = "1";
        }
        if (bodyaccess.rematch_req_body("\A\s*+\{\s*+(?:\x22(?:new_password|old_password|reset_token)\x22\s*+:\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+)(?:\s*+,\s*+\x22(?:new_password|old_password|reset_token)\x22\s*+:\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+))*+)?\s*+\}\s*+\z") != 1) {
            set req.http.x-plone-waf = "api-body-keys CWE-915";
        }
    } elseif (req.http.x-plone-api-keys == "email-notification") {
        # The contact form; captcha is the token of a contact form with
        # hCaptcha (@hcaptcha), which a site checks in Plone.
        if (bodyaccess.rematch_req_body("\A\s*+\{\s*+(?:\x22(?:captcha|from|message|name|subject)\x22\s*+:\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+)(?:\s*+,\s*+\x22(?:captcha|from|message|name|subject)\x22\s*+:\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+))*+)?\s*+\}\s*+\z") != 1) {
            set req.http.x-plone-waf = "api-body-keys CWE-915";
        }
    } elseif (req.http.x-plone-api-keys == "login-oidc") {
        # Single sign-on (volto-authomatic): the query string the provider
        # sent back (qs), and the id of the session.
        if (bodyaccess.rematch_req_body("\A\s*+\{\s*+(?:\x22(?:qs|session)\x22\s*+:\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+)(?:\s*+,\s*+\x22(?:qs|session)\x22\s*+:\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+))*+)?\s*+\}\s*+\z") != 1) {
            set req.http.x-plone-waf = "api-body-keys CWE-915";
        }
    } elseif (req.http.x-plone-api-keys == "login-authomatic") {
        if (bodyaccess.rematch_req_body("\A\s*+\{\s*+(?:\x22(?:publicUrl|qs|session)\x22\s*+:\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+)(?:\s*+,\s*+\x22(?:publicUrl|qs|session)\x22\s*+:\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+))*+)?\s*+\}\s*+\z") != 1) {
            set req.http.x-plone-waf = "api-body-keys CWE-915";
        }
    } elseif (req.http.x-plone-api-keys == "comments") {
        if (bodyaccess.rematch_req_body("\A\s*+\{\s*+(?:\x22(?:text)\x22\s*+:\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+)(?:\s*+,\s*+\x22(?:text)\x22\s*+:\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+))*+)?\s*+\}\s*+\z") != 1) {
            set req.http.x-plone-waf = "api-body-keys CWE-915";
        }
    } elseif (req.http.x-plone-api-keys == "submit-form") {
        # The form block: only the keys of volto-form-block at the top, as
        # collective.volto.formsupport also reads "from" and "subject" from
        # there for its mail.  Their values are arrays and objects (the
        # fields, the attachments, the captcha): any JSON, read with a
        # subroutine (v) for a value.  Not only for a visitor: Plone takes
        # a forged token for one, and lets it send the form.
        if (bodyaccess.rematch_req_body("\A\s*+\{\s*+(?:\x22(?:block_id|data|attachments|captcha)\x22\s*+:(?&v)(?:,\s*+\x22(?:block_id|data|attachments|captcha)\x22\s*+:(?&v))*+)?\}\s*+\z(?(DEFINE)(?<v>\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+|\[\s*+(?:(?&v)(?:,(?&v))*+)?\]|\{\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v)(?:,\s*+\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v))*+)?\})\s*+))") != 1) {
            set req.http.x-plone-waf = "api-body-keys CWE-915";
        }
    } elseif (req.http.x-plone-api-keys == "validate-email-address") {
        # Mails a code to the address in "email" (collective.volto.otp).
        if (bodyaccess.rematch_req_body("\A\s*+\{\s*+(?:\x22(?:email|uid)\x22\s*+:\s*+\x22(?:[^\x22\\]++|\\.)*+\x22(?:\s*+,\s*+\x22(?:email|uid)\x22\s*+:\s*+\x22(?:[^\x22\\]++|\\.)*+\x22)*+)?\s*+\}\s*+\z") != 1) {
            set req.http.x-plone-waf = "api-body-keys CWE-915";
        }
    } elseif (req.http.x-plone-api-keys == "captchaverify") {
        # eea.kitkat: the solution of the captcha.  It puts every key of
        # the body in the form of the request.
        if (bodyaccess.rematch_req_body("\A\s*+\{\s*+(?:\x22solution\x22\s*+:\s*+\x22(?:[^\x22\\]++|\\.)*+\x22\s*+)?\}\s*+\z") != 1) {
            set req.http.x-plone-waf = "api-body-keys CWE-915";
        }
    } elseif (req.http.x-plone-api-keys == "connector-data") {
        # eea.api.dataconnector: the filters of a chart or table (form,
        # data_query), as volto-datablocks sends them; any JSON as their
        # value, read with a subroutine (v).
        if (bodyaccess.rematch_req_body("\A\s*+\{\s*+(?:\x22(?:form|data_query)\x22\s*+:(?&v)(?:,\s*+\x22(?:form|data_query)\x22\s*+:(?&v))*+)?\}\s*+\z(?(DEFINE)(?<v>\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+|\[\s*+(?:(?&v)(?:,(?&v))*+)?\]|\{\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v)(?:,\s*+\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v))*+)?\})\s*+))") != 1) {
            set req.http.x-plone-waf = "api-body-keys CWE-915";
        }
    } elseif (req.http.x-plone-api-keys == "remove-background") {
        # collective.imageeditor: the image as a data URL, nothing else.
        if (bodyaccess.rematch_req_body("\A\s*+\{\s*+(?:\x22image\x22\s*+:\s*+\x22(?:[^\x22\\]++|\\.)*+\x22\s*+)?\}\s*+\z") != 1) {
            set req.http.x-plone-waf = "api-body-keys CWE-915";
        }
    } elseif (req.http.x-plone-api-keys == "bookmark") {
        # collective.bookmarks: what Classic UI (with created) and
        # volto-bookmarks (with queryparams) send; payload is any JSON.  Not
        # owner, which it takes from anyone: a bookmark in the list of
        # someone else, whose payload Classic UI shows as HTML.
        if (bodyaccess.rematch_req_body("\A\s*+\{\s*+(?:(?&k)(?:,\s*+(?&k))*+)?\}\s*+\z(?(DEFINE)(?<k>\x22(?:uid|group|queryparams)\x22\s*+:\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null)\s*+|\x22created\x22\s*+:\s*+(?:-?[0-9][0-9.eE+-]*+|\x22(?:[^\x22\\]++|\\.)*+\x22|null)\s*+|\x22payload\x22\s*+:(?&v))(?<v>\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+|\[\s*+(?:(?&v)(?:,(?&v))*+)?\]|\{\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v)(?:,\s*+\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v))*+)?\})\s*+))") != 1) {
            set req.http.x-plone-waf = "api-body-keys CWE-915";
        }
    } elseif (req.http.x-plone-api-keys == "querystring-search-visitor" &&
              bodyaccess.rematch_req_body("\x22b_size\x22\s*+:\s*+(?!\x22?0*(?:[0-9]{1,3}|1000)\x22?\s*+[,}\]])") != 0 &&
              # Volto's image gallery without criteria asks for all the
              # children of its page so: that request exactly, with only the
              # gallery's criterion as its query.
              bodyaccess.rematch_req_body("\A\s*+\{\s*+(?:\x22(?:metadata_fields|b_size|b_start|offset|limit|sort_on|sort_order)\x22\s*+:\s*+(?:\x22[A-Za-z0-9_.-]*+\x22|[0-9]++)\s*+,\s*+)*+\x22query\x22\s*+:\s*+\[\s*+\{\s*+\x22i\x22\s*+:\s*+\x22path\x22\s*+,\s*+\x22o\x22\s*+:\s*+\x22plone\.app\.querystring\.operation\.string\.relativePath\x22\s*+,\s*+\x22v\x22\s*+:\s*+\x22\x22\s*+\}\s*+\](?:\s*+,\s*+\x22(?:metadata_fields|b_size|b_start|offset|limit|sort_on|sort_order)\x22\s*+:\s*+(?:\x22[A-Za-z0-9_.-]*+\x22|[0-9]++))*+\s*+\}\s*+\z") != 1) {
        # Resource exhaustion (CWE-770): at most 1000 items for a visitor, as
        # in the query string (plone_block_api_query): an integer from 0 to
        # 1000, not 1e5 or -1 (a server error).
        set req.http.x-plone-waf = "api-batch CWE-770 OAT-015";
    }
    # Virtual patches (CWE-20) for @querystring-search, see sort_on-text in
    # plone_block_junk; the same in the query of GET in
    # plone_block_api_query.  A key is a string right after { or , (in a
    # string a quote is escaped).
    # - sort_on-text: "sort_on" on a text index, also in a list
    #   (["sortable_title", "Title"]).  plone/Products.CMFPlone#4440.
    # - sort-param: a criterion on a sort parameter ("i": "sort-on",
    #   "sort_limit"), which the catalog gets as a record, not an index.
    #   The - may be a JSON escape (\u002d).
    # - querystring-query: a "query" that is no list of criteria ("x", 1,
    #   [1], ["x"], {"a": 1}, [{...}, 1]): a TypeError or ValueError.  Each
    #   item must be an object, read with subroutines: o for a criterion, v
    #   for any JSON value, p for a key and value with a comma after it.
    #   {}, [] and "" get a 400 from plone.restapi.  plone/plone.restapi#2116.
    # - querystring-value: a criterion value ("v") that the operation ("o",
    #   before or after it) can't use: unhashable in ZCatalog, and errors
    #   in the operations on dates and paths (plone/plone.app.querystring#224).
    #   An object, or a list with a list or object among its items, for the
    #   operations selection.*, string.is, string.isNot, string.contains,
    #   list.contains, reference.is and the four relative dates; a list or
    #   an object for string.relativePath; a list or an object with a key for
    #   string.path and string.absolutePath.  The other operations ignore
    #   the value or catch the error.  The . of an operation may be a JSON
    #   escape (\u002e).  Volto sends a string, a number or a list of
    #   strings.
    # The subroutines of these two take more stack for each criterion: with
    # about 200 criteria (Volto sends a few) bodyaccess gives an error
    # instead of an answer, and that counts as a match.
    if (!req.http.x-plone-waf && req.http.x-plone-api-keys ~ "^querystring-search") {
        if (bodyaccess.rematch_req_body("[{,]\s*+\x22sort_on\x22\s*+:\s*+(?:\[\s*+(?:(?:\x22(?:[^\x22\\]++|\\.)*+\x22|-?[0-9][0-9.eE+-]*+|true|false|null)\s*+,\s*+)*+)?\x22(?:Title|Description|SearchableText)\x22") != 0) {
            set req.http.x-plone-waf = "sort_on-text CWE-20";
        } elseif (bodyaccess.rematch_req_body("[{,]\s*+\x22i\x22\s*+:\s*+\x22sort(?:[-_]|\\u002[dD])(?:on|order|limit)\x22") != 0) {
            set req.http.x-plone-waf = "sort-param CWE-20";
        } elseif (bodyaccess.rematch_req_body("[{,]\s*+\x22query\x22\s*+:(?!\s*+\[\s*+(?:(?&o)(?:,(?&o))*+)?\])(?(DEFINE)(?<v>\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+|\[\s*+(?:(?&v)(?:,(?&v))*+)?\]|\{\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v)(?:,\s*+\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v))*+)?\})\s*+)(?<o>\s*+\{\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v)(?:,\s*+\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v))*+)?\}\s*+)(?<p>\s*+\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v),))") != 0) {
            set req.http.x-plone-waf = "querystring-query CWE-20";
        } elseif (bodyaccess.rematch_req_body("[{,]\s*+\x22query\x22\s*+:\s*+\[(?:(?&o),)*?(?:\s*+\{(?=(?&p)*?\s*+\x22o\x22\s*+:\s*+\x22plone(?:\.|\\u002[eE])app(?:\.|\\u002[eE])querystring(?:\.|\\u002[eE])operation(?:\.|\\u002[eE])(?:selection(?:\.|\\u002[eE])(?:any|all|none|is)|string(?:\.|\\u002[eE])(?:is|isNot|contains)|list(?:\.|\\u002[eE])contains|reference(?:\.|\\u002[eE])is|date(?:\.|\\u002[eE])(?:lessThan|largerThan|before|after)RelativeDate)\x22\s*+(?:,|\}))(?=(?&p)*?\s*+\x22v\x22\s*+:\s*+(?:\{|\[\s*+(?:(?:\x22(?:[^\x22\\]++|\\.)*+\x22|-?[0-9][0-9.eE+-]*+|true|false|null)\s*+,\s*+)*+(?:\[|\{)))|\s*+\{(?=(?&p)*?\s*+\x22o\x22\s*+:\s*+\x22plone(?:\.|\\u002[eE])app(?:\.|\\u002[eE])querystring(?:\.|\\u002[eE])operation(?:\.|\\u002[eE])(?:string(?:\.|\\u002[eE])(?:path|absolutePath))\x22\s*+(?:,|\}))(?=(?&p)*?\s*+\x22v\x22\s*+:\s*+(?:\{\s*+\x22|\[))|\s*+\{(?=(?&p)*?\s*+\x22o\x22\s*+:\s*+\x22plone(?:\.|\\u002[eE])app(?:\.|\\u002[eE])querystring(?:\.|\\u002[eE])operation(?:\.|\\u002[eE])(?:string(?:\.|\\u002[eE])relativePath)\x22\s*+(?:,|\}))(?=(?&p)*?\s*+\x22v\x22\s*+:\s*+(?:\{|\[)))(?(DEFINE)(?<v>\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22|null|true|false|-?[0-9][0-9.eE+-]*+|\[\s*+(?:(?&v)(?:,(?&v))*+)?\]|\{\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v)(?:,\s*+\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v))*+)?\})\s*+)(?<o>\s*+\{\s*+(?:\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v)(?:,\s*+\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v))*+)?\}\s*+)(?<p>\s*+\x22(?:[^\x22\\]++|\\.)*+\x22\s*+:(?&v),))") != 0) {
            set req.http.x-plone-waf = "querystring-value CWE-20";
        }
    }
    # search-length (see plone_block_junk): a criterion SearchableText
    # with more than 500 characters.  A JSON escape (\u00e9) and a UTF-8
    # character count as one.
    if (!req.http.x-plone-waf && req.http.x-plone-api-keys ~ "^querystring-search" &&
        (bodyaccess.rematch_req_body("\x22i\x22\s*+:\s*+\x22SearchableText\x22[^{}]*?\x22v\x22\s*+:\s*+\x22(?>(?&c)){501}(?(DEFINE)(?<c>(?>[\xc0-\xff][\x80-\xbf]*+|\\u[0-9a-fA-F]{4}|\\[^u]|[^\x22\\])))") != 0)) {
        set req.http.x-plone-waf = "search-length CWE-20";
    }
    # A full-text search in a query of @querystring-search, which Volto's
    # search block sends: for ratelimit-search.
    if (req.http.x-plone-api-keys == "querystring-search-visitor" &&
        bodyaccess.rematch_req_body("\x22i\x22\s*+:\s*+\x22SearchableText\x22") == 1) {
        set req.http.x-plone-fts = "1";
    }
}
