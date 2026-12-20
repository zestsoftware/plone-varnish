"""Every call Volto 19.8.3 makes to the REST API of Plone from the browser.

From the action creators in packages/volto/src/actions that a component
dispatches, and the few calls of components themselves.  Each entry: action,
HTTP method, and a regular expression for the path behind /++api++ (C is the
path of a content item, also empty for the site root).  drive.js makes each
of them once; gen_vtc.py fails when one is missing from a recording, or when
a recording has an API request that is not here.

    python3 volto_calls.py out/requests.jsonl     coverage of a recording

Four are only made with other settings or by add-ons, so drive.js dispatches
them to Volto's store: getBreadcrumbs and getNavroot (apiExpanders without
them), getContextNavigation (the ContextNavigation component) and the GET
of getQueryStringResults (settings.querystringSearchGet).

Not here: emailSend, getGroup and postSchema (no component dispatches them),
@wstoken and @ws (only with settings.websockets), and the calls of Volto's
server (server side rendering, sitemap, robots.txt, images and files), which
go to Plone directly with RAZZLE_INTERNAL_API_PATH.
"""
import json
import re
import sys

C = r"(?:/(?!@)[^?]*?)?"   # content path, or the root
ID = r"[^/?]+"
Q = r"(?:\?.*)?"            # a query string, if any

CALLS = [
    # Session
    ("login", "POST", r"/@login"),
    ("loginRenew", "POST", r"/@login-renew"),
    ("logout", "POST", r"/@logout"),
    # Content
    ("getContent", "GET", C + r"/?" + Q),
    ("getContent (version)", "GET", C + r"/@history/" + ID + Q),
    ("createContent", "POST", C + r"/?"),
    ("updateContent, orderContent, sortContent", "PATCH", C + r"/?"),
    ("deleteContent", "DELETE", C + r"/?"),
    ("lockContent", "POST", C + r"/@lock"),
    ("unlockContent", "DELETE", C + r"/@lock"),
    ("linkIntegrityCheck", "GET", C + r"/@linkintegrity" + Q),
    ("copyContent", "POST", C + r"/@copy"),
    ("moveContent", "POST", C + r"/@move"),
    ("getTypes", "GET", C + r"/@types"),
    ("getSchema", "GET", C + r"/@types/" + ID),
    ("putSchema", "PUT", r"/@types/" + ID),
    ("updateSchema", "PATCH", r"/@types/" + ID),
    ("listActions", "GET", C + r"/@actions"),
    ("getBreadcrumbs", "GET", C + r"/@breadcrumbs"),
    ("getNavigation", "GET", C + r"/@navigation" + Q),
    ("getContextNavigation", "GET", C + r"/@contextnavigation" + Q),
    ("getNavroot", "GET", C + r"/@navroot"),
    ("getSite", "GET", r"/@site"),
    ("searchContent", "GET", C + r"/@search" + Q),
    ("getQueryStringResults (GET)", "GET", C + r"/@querystring-search" + Q),
    ("getQueryStringResults (POST)", "POST", C + r"/@querystring-search"),
    ("getQuerystring", "GET", C + r"/@querystring"),
    ("getVocabulary, getVocabularyTokenTitle", "GET", C + r"/@vocabularies/" + ID + Q),
    ("getContentRulesEvents", "GET", C + r"/@vocabularies/plone\.contentrules\.events"),
    # Workflow, history, sharing
    ("getWorkflow", "GET", C + r"/@workflow"),
    ("transitionWorkflow", "POST", C + r"/@workflow/" + ID),
    ("getHistory", "GET", C + r"/@history"),
    ("revertHistory", "PATCH", C + r"/@history"),
    ("getSharing", "GET", C + r"/@sharing" + Q),
    ("updateSharing", "POST", C + r"/@sharing"),
    # Comments
    ("listComments, listMoreComments", "GET", C + r"/@comments" + Q),
    ("addComment", "POST", C + r"/@comments(?:/" + ID + r")?"),
    ("updateComment", "PATCH", C + r"/@comments/" + ID),
    ("deleteComment", "DELETE", C + r"/@comments/" + ID),
    # Working copy, translations
    ("createWorkingCopy", "POST", C + r"/@workingcopy"),
    ("applyWorkingCopy", "PATCH", C + r"/@workingcopy"),
    ("removeWorkingCopy", "DELETE", C + r"/@workingcopy"),
    ("getTranslationLocator", "GET", C + r"/@translation-locator" + Q),
    ("linkTranslation", "POST", C + r"/@translations"),
    ("deleteLinkTranslation", "DELETE", C + r"/@translations"),
    # Aliases, relations
    ("getAliases", "GET", C + r"/@aliases" + Q),
    ("addAliases", "POST", C + r"/@aliases"),
    ("removeAliases", "DELETE", C + r"/@aliases"),
    ("uploadAliases", "POST", r"/@aliases"),
    ("queryRelations, getRelationStats", "GET", r"/@relations" + Q),
    ("createRelations", "POST", r"/@relations"),
    ("deleteRelations", "DELETE", r"/@relations"),
    ("rebuildRelations", "POST", r"/@relations/rebuild"),
    # Content rules on content
    ("getRules", "GET", C + r"/@content-rules"),
    ("enableRules, disableRules, applyRulesToSubfolders, unapplyRulesToSubfolders", "PATCH", C + r"/@content-rules"),
    ("removeRules", "DELETE", C + r"/@content-rules"),
    ("addRule", "POST", C + r"/@content-rules/" + ID),
    # Control panels
    ("listControlpanels", "GET", r"/@controlpanels"),
    ("getControlpanel", "GET", r"/@controlpanels/" + ID + r"(?:/" + ID + r")?"),
    ("postControlpanel", "POST", r"/@controlpanels/" + ID),
    ("updateControlpanel", "PATCH", r"/@controlpanels/" + ID + r"(?:/" + ID + r")?"),
    ("deleteControlpanel", "DELETE", r"/@controlpanels/" + ID + r"/" + ID),
    ("getSystemInformation", "GET", r"/@system"),
    ("getDatabaseInformation", "GET", r"/@database"),
    ("getUpgradeInformation", "GET", r"/@upgrade"),
    ("runUpgrade", "POST", r"/@upgrade"),
    ("listAddons", "GET", r"/@addons"),
    ("installAddon", "POST", r"/@addons/" + ID + r"/install"),
    ("uninstallAddon", "POST", r"/@addons/" + ID + r"/uninstall"),
    ("upgradeAddon", "POST", r"/@addons/" + ID + r"/upgrade"),
    ("getTransactions", "GET", r"/@transactions"),
    ("revertTransactions", "PATCH", r"/@transactions"),
    ("getBlockTypes", "GET", r"/@blocktypes(?:/" + ID + r")?" + Q),
    # Content rules control panel
    ("getControlPanelRules", "GET", C + r"/@controlpanels/content-rules"),
    ("addNewRule", "POST", C + r"/@controlpanels/content-rules"),
    ("getControlPanelRule", "GET", C + r"/@controlpanels/content-rules/" + ID),
    ("editRule", "PATCH", C + r"/@controlpanels/content-rules/" + ID),
    ("deleteControlPanelRule", "DELETE", C + r"/@controlpanels/content-rules/" + ID),
    ("addCondition", "POST", C + r"/@controlpanels/content-rules/" + ID + r"/condition"),
    ("getCondition", "GET", C + r"/@controlpanels/content-rules/" + ID + r"/condition/" + ID),
    ("editCondition, moveRuleCondition", "PATCH", C + r"/@controlpanels/content-rules/" + ID + r"/condition/" + ID),
    ("removeCondition", "DELETE", C + r"/@controlpanels/content-rules/" + ID + r"/condition/" + ID),
    ("addAction", "POST", C + r"/@controlpanels/content-rules/" + ID + r"/action"),
    ("getAction", "GET", C + r"/@controlpanels/content-rules/" + ID + r"/action/" + ID),
    ("editAction, moveRuleAction", "PATCH", C + r"/@controlpanels/content-rules/" + ID + r"/action/" + ID),
    ("removeAction", "DELETE", C + r"/@controlpanels/content-rules/" + ID + r"/action/" + ID),
    # Users and groups
    ("listUsers", "GET", r"/@users" + Q),
    ("getUser", "GET", r"/@users/" + ID),
    ("createUser", "POST", r"/@users"),
    ("updateUser", "PATCH", r"/@users/" + ID),
    ("deleteUser", "DELETE", r"/@users/" + ID),
    ("updatePassword, setInitialPassword, resetPassword", "POST", r"/@users/" + ID + r"/reset-password"),
    ("getUserSchema", "GET", r"/@userschema"),
    ("listGroups", "GET", r"/@groups" + Q),
    ("createGroup", "POST", r"/@groups"),
    ("updateGroup", "PATCH", r"/@groups/" + ID),
    ("deleteGroup", "DELETE", r"/@groups/" + ID),
    ("listRoles", "GET", r"/@roles"),
    # Mail
    ("emailNotification", "POST", r"/@email-notification"),
]


CONTENT = ("getContent", "createContent", "updateContent", "deleteContent")


def match(method, path, calls=CALLS):
    """The calls a recorded request (method, path behind /++api++) can be."""
    hits = [name for name, m, rx in calls if m == method and re.fullmatch(rx, path)]
    # A path with /@ is never plain content.
    if "/@" in path.split("?")[0] or path.startswith("@"):
        hits = [h for h in hits if re.split(r"[ ,]", h)[0] not in CONTENT or "version" in h]
    return hits


if __name__ == "__main__":
    seen = {}
    other = []
    for line in open(sys.argv[1]):
        r = json.loads(line)
        t = r["target"]
        if not t.startswith("/++api++"):
            continue
        path = t[len("/++api++"):] or "/"
        hits = match(r["method"], path)
        if not hits:
            other.append("%s %s" % (r["method"], t[:100]))
        for h in hits:
            seen.setdefault(h, r["status"])
    missing = [name for name, m, rx in CALLS if name not in seen]
    print("%d of %d calls recorded" % (len(CALLS) - len(missing), len(CALLS)))
    for name in missing:
        print("  missing:", name)
    for o in sorted(set(other)):
        print("  not in the list:", o)
