# How URLs in Plone relate to each other

Which pages show something of which other pages, in Classic UI, Mosaic and Volto.  This is the first step
towards a purging strategy: when an item changes, which other URLs are out of date?

It describes relations only; [the strategy](purging-strategy.md) says what to do with them.  It covers what an anonymous visitor gets, because only those
pages are cached.

Read from the source of Plone 6.2.3 (plone.app.layout 6.0.2, plone.app.portlets 7.0.2, plone.restapi 10.2.1,
plone.volto 6.1.0), plone.app.mosaic 4.2.1 with plone.app.standardtiles 4.0.0, and Volto 19.8.2.  It was not
measured on a running site.  Add-ons, and templates or blocks of a project, add their own relations.

## In short

- There are twelve kinds of relations between URLs (R1 to R12).  Every view, viewlet, portlet, tile and block
  is one of these, or a combination.
- The rule: **when an item changes, every page with a relation to it is out of date.**  It does not matter which
  field changed, or how much of the item the page shows.
- Pages with a query (R8) need more care: an edit, for instance of a tag or a date, can also make an item appear
  in a listing that did not show it before.
- Two relations reach a whole section or site: the navigation (R4), and the title of a folder in the
  breadcrumbs below it (R3).
- Some pages change while nothing is edited: publication and expiry dates, "upcoming events", a calendar.  No
  purge can be triggered by a change there.

## The twelve relations

"Page" is the URL that becomes out of date; "item" is what changes.

| | Relation | The page shows | Finding the pages from the item |
|---|---|---|---|
| R1 | **Own URLs** | The item itself, at all its URLs | Known from the item |
| R2 | **Default page** | A folder shows its default page at the URL of the folder | The parent |
| R3 | **Ancestors** | Every page shows the titles of the folders above it | Catalog, by path: everything below the item |
| R4 | **Site navigation** | Every page below a navigation root shows the menu | All pages of that navigation root |
| R5 | **Local navigation** | A page shows a tree of its section: ancestors, their children, its own children | The pages of that section that have such a tree |
| R6 | **Folder contents** | A folder shows its direct children | The parent |
| R7 | **Neighbours** | A page shows the previous and next item in its folder | The nearest visible neighbours in the folder |
| R8 | **Query** | A page shows the result of a search: the newest, with a tag, below a path | Not stored: the queries have to be compared with the item |
| R9 | **Reference** | A page points to one specific item: link, image, teaser, related item | Mostly in the relation catalog, see [below](#what-plone-already-knows) |
| R10 | **Translations** | A page links to the same page in other languages | Catalog, by `TranslationGroup` |
| R11 | **Inherited settings** | A page has portlets, a layout or a field of a folder above it | Catalog, by path |
| R12 | **Site settings** | Every page shows the logo, title, footer, theme | All pages |

Besides these, pages can depend on [something other than content](#relations-without-a-changed-item).

### R1: the URLs of one item

One item is available at many URLs, and all of them change together:

- `/item`, `/item/`, `/item/view` and `/item/<name of the view>`
- with a query string: `?b_start=20` for each page of a listing, `?month=` and `?mode=` for events
- `/item/@@images/...` for each scale, `/item/@@download/...` and `/item/@@display-file/...`
- `/item/rss.xml`, `atom.xml`, `RSS`, `itunes.xml`, `newsml.xml` for a folder or collection
- `/item/ics_view` and `/item/@@event_listing_ical` for events
- `/event/2026-12-13` for each occurrence of a repeated event: these URLs have no object of their own
- Volto: `/++api++/item`, with the `expand` parameters that Volto adds, and the endpoints below it
  (`@navigation`, `@breadcrumbs`, `@comments`, `@querystring-search`, ...)

A scale has a URL with a unique name.  With a new image, pages that show it need the new URL.  Plone cleans up the
old scales after about 24 hours, so a page that is cached longer than that can end up with a broken image.

### R9: links and images in a text are remembered

Plone keeps the result of a rich text field, with the resolved links and images, in memory for up to an hour
(`max_sec_in_cache` in Products.PortalTransforms).  After a rename of the target, Classic UI still renders the old URL from
that memory.  Expiring the page is then not enough: Plone gives the old text again.

## What a change does

Any change also affects R1, the item's own URLs, and R2 if it is a default page.

| Change | Effect on other pages |
|---|---|
| **Create**, not public | None |
| **Create**, public | Plone also marks the folder as modified, so this counts as an edit of the folder too.  It enters R4 to R8 and gets new neighbours (R7).  A cached 404 or redirect at its URL is out of date.  Language links (R10) if it is a translation |
| **Edit**, any field | Every page that shows or links to the item: R4 to R9.  For a folder also the breadcrumbs of everything below it (R3) |
| **Edit something to search on**: tags, dates, type, "exclude from navigation" | It can enter or leave R4, R5 and R8, or get another place in them |
| **Workflow: public or no longer public** | The same as create or delete.  Links in texts keep pointing to it |
| **Workflow: other state, still public** | Listings and menus that filter on state, and the `state-...` class in the HTML of Classic UI |
| **Delete** | It leaves R4 to R8, and the next item takes its place in a "newest five".  Related items and teasers disappear, links in texts break (R9).  Everything below it is deleted as well |
| **Move or rename** | A delete and a create, for the item **and everything below it**.  All links to these items (R9) get a new URL, and the old URLs become redirects |
| **Change the order** in a folder | R4 to R7, as far as they are sorted on position |
| **Choose another view or default page** | R1 and R2 only, but the items themselves are not modified |
| **Change sharing** | Like a workflow change, when it gives or takes the View permission of anonymous visitors |
| **Comment** added, approved or deleted | The page itself.  Mosaic: the number of comments in an "existing content" tile |
| **Change a portlet or section layout** on a folder | Everything below that folder (R11) |
| **Change a setting, the theme or an action** | All pages (R12) |

Some changes have more effect than the editor sees:

- Language independent fields: saving one translation also changes the others.
- Checking in a working copy, or reverting to an old version, is an edit of the original.
- Volto: a changed image also updates the items that use it as their preview image (`preview_image_link`), and
  so every listing with those items.

### By type of content

| Item | Typical relations |
|---|---|
| **News item** | R8 (newest items, anywhere on the site), R6 (its folder), R9 |
| **Event** | Like a news item, plus calendars, "upcoming events" and its occurrences.  Moves between listings as time passes |
| **Folder** | R4 and R5 as part of the menu, R3 for everything below it, R6 in its parent |
| **Page** | Depends on its place: at the top of the site like a folder, deeper mostly R5, R6 and R9.  In Volto a page is also a folder |
| **Collection** | Its own query (R8).  Pages that show it in a portlet also depend on its **settings**: another query, sort order or limit |
| **Image** | R9, mostly.  Title and description count too: Classic UI uses them for the title attribute and caption |
| **File** | R9 and R6.  In Volto a link to a file goes straight to the download |
| **Link** | R4, R6, R8.  Volto replaces a link to a Link item by its target, so those pages depend on the target field |

### Navigation and news items

News items are not in the menu: no real site shows a long list of news in its main navigation.  The strategy
assumes that.  Technically the defaults of Classic UI allow it ("Displayed content types" has News Item and Event, and
the depth is three levels); on a site that leaves it that way, a new news item changes the menu, and so every page.
Volto shows one level (`navDepth: 1`).

## The other way around: what each element depends on

### Classic UI: on every page

| Element | Relation | Depends on |
|---|---|---|
| Main menu (`global_sections`) | R4, R12 | Items of the displayed types, down to the depth; the portal actions |
| Breadcrumbs (`path_bar`) | R3 | Titles of all folders above it, **also when such a folder is private** |
| Page title, logo | R3, R12 | Title of the page and of the navigation root; site title; logo |
| Language selector, `hreflang` | R10 | Translations of this page.  The selector itself links to a redirect, `@@multilingual-selector` |
| Related items | R9 | Title, description and image of each item |
| Next and previous | R7 | Only if it is enabled on the folder.  Private neighbours are skipped |
| Links and images in a text | R9 | URL of the target; title, description and scale of an image.  Also for private targets |
| Byline | | Off by default for anonymous visitors.  If on: name of the author, publication date |
| Social tags, Dublin Core, keywords, lead image, rights, table of contents | R1 | Only the page itself, and site settings |
| Feed links, search link, favicon, site actions, footer, analytics | R12 | Settings and actions.  On the home page also the titles of the chosen feeds |
| Comments | R1 | The comments on the page; name and portrait of the authors |

### Classic UI: portlets

Where a portlet is shown is R11: a portlet on a folder is on every page below it, unless blocked.  What it shows:

| Portlet | Relation | Depends on |
|---|---|---|
| Navigation | R5 | The folders above the page and their children, or a fixed starting point |
| News | R8 | The newest news items below the navigation root, with the chosen states |
| Recent items | R8 | The last modified items.  **Every edit** of a public item changes it |
| Events, Calendar | R8 | Events by date, and the current time |
| Collection | R8, R9 | Settings and results of the collection.  It can choose at random |
| RSS | | An external feed |
| Static text | R9 | Links in the text |
| Language, Actions, Search | R10, R12 | Translations, actions, settings |
| Classic | | Any template: unknown |
| Review, Login | | Not relevant for anonymous visitors |

### Classic UI: views and other URLs

| View | Relation | Depends on |
|---|---|---|
| Listing, summary, tabular and album view of a folder | R6 | Its children.  Tabular shows the modification date if "about" information is public. |
| The same views of a collection | R8 | The results |
| `full_view` | R6 or R8 | The complete view of each item, so also the relations of those items |
| `event_listing` | R8 | Events below this folder at any depth, or of a collection; the current time |
| Event and its occurrences | R1 | The event itself |
| Link | R9 | Redirects to the target, also to an internal item that can move |
| `/sitemap` | R4 | The navigation, with its own depth |
| `/sitemap.xml.gz` | R8 | URL and modification date of **every** public item |
| Feeds (`rss.xml` etc.) | R6 or R8 | The items in the folder or collection |
| `/search`, `/@@ajax-search` | R8 | Any public item.  One URL for each search |
| `/recently_modified`, `/recently_published` | R8 | Any public item |
| `/author/<name>` | R8 | The last ten items by this author, and the profile.  Only if "about" information is public |
| `resolveuid/<uid>`, `@@multilingual-selector/...` | R9, R10 | Redirects to the current URL of an item |

### Mosaic

A Mosaic page has the same viewlets and portlets, and tiles.  Most layout tiles (menu, breadcrumbs, logo, footer, related
items, next and previous, language selector) render the viewlet above and have the same relations.  The others:

| Tile | Relation | Depends on |
|---|---|---|
| Content listing | R8 | Its own query, or that of the collection it is on.  By default: the contents of this folder (R6) |
| Existing content | R9 | One item, shown with its own view including its tiles, so also the relations of that item.  Optionally the number of comments |
| Navigation, Sitemap | R5, R4 | A tree, like the portlet |
| Rich text | R9 | Links and images in the text |
| RSS feed | | An external feed |
| Attachment | R1 | Files in the tile itself |
| Embed, Raw embed | | An external site, in the browser |
| Field, Title, Description, Lead image, Keywords, Byline | R1 | The page itself |
| Portlet, Portlet manager, Viewlet manager | | Like the portlets and viewlets in it |
| Layouts | R11, R12 | A *content layout* is shared by all pages that use it.  A *section layout* applies to everything below a folder |

### Volto: the API

A page is rendered from REST API responses, and the complete responses are also in the HTML, for the browser.
So the HTML has more relations than a visitor can see.

| Part of the response | Relation | Used visibly |
|---|---|---|
| `parent`: title, description and URL of the folder | R3 | No |
| `items`: the first 25 children, for anything that can contain items | R6 | Only by a listing block without a query, and the folder views |
| `previous_item`, `next_item` | R7 | No.  Empty unless the folder has the next/previous behavior |
| `relatedItems` | R9 | Yes, title and link |
| `blocks`: links, teasers, images | R9 | Yes |
| `@components/breadcrumbs` | R3 | Yes; "navigation title" goes before the title |
| `@components/navigation` | R4 | Yes |
| `@components/navroot`: all fields of the home page, with its blocks | R3 | Only the title and URL |
| `@components/translations` | R10 | Yes |
| `@components/actions` | R12 | Yes, the footer |
| `@site` | R12 | Yes: logo, site title, languages |
| `@querystring-search` | R8 | Yes, listing block |

This matters for the strategy.  In the strict sense every page of a Volto site contains the complete home page
(`navroot`), with every teaser on it, while Volto only uses its title and URL.

### Volto: blocks and other URLs

| Element | Relation | Depends on |
|---|---|---|
| Listing block | R8 | Its query.  Rendered on the server |
| Listing block without a query | R6 | The children of this page |
| Search block | R8 | The browser asks for the results: they are **not** in the HTML, only in API responses |
| Teaser | R9 | Title, description, image and URL of the target.  With "customize teaser content": only image and URL |
| Image, Text, Table, Video | R9 | URL of links; scales of an image on the site |
| Grid | | The blocks in it |
| Title, Description, Lead image, Table of contents | R1 | The page itself |
| Maps, HTML | | Nothing on this site |
| Tags below the page | R1 | The page itself; they link to a search |
| Comments | R1 | The browser asks for them: not in the HTML |
| Page not found | R4 | The navigation |
| `/sitemap` | R4 | The navigation, four levels |
| `/sitemap-index.xml`, `/sitemap1.xml.gz` | R8 | URL and modification date of every public item |
| `/search` | R8 | Any public item |
| `/contents`, `/edit`, control panels | | Not for anonymous visitors |

## Relations without a changed item

These make a page out of date while nobody edits anything in Plone.  A purge after a change does not help; only a
limited cache time does.

- **Dates that pass.**  Publication and expiry date: the item appears or disappears by itself, with the effects of
  create or delete.  Events: the begin and end decide about "upcoming" and "past".
- **The current day.**  The calendar portlet marks today.  Queries can contain "today", "last 7 days" or "before today".
  Volto's footer has the current year.
- **Chance.**  A collection portlet can show random items.
- **Other sites.**  RSS portlets and tiles.
- **People.**  Name and portrait of an author, if those are public.  A user profile is not content.
- **The visitor.**  Language by cookie or browser, and queries with "current user".

Deploys change everything as well; after a deploy the whole cache is emptied, see the [README](../README.md#deploys).

## What Plone already knows

For finding the affected pages after a change:

| Source | Gives | Missing |
|---|---|---|
| Catalog, `path` | Everything below an item, the items in a folder (R2, R3, R6, R11) | |
| Catalog, `TranslationGroup` | Translations (R10) | |
| Relation catalog, `relatedItems` and `preview_image_link` | Pages that show an item as related item or preview image (R9) | |
| Relation catalog, `isReferencing` (link integrity) | Pages with a link, image or teaser to an item: rich text, Volto blocks, Mosaic rich text and existing content tiles (R9) | Links in Volto's table block, portlets, the target of a Link, the starting point of a navigation portlet or tile, the collection of a portlet |
| Nothing | **Pages with a query (R8)**, and which pages have which portlet | This is the gap: queries are in collections, portlets, tiles and blocks, and nothing keeps a list of them |

For comparison, what plone.app.caching purges now: the URLs of the changed item, and of its folder if the item is the
default page.  After a move, a delete or a workflow change also its folder.  All of this only for the types in "Content
types to purge": File, Image and News Item by default, so not Folder.  Of the relations above that is R1, R2 and a part of
R6.
