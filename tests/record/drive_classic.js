// Drives Plone Classic UI in Chromium through Traefik → Varnish of
// example/classic (make drive-classic).  Every response of 400 or more is
// printed with the request's Accept and Content-Type, a block of the rules
// marked WAF; a step that fails leaves fail-<step>.png.  Exits 1 when a step
// failed or the rules blocked a request.
//
//     node drive_classic.js [OUTDIR [step ...]]     (default OUTDIR: out/classic)
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');

const BASE = process.env.BASE || 'http://plone.localhost:8091';
const OUT = process.argv[2] || path.join(__dirname, 'out', 'classic');
const FILES = path.join(__dirname, 'out', 'files'); // prepare.py
fs.mkdirSync(OUT, { recursive: true });
const F = (n) => path.join(FILES, n);
const BLOCK = /<h1>4(0[0-9]|1[0-9]) [^<]*<\/h1>\s*<p>Request [0-9]+<\/p>/;

const T = 'Classic test';
async function go(page, p) {
  await page.goto(BASE + p);
  await page.waitForLoadState('networkidle');
}
async function fill(page, names, value) {
  for (const n of names) {
    const l = page.locator(`[name="${n}"]`);
    if (await l.count()) { await l.first().fill(value); return; }
  }
  throw new Error('no field ' + names.join(' / '));
}
async function title(page, value) {
  await fill(page, ['form.widgets.IDublinCore.title', 'form.widgets.IBasic.title', 'form.widgets.title'], value);
}
async function save(page, name = 'form.buttons.save') {
  await Promise.all([page.waitForLoadState('load'), page.locator(`[name="${name}"]`).first().click()]);
  await page.waitForLoadState('networkidle');
  const err = await page.locator('.portalMessage.error:visible, .portalMessage.alert-danger:visible, .invalid-feedback:visible').count();
  if (err) throw new Error('form error: ' + (await page.locator('.portalMessage.error:visible, .portalMessage.alert-danger:visible, .invalid-feedback:visible').first().innerText()).slice(0, 120));
}
async function tiny(page, text) {
  const frame = page.frameLocator('iframe.tox-edit-area__iframe').first();
  await frame.locator('body').click();
  await page.keyboard.type(text, { delay: 10 });
}
async function href(page, sel) {
  const h = await page.locator(sel).first().getAttribute('href');
  if (!h) throw new Error('no link ' + sel);
  return h.replace(/^https?:\/\/[^/]+/, '');
}
async function select2(page, container, text) {
  // Select2 3.x of mockup: type in the search field, wait for results, pick one.
  await page.locator(container).locator('.select2-choices, .select2-choice').first().click();
  await page.keyboard.type(text, { delay: 50 });
  await page.waitForSelector('.select2-drop-active .select2-result-selectable, .select2-drop-active .select2-results li', { timeout: 15000 });
  await page.waitForTimeout(800);
  await page.keyboard.press('Enter');
  await page.waitForTimeout(500);
}

async function toolbarButton(page, what) {
  const sel = `.tox-tbtn[aria-label*="${what}" i]:not([aria-label*="remove" i]):not([aria-label*="unlink" i])`;
  if (!(await page.locator(sel + ':visible').count())) await page.locator('.tox-tbtn[aria-label*="more" i], .tox-tbtn[aria-label*="additional" i]').first().dispatchEvent('click');
  await page.waitForTimeout(500);
  await page.locator(sel + ':visible').first().dispatchEvent('click');
}
async function cbChoose(page) {
  await page.locator('.content-browser button:visible', { hasText: /Select|Test (file|image|folder|page)/ }).last().click();
}
async function modalInsert(page) {
  await page.locator(':is(.modal-footer, .plone-modal-footer) :is(input[value="Insert"], button:has-text("Insert")):visible').last().dispatchEvent('click');
}
async function fcSelect(page, name) {
  await page.waitForTimeout(2000);
  const cb = page.locator('.pat-structure table tbody tr', { hasText: name }).last().locator('input[type=checkbox]');
  if (!(await cb.isChecked())) await cb.check();
  await page.waitForTimeout(500);
}
async function popButton(page, text) {
  await page.locator('button:visible, a.btn:visible', { hasText: new RegExp('^\\s*' + text + '\\s*$') }).last().click();
  await page.waitForTimeout(3000);
}
async function fcButton(page, id) {
  await page.locator(`#${id}:not(.disabled)`).click();
  await page.waitForTimeout(1200);
}

const steps = {
  // Visitor
  anon_pages: async (page) => {
    for (const p of ['/', '/news', '/events', '/sitemap', '/accessibility-info', '/contact-info', '/search?SearchableText=plone', '/login', '/robots.txt', '/favicon.ico']) await go(page, p);
  },
  anon_livesearch: async (page) => {
    await go(page, '/');
    await page.locator('#searchGadget').click();
    await page.locator('#searchGadget').pressSequentially('plone', { delay: 200 });
    await page.waitForTimeout(3000);
  },
  anon_search_filter: async (page) => {
    await go(page, '/@@search?SearchableText=plone');
    await page.locator('#search-filter-toggle, button:has-text("Filter")').first().click();
    await page.waitForTimeout(500);
    await page.locator('#search-filter input[type=checkbox], .search-filter input[type=checkbox]').first().click();
    await page.waitForTimeout(2000);
    await page.locator('#sorting-options a, .sorting a').nth(1).click().catch(() => {});
    await page.waitForTimeout(1500);
  },
  anon_mail_password: async (page) => {
    await go(page, '/mail_password_form');
    await page.locator('input[name="userid"], input[name="form.widgets.userid"]').first().fill('admin');
    await page.locator('form [type=submit]').last().click();
    await page.waitForLoadState('networkidle');
  },
  anon_login_wrong: async (page) => {
    await go(page, '/login');
    await page.fill('input[name="__ac_name"]', 'admin');
    await page.fill('input[name="__ac_password"]', 'wrong');
    await page.locator('[name="buttons.login"]').click();
    await page.waitForLoadState('networkidle');
  },
  // Editor
  login: async (page) => {
    await go(page, '/login');
    await page.fill('input[name="__ac_name"]', 'admin');
    await page.fill('input[name="__ac_password"]', 'admin');
    await Promise.all([page.waitForURL((u) => !u.pathname.includes('login')), page.locator('[name="buttons.login"]').click()]);
    await page.waitForLoadState('networkidle');
  },
  ensure_folders: async (page) => {
    for (const [id, t] of [['news', 'News'], ['events', 'Events']]) {
      const r = await page.goto(BASE + '/' + id);
      if (r.status() !== 404) continue;
      await go(page, '/++add++Folder');
      await title(page, t);
      await save(page);
    }
  },
  add_folder: async (page) => {
    await go(page, '/++add++Folder');
    await title(page, 'Test folder');
    await save(page);
  },
  add_page_tinymce: async (page) => {
    await go(page, '/test-folder/++add++Document');
    await title(page, 'Test page');
    await fill(page, ['form.widgets.IDublinCore.description', 'form.widgets.IBasic.description'], 'A page with "quotes" & ampersands');
    await page.waitForSelector('iframe.tox-edit-area__iframe');
    await tiny(page, 'Text with <angle brackets>, & ampersand, \'quotes\', üñí and SELECT * FROM.');
    await save(page);
  },
  add_news_leadimage: async (page) => {
    await go(page, '/news/++add++News Item');
    await title(page, 'Test news');
    await page.locator('input[type=file][name*="image"]').first().setInputFiles(F('logo.png'));
    await save(page);
  },
  add_event: async (page) => {
    await go(page, '/events/++add++Event');
    await title(page, 'Test event');
    await save(page);
    await page.goto(BASE + '/events/test-event/ics_view').catch((e) => { if (!/Download/.test(e.message)) throw e; });
  },
  add_file_image: async (page) => {
    await go(page, '/test-folder/++add++File');
    await page.locator('input[type=file][name="form.widgets.file"]').setInputFiles(F('report.pdf'));
    await title(page, 'Test file').catch(() => {});
    await save(page);
    await go(page, '/test-folder/++add++Image');
    await page.locator('input[type=file][name="form.widgets.image"]').setInputFiles(F('portrait.png'));
    await title(page, 'Test image').catch(() => {});
    await save(page);
  },
  tinymce_link_image: async (page) => {
    await go(page, '/test-folder/test-page/edit');
    await page.waitForSelector('iframe.tox-edit-area__iframe');
    await tiny(page, ' link');
    await toolbarButton(page, 'link');
    await page.waitForSelector('.modal:visible, .plone-modal:visible', { timeout: 15000 });
    await page.waitForTimeout(1500);
    const modal = page.locator('.modal:visible, .plone-modal:visible').last();
    if (await modal.locator(':text("Select or Upload")').count()) {
      await modal.locator(':text("Select or Upload")').first().click();
      await page.waitForTimeout(2500);
      await page.locator('.content-browser .contentItem:has-text("Test folder")').first().click();
      await page.waitForTimeout(2000);
      await page.locator('.content-browser .contentItem:has-text("Test file")').first().click();
      await page.waitForTimeout(1000);
      await cbChoose(page);
      await page.waitForTimeout(1000);
    } else {
      await modal.locator('button:has-text("Search")').first().click().catch(() => {});
      await page.waitForTimeout(500);
      if (!(await page.locator('.select2-drop-active:visible').count())) await modal.locator('.select2-container').first().click({ timeout: 5000 });
      await page.keyboard.type('Test file', { delay: 80 });
      await page.waitForTimeout(3000);
      await page.keyboard.press('Enter');
      await page.waitForTimeout(800);
    }
    await modalInsert(page);
    await page.waitForTimeout(1000);
    await toolbarButton(page, 'image');
    await page.waitForSelector('.modal:visible, .plone-modal:visible', { timeout: 15000 });
    await page.waitForTimeout(1500);
    const im = page.locator('.modal:visible, .plone-modal:visible').last();
    if (await im.locator(':text("Select or Upload")').count()) {
      await im.locator(':text("Select or Upload")').first().click();
      await page.waitForTimeout(2500);
      const up = page.locator('.content-browser button:has-text("Upload"), .content-browser a:has-text("Upload")');
      if (await up.count()) {
        await up.first().click();
        await page.waitForTimeout(1000);
        await page.locator('.content-browser input[type=file], input.dz-hidden-input').last().setInputFiles(F('small.png'));
        await page.waitForTimeout(1000);
        await page.locator('.content-browser button:has-text("Upload"):visible, .upload-all:visible').last().click().catch(() => {});
        await page.waitForTimeout(4000);
      }
      if (await page.locator('.content-browser:visible').count()) {
        await page.locator('.content-browser .contentItem:has-text("Test folder")').first().click().catch(() => {});
        await page.waitForTimeout(2000);
        await page.locator('.content-browser .contentItem:has-text("Test image")').first().click();
        await page.waitForTimeout(1000);
        await cbChoose(page);
        await page.waitForTimeout(1000);
      }
    } else {
      // Upload here is the @@fileUpload of folder contents (fc_upload).
      await page.locator('.modal.show button:visible:has-text("Search")').last().dispatchEvent('click');
      await page.waitForTimeout(500);
      if (!(await page.locator('.select2-drop-active:visible').count())) await page.locator('.modal.show .select2-container:visible').last().click({ timeout: 5000 });
      await page.keyboard.type('Test image', { delay: 80 });
      await page.waitForTimeout(3000);
      await page.keyboard.press('Enter');
      await page.waitForTimeout(800);
    }
    await modalInsert(page);
    await page.waitForTimeout(1000);
    for (let i = 0; i < 3 && (await page.locator('.modal.show:visible').count()); i++) {
      await page.keyboard.press('Escape');
      await page.waitForTimeout(500);
    }
    await save(page);
  },
  view_files: async (page) => {
    const img = await page.locator('a[href*="/test-folder/"]').count();
    for (const p of ['/test-folder/report.pdf/@@download/file', '/test-folder/report.pdf/view', '/test-folder/portrait.png/@@images/image/preview', '/test-folder/portrait.png/image_view_fullscreen', '/test-folder/folder_contents', '/test-folder/album_view', '/test-folder/summary_view', '/test-folder/tabular_view']) {
      await page.goto(BASE + p).catch(() => {});
    }
  },
  collection: async (page) => {
    await go(page, '/test-folder/++add++Collection');
    await title(page, 'Test collection');
    await page.waitForTimeout(2000);
    const sel = page.locator('.querystring-criteria-index select, .querystring-criteria-index .select2-container').first();
    if (await sel.evaluate((e) => e.tagName === 'SELECT')) await sel.selectOption({ label: 'Type' });
    else { await sel.click(); await page.keyboard.type('Type'); await page.keyboard.press('Enter'); }
    await page.waitForTimeout(2000);
    await page.locator('.querystring-criteria-value input[type=checkbox]').first().check().catch(() => {});
    await page.waitForTimeout(2500);
    await save(page);
  },
  folder_contents: async (page) => {
    await go(page, '/test-folder/folder_contents');
    await page.waitForSelector('.pat-structure table tbody tr, table.table tbody tr', { timeout: 20000 });
    await page.waitForTimeout(1500);
    // Filter, sort, columns.
    await page.locator('input.search-query, .navbar-search input, input[placeholder*="Filter" i]').first().fill('test').catch(() => {});
    await page.waitForTimeout(2000);
    await page.locator('input.search-query, input[placeholder*="Filter" i]').first().fill('').catch(() => {});
    await page.waitForTimeout(1500);
  },
  fc_upload: async (page) => {
    await go(page, '/test-folder/folder_contents');
    await page.waitForSelector('.pat-structure table tbody tr', { timeout: 20000 });
    await page.locator('#btn-upload, button:has-text("Upload")').first().click();
    await page.waitForTimeout(1000);
    await page.locator('input.dz-hidden-input, input[type=file]').first().setInputFiles([F('small.png'), F('notes é.txt')]);
    await page.waitForTimeout(1000);
    await page.locator('.upload-all, button:has-text("Upload")').last().click();
    await page.waitForTimeout(6000);
  },
  fc_actions: async (page) => {
    await go(page, '/test-folder/folder_contents');
    await page.waitForSelector('.pat-structure table tbody tr', { timeout: 20000 });
    await fcSelect(page, 'Test file');
    await fcButton(page, 'btn-copy');
    await fcButton(page, 'btn-paste');
    await page.waitForTimeout(2000);
    await fcSelect(page, 'Test file');
    await fcButton(page, 'btn-rename');
    await page.locator('input:visible[value="Test file"]').last().fill('Renamed file');
    await popButton(page, 'Apply');
    await fcSelect(page, 'Renamed file');
    await fcSelect(page, 'Test collection');
    await fcButton(page, 'btn-workflow');
    const wf = page.locator('select[name="transition"]:visible');
    const opts = await wf.locator('option').evaluateAll((l) => l.map((o) => o.value).filter((v) => v));
    await wf.selectOption(opts[opts.length - 1]);
    await popButton(page, 'Apply');
    await fcSelect(page, 'Renamed file');
    await fcButton(page, 'btn-tags');
    await page.locator('.select2-container:visible').last().click();
    await page.keyboard.type('fc-tag', { delay: 50 });
    await page.waitForTimeout(1500);
    await page.keyboard.press('Enter');
    await popButton(page, 'Apply');
    await fcSelect(page, 'Renamed file');
    await fcButton(page, 'btn-properties');
    await popButton(page, 'Apply');
    await fcSelect(page, 'Renamed file');
    await fcButton(page, 'btn-cut');
    await go(page, '/news/folder_contents');
    await page.waitForSelector('.pat-structure table', { timeout: 20000 });
    await page.waitForTimeout(1500);
    await fcButton(page, 'btn-paste');
    await page.waitForTimeout(2000);
    await fcSelect(page, 'Renamed file');
    await fcButton(page, 'btn-delete');
    await popButton(page, '(Yes|Delete)');
    // Rearrange: sort by title, save the order.
    await go(page, '/test-folder/folder_contents');
    await page.waitForSelector('.pat-structure table tbody tr', { timeout: 20000 });
    await fcButton(page, 'btn-structure-rearrange');
    await popButton(page, 'Rearrange');
  },
  toolbar_actions: async (page) => {
    await go(page, '/test-folder/test-page');
    const copy = await href(page, '#plone-contentmenu-actions-copy');
    await go(page, copy);
    await go(page, '/test-folder');
    await go(page, await href(page, '#plone-contentmenu-actions-paste'));
    await go(page, '/test-folder/copy_of_test-page');
    await go(page, await href(page, '#plone-contentmenu-actions-rename'));
    await fill(page, ['form.widgets.new_id'], 'renamed-page');
    await save(page, 'form.buttons.Rename');
    await go(page, '/test-folder/renamed-page');
    await go(page, await href(page, '#plone-contentmenu-actions-delete'));
    await save(page, 'form.buttons.Delete');
  },
  workflow: async (page) => {
    for (const p of ['/test-folder', '/test-folder/test-page']) {
      await go(page, p);
      await go(page, await href(page, '#workflow-transition-publish'));
    }
    await go(page, '/test-folder/test-page/content_status_history');
  },
  sharing: async (page) => {
    await go(page, '/test-folder/@@sharing');
    await page.fill('#sharing-user-group-search', 'adm');
    await page.click('#sharing-search-button');
    await page.waitForTimeout(2500);
    await page.locator('#user-group-sharing-settings input[type=checkbox]:not([disabled])').first().check();
    await save(page, 'form.button.Save');
  },
  history: async (page) => {
    await go(page, '/test-folder/test-page/edit');
    await fill(page, ['form.widgets.IVersionable.changeNote'], 'Second version').catch(() => {});
    await save(page);
    await go(page, '/test-folder/test-page/@@historyview');
    await go(page, '/test-folder/test-page/@@history');
  },
  related_tags: async (page) => {
    await go(page, '/test-folder/test-page/edit');
    await page.locator('a:has-text("Categorization"), button:has-text("Categorization")').first().click();
    await page.waitForTimeout(800);
    const ri = page.locator('#formfield-form-widgets-IRelatedItems-relatedItems');
    if (await ri.locator('.content-browser-wrapper').count()) {
      await ri.locator('a:has-text("Select"), button:has-text("Select")').first().click();
      await page.waitForTimeout(2500);
      await page.locator('.content-browser .contentItem:has-text("Test folder")').first().click();
      await page.waitForTimeout(2000);
      await page.locator('.content-browser .contentItem:has-text("Test file"), .content-browser .contentItem:has-text("Test image")').first().click();
      await page.waitForTimeout(1000);
      await cbChoose(page);
      await page.waitForTimeout(1000);
    } else {
      await select2(page, '#formfield-form-widgets-IRelatedItems-relatedItems', 'Test');
    }
    await select2(page, '#formfield-form-widgets-IDublinCore-subjects, #formfield-form-widgets-ICategorization-subjects', 'tag & more');
    await save(page);
  },
  comments: async (page) => {
    await go(page, '/@@discussion-controlpanel');
    if (!(await page.locator('#form-widgets-globally_enabled-0').count())) { console.log('  skipped: plone.app.discussion not installed'); return; }
    await page.locator('#form-widgets-globally_enabled-0').check();
    await save(page);
    await go(page, '/@@content-controlpanel?type_id=Document');
    await page.locator('#allow_discussion, input[name="allow_discussion:boolean"]').first().check();
    await save(page, 'form.button.Save');
    await go(page, '/test-folder/test-page');
    await page.locator('#formfield-form-widgets-comment-text textarea, textarea[name*="comment" i]').first().fill('A comment with & and <b>.');
    await Promise.all([page.waitForLoadState('load'), page.locator('#form-buttons-comment, button:has-text("Comment"), input[value="Comment"]').first().click()]);
    await page.waitForLoadState('networkidle');
    await go(page, '/@@moderate-comments');
  },
  portlets: async (page) => {
    await go(page, '/@@manage-portlets');
    await go(page, '/++contextportlets++plone.rightcolumn/+/plone.portlet.static.Static');
    await fill(page, ['form.widgets.header'], 'Test portlet');
    await page.waitForSelector('iframe.tox-edit-area__iframe');
    await tiny(page, 'Portlet text');
    await save(page, 'form.buttons.add');
    await go(page, '/@@manage-portlets');
  },
  aliases: async (page) => {
    await go(page, '/test-folder/test-page/@@manage-aliases');
    await page.fill('input[name="redirection"]', '/old-test-page');
    await save(page, 'form.button.Add');
    await go(page, '/@@redirection-controlpanel');
    await page.locator('input[name="redirection"]').first().fill('/older-page');
    await page.locator('input[name="target_path"]').first().fill('/test-folder/test-page');
    await save(page, 'form.button.Add');
    await go(page, '/old-test-page');
  },
  users_groups: async (page) => {
    await go(page, '/@@new-user');
    await fill(page, ['form.widgets.fullname'], 'Test User');
    await fill(page, ['form.widgets.email'], 'test.user@example.org');
    await fill(page, ['form.widgets.username'], 'testuser').catch(() => {});
    await fill(page, ['form.widgets.password'], 'Pass-word-1234');
    await fill(page, ['form.widgets.password_ctl'], 'Pass-word-1234');
    await save(page, 'form.buttons.register');
    await go(page, '/@@usergroup-userprefs');
    await page.fill('input[name="searchstring"]', 'test');
    await save(page, 'form.button.Search');
    await go(page, '/@@usergroup-groupdetails');
    await fill(page, ['addname'], 'testgroup');
    await fill(page, ['title:string', 'title'], 'Test group');
    await save(page, 'form.button.Save');
    await go(page, '/@@usergroup-groupmembership?groupname=testgroup');
    await page.fill('input[name="searchstring"]', 'test');
    await save(page, 'form.button.Search');
  },
  controlpanels: async (page) => {
    for (const cp of ['@@site-controlpanel', '@@navigation-controlpanel', '@@search-controlpanel', '@@mail-controlpanel', '@@security-controlpanel', '@@markup-controlpanel', '@@tinymce-controlpanel', '@@social-controlpanel', '@@syndication-settings', '@@imaging-controlpanel', '@@language-controlpanel', '@@actions-controlpanel', '@@caching-controlpanel', '@@theming-controlpanel', '@@dexterity-types', '@@rules-controlpanel', '@@error-log-form', '@@overview-controlpanel', '@@installer']) {
      await go(page, '/' + cp);
    }
    await go(page, '/@@site-controlpanel');
    await save(page);
  },
  types_fields: async (page) => {
    await go(page, '/dexterity-types/@@add-type');
    await fill(page, ['form.widgets.title'], 'Test type');
    await fill(page, ['form.widgets.id'], 'test_type').catch(() => {});
    await save(page, 'form.buttons.add');
    await go(page, '/dexterity-types/test_type/@@add-field');
    await fill(page, ['form.widgets.title'], 'Test field');
    await fill(page, ['form.widgets.__name__'], 'test_field');
    await save(page, 'form.buttons.add');
    await go(page, '/dexterity-types/test_type/@@behaviors');
  },
  content_rules: async (page) => {
    await go(page, '/+rule/plone.ContentRule');
    await fill(page, ['form.widgets.title'], 'Test rule');
    await save(page);
  },
  personal: async (page) => {
    await go(page, '/@@personal-information');
    await fill(page, ['form.widgets.fullname'], 'Admin & co');
    await save(page);
    await go(page, '/@@personal-preferences');
    await go(page, '/@@change-password');
  },
  search_editor: async (page) => {
    await go(page, '/@@search?SearchableText=test&sort_on=modified');
    await go(page, '/test-folder/RSS');
  },
  mail_setup: async (page) => {
    await go(page, '/@@mail-controlpanel');
    await fill(page, ['form.widgets.smtp_host'], 'localhost');
    await fill(page, ['form.widgets.email_from_name'], 'Site');
    await fill(page, ['form.widgets.email_from_address'], 'site@example.org');
    await save(page);
  },
  logout: async (page) => {
    await go(page, '/logout');
  },
  anon_contact: async (page) => {
    await go(page, '/contact-info');
    await fill(page, ['form.widgets.sender_fullname'], 'Visitor');
    await fill(page, ['form.widgets.sender_from_address'], 'visitor@example.org');
    await fill(page, ['form.widgets.subject'], 'Question & answer');
    await fill(page, ['form.widgets.message'], 'Hello, "quotes" & <b>tags</b>, ünïcode.');
    await page.locator('[name="form.buttons.send"]').click();
    await page.waitForLoadState('networkidle');
  },
};

(async () => {
  const want = process.argv.slice(3);
  const browser = await chromium.launch();
  const context = await browser.newContext({ viewport: { width: 1400, height: 1000 } });
  const page = await context.newPage();
  const reqlog = path.join(OUT, 'requests.log');
  page.on('response', async (r) => {
    const u = r.url();
    if (!/\+\+(plone|resource|theme)\+\+|\.(js|css|woff2?|svg|map|ico)(\?|$)/.test(u)) {
      const qh = r.request().headers();
      fs.appendFileSync(reqlog, `${r.status()} ${r.request().method()} ${u} accept=${qh.accept || ''} type=${qh['content-type'] || ''}\n`);
    }
    if (r.status() < 400) return;
    const q = r.request();
    let body = '';
    try { body = await r.text(); } catch (e) {}
    const h = q.headers();
    const waf = BLOCK.test(body);
    if (waf) process.exitCode = 1;
    console.log(`  HTTP ${r.status()}${waf ? ' WAF' : ''} ${q.method()} ${r.url()} accept=${h.accept || ''} type=${h['content-type'] || ''}`);
  });
  for (const [name, fn] of Object.entries(steps)) {
    if (want.length && !want.includes(name)) continue;
    let ok = true;
    try { await fn(page); } catch (e) {
      ok = false;
      process.exitCode = 1;
      console.log(`FAIL ${name}: ${e.message.split('\n')[0]} at ${(e.stack.split('\n').find((l) => l.includes('drive_classic.js:')) || '').trim()}`);
      await page.screenshot({ path: path.join(OUT, `fail-${name}.png`) }).catch(() => {});
    }
    console.log(`${ok ? 'ok  ' : 'fail'} ${name}`);
  }
  await browser.close();
})();
