// Drives a real Volto in Chromium through Traefik → recorder → Varnish of
// example/volto, for `make record` (see README.md here).
//
//     node drive.js [step ...]      no steps: all of them, in order
//
// Each step is something an editor does; it logs its start and end in
// out/steps.jsonl, so gen_vtc.py knows which requests it sent.  A failed step
// leaves out/fail-<step>.png.
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');

const BASE = process.env.RECORD_BASE || 'http://plone.localhost:8090';
const OUT = path.join(__dirname, 'out');
const F = (n) => path.join(OUT, 'files', n);
const stepsLog = path.join(OUT, 'steps.jsonl');

async function login(page) {
  await page.goto(`${BASE}/login`);
  await page.waitForLoadState('networkidle');
  await page.fill('#login', 'admin');
  await page.fill('#password', 'admin');
  await page.click('#login-form-submit');
  await page.waitForURL((u) => !u.pathname.startsWith('/login'));
  await page.waitForLoadState('networkidle');
}

async function save(page) {
  await page.click('#toolbar-save');
  await page.waitForURL((u) => !/\/(edit|add)$/.test(u.pathname) && !u.search.includes('type='), { timeout: 60000 });
  await page.waitForLoadState('networkidle');
}

async function addPage(page, parent, title) {
  await page.goto(`${BASE}${parent}/add?type=Document`);
  await page.waitForLoadState('networkidle');
  await page.waitForSelector('.documentFirstHeading');
  await page.click('.documentFirstHeading');
  await page.keyboard.type(title, { delay: 25 });
  await page.waitForTimeout(300);
  await page.keyboard.press('Enter');
  await page.waitForTimeout(800);
}


async function typeText(page, text) {
  await page.keyboard.type(text, { delay: 25 });
}

async function newTextBlock(page) {
  await page.keyboard.press('Enter');
  await page.waitForTimeout(300);
}

async function openContents(page, folder) {
  await page.goto(`${BASE}${folder}/contents`);
  await page.waitForLoadState('networkidle');
}

async function dropFiles(page, selector, files, dropSelector) {
  const payload = files.map((f) => ({ name: path.basename(f), data: fs.readFileSync(f).toString('base64'), type: f.endsWith('.png') ? 'image/png' : f.endsWith('.pdf') ? 'application/pdf' : 'text/plain' }));
  const fire = async (sel, types) => page.evaluate(({ sel, payload, types }) => {
    const dt = new DataTransfer();
    for (const p of payload) {
      const bin = Uint8Array.from(atob(p.data), (c) => c.charCodeAt(0));
      dt.items.add(new File([bin], p.name, { type: p.type }));
    }
    const el = document.querySelector(sel);
    if (!el) throw new Error('no element ' + sel);
    for (const type of types) {
      el.dispatchEvent(new DragEvent(type, { bubbles: true, cancelable: true, dataTransfer: dt }));
    }
  }, { sel, payload, types });
  await fire(selector, ['dragenter', 'dragover']);
  await page.waitForTimeout(500);
  await fire(dropSelector || selector, ['dragover', 'drop']);
}

async function pasteFile(page, file) {
  const data = fs.readFileSync(file).toString('base64');
  await page.context().grantPermissions(['clipboard-read', 'clipboard-write'], { origin: BASE });
  await page.evaluate(async ({ data }) => {
    const bin = Uint8Array.from(atob(data), (c) => c.charCodeAt(0));
    await navigator.clipboard.write([new ClipboardItem({ 'image/png': new Blob([bin], { type: 'image/png' }) })]);
  }, { data });
  await page.keyboard.press('ControlOrMeta+V');
}

// Dispatches redux actions to the store of the running Volto app, found
// through React's fiber tree from the root element.
async function dispatch(page, actions) {
  await page.evaluate((actions) => {
    const root = document.getElementById('main');
    const key = Object.keys(root).find((k) => k.startsWith('__reactContainer$') || k.startsWith('_reactRootContainer'));
    let fiber = root[key]?.current || root[key]?._internalRoot?.current || root[key];
    const seen = [fiber];
    let store;
    while (seen.length && !store) {
      const f = seen.shift();
      if (!f) continue;
      store = f.memoizedProps?.store;
      if (f.child) seen.push(f.child);
      if (f.sibling) seen.push(f.sibling);
    }
    if (!store) throw new Error('Volto store not found');
    for (const action of actions) store.dispatch(action);
  }, actions);
}

function field(page, label) {
  return page.locator('.field', { has: page.locator(`label:text-is("${label}")`) }).locator('input[type=text]').first();
}

async function moreMenu(page, path, item) {
  await page.goto(`${BASE}${path}`);
  await page.waitForLoadState('networkidle');
  await page.click('#toolbar-more');
  await page.click(`.menu-more ${item}`);
}

const steps = {
  async page(page) {
    await addPage(page, '', 'Recorded page');
    await typeText(page, 'Text with é, ü, 中文, emoji 🎉, "quotes", a backslash \\ and <b>tags</b>.');
    await newTextBlock(page);
    await typeText(page, 'Second paragraph: 100% sure, a+b=c & d?e#f, see https://example.org/?a=1&b=%20.');
    await save(page);
  },
  async edit(page) {
    await page.goto(`${BASE}/recorded-page/edit`);
    await page.waitForLoadState('networkidle');
    await page.click('text=Second paragraph');
    await page.keyboard.press('End');
    await typeText(page, ' Edited.');
    await save(page);
  },
  async folder(page) {
    await addPage(page, '', 'Uploads');
    await typeText(page, 'All uploads go here.');
    await save(page);
  },
  async addimage(page) {
    await page.goto(`${BASE}/uploads/add?type=Image`);
    await page.waitForLoadState('networkidle');
    await page.setInputFiles('input[type=file]', F('small.png'));
    await page.waitForTimeout(800);
    await save(page);
  },
  async addfile(page) {
    for (const f of ['report.pdf', 'notes é.txt', 'sound.wav']) {
      await page.goto(`${BASE}/uploads/add?type=File`);
      await page.waitForLoadState('networkidle');
      await page.setInputFiles('input[type=file]', F(f));
      await page.waitForTimeout(800);
      await save(page);
    }
  },
  async contentsupload(page) {
    await openContents(page, '/uploads');
    await page.click('button.upload');
    await page.setInputFiles('.modal input[type=file]', [F('small.png'), F('report.pdf')]);
    await page.waitForTimeout(800);
    await page.click('.modal button[aria-label^="Upload"]');
    await page.waitForSelector('.modal', { state: 'detached', timeout: 60000 });
    await page.waitForLoadState('networkidle');
  },
  async dropcontents(page) {
    await openContents(page, '/uploads');
    await dropFiles(page, '.contents-dropzone', [F('logo.png')]);
    await page.waitForTimeout(1500);
    const btn = page.locator('.modal button[aria-label^="Upload"]');
    if (await btn.count()) await btn.click();
    await page.waitForTimeout(3000);
    await page.waitForLoadState('networkidle');
  },
  async imageblock(page) {
    await addPage(page, '', 'Page with image block');
    await typeText(page, '/image');
    await page.keyboard.press('Enter');
    await page.waitForTimeout(800);
    await page.setInputFiles('.block.image input[type=file]', F('small.png'));
    await page.waitForSelector('.block.image img', { timeout: 30000 });
    await save(page);
  },
  async slatepaste(page) {
    await addPage(page, '', 'Page with pasted image');
    await typeText(page, 'An image follows.');
    await pasteFile(page, F('logo.png'));
    await page.waitForTimeout(3000);
    await save(page);
  },
  async sitelogo(page) {
    await page.goto(`${BASE}/controlpanel/site`);
    await page.waitForLoadState('networkidle');
    await page.locator('input[type=file]').first().setInputFiles(F('logo.png'));
    await page.waitForTimeout(1500);
    await page.click('#toolbar-save');
    await page.waitForTimeout(3000);
  },
  async aliases(page) {
    await page.goto(`${BASE}/controlpanel/aliases`);
    await page.waitForLoadState('networkidle');
    await page.click('button:has-text("Bulk upload CSV")');
    await page.waitForTimeout(500);
    await page.locator('.modal input[type=file]').setInputFiles(F('aliases.csv'));
    await page.waitForTimeout(800);
    await page.click('.modal button[aria-label="Save"], .modal button:has-text("Save"), .modal button[type=submit]');
    await page.waitForTimeout(3000);
  },
  async adduser(page) {
    await page.goto(`${BASE}/controlpanel/users`);
    await page.waitForLoadState('networkidle');
    await page.click('#toolbar-add');
    await page.waitForTimeout(800);
    await page.fill('.modal #field-fullname', 'Redacteur Één');
    await page.fill('.modal #field-email', 'redacteur@example.org');
    await page.setInputFiles('.modal #field-portrait', F('portrait.png'));
    await page.fill('.modal #field-username', 'redacteur');
    await page.fill('.modal #field-password', 'Wachtwoord-123!');
    await page.waitForTimeout(800);
    await page.click('.modal button[aria-label="Save"]');
    await page.waitForTimeout(3000);
  },
  async portrait(page) {
    const ctx = await page.context().browser().newContext({ viewport: { width: 1400, height: 1000 } });
    const p2 = await ctx.newPage();
    p2.on('response', (r) => { if (r.status() >= 400) console.log('  HTTP', r.status(), r.request().method(), r.url()); });
    await p2.goto(`${BASE}/login`);
    await p2.waitForLoadState('networkidle');
    await p2.fill('#login', 'redacteur');
    await p2.fill('#password', 'Wachtwoord-123!');
    await p2.click('#login-form-submit');
    await p2.waitForURL((u) => !u.pathname.startsWith('/login'));
    await p2.waitForTimeout(1500);
    await p2.goto(`${BASE}/personal-information`);
    await p2.waitForLoadState('networkidle');
    await p2.setInputFiles('#field-portrait', F('logo.png'));
    await p2.waitForTimeout(1500);
    await p2.click('button[aria-label="Save"]');
    await p2.waitForTimeout(3000);
    await ctx.close();
  },
  async nearlimit(page) {
    await page.goto(`${BASE}/uploads/add?type=Image`);
    await page.waitForLoadState('networkidle');
    await page.setInputFiles('input[type=file]', F('near-limit.png'));
    await page.waitForTimeout(3000);
    await save(page);
  },
  async overlimit(page) {
    await page.goto(`${BASE}/uploads/add?type=Image`);
    await page.waitForLoadState('networkidle');
    await page.setInputFiles('input[type=file]', F('over-limit.png'));
    await page.waitForTimeout(3000);
    await page.click('#toolbar-save');
    await page.waitForTimeout(8000);
  },
  async listing(page) {
    await addPage(page, '', 'Page with a listing');
    await typeText(page, '/listing');
    await page.keyboard.press('Enter');
    await page.waitForTimeout(2500);
    // Add criteria: Type is Page (react-select, as an editor picks it).
    await page.click('.sidebar-container .react-select__control:has-text("Add criteria")');
    await page.keyboard.type('Type', { delay: 40 });
    await page.keyboard.press('Enter');
    await page.waitForTimeout(1500);
    await page.locator('xpath=//div[contains(@class,"react-select__control")][normalize-space(.)="Matches any of"]/following::div[contains(@class,"react-select__control")][1]').click();
    await page.keyboard.type('Page', { delay: 40 });
    await page.keyboard.press('Enter');
    await page.waitForTimeout(2500);
    await save(page);
    await page.waitForTimeout(2000);
  },
  async search(page) {
    await page.goto(`${BASE}/search?SearchableText=recorded`);
    await page.waitForLoadState('networkidle');
    await page.fill('#search-input, input[name="SearchableText"]', 'pagina é');
    await page.keyboard.press('Enter');
    await page.waitForLoadState('networkidle');
  },
  async workflow(page) {
    await page.goto(`${BASE}/recorded-page`);
    await page.waitForLoadState('networkidle');
    await page.click('#toolbar-more');
    await page.waitForTimeout(500);
    await page.click('.state-select, #state-select');
    await page.click('text=Publish');
    await page.waitForTimeout(3000);
  },
  async sharing(page) {
    await page.goto(`${BASE}/recorded-page/sharing`);
    await page.waitForLoadState('networkidle');
    await page.fill('#sharing-component-search', 'redac');
    await page.keyboard.press('Enter');
    await page.waitForTimeout(1500);
    await page.locator('tr:has-text("Redacteur") td').nth(4).locator('.ui.checkbox').click();
    await page.locator('tr:has-text("Logged-in users") td').nth(3).locator('.ui.checkbox').click();
    await page.click('button[aria-label="Save"]');
    await page.waitForTimeout(3000);
  },
  async history(page) {
    await page.goto(`${BASE}/recorded-page/history`);
    await page.waitForLoadState('networkidle');
    await page.goto(`${BASE}/recorded-page/diff?one=0&two=1`);
    await page.waitForLoadState('networkidle');
  },
  async rename(page) {
    await openContents(page, '/uploads');
    await page.locator('tbody tr').first().locator('button.ui.basic.icon.button').nth(1).click();
    await page.click('button[aria-label="Rename"]');
    await page.waitForTimeout(500);
    await page.locator('.modal input').first().fill('Renamed é item');
    await page.click('.modal button[aria-label="Save"], .modal button[type=submit]');
    await page.waitForTimeout(3000);
  },
  async remove(page) {
    await openContents(page, '/uploads');
    await page.locator('tbody tr').last().locator('button.ui.basic.icon.button').nth(1).click();
    await page.click('button[aria-label="Delete"]');
    await page.waitForTimeout(800);
    await page.click('.modal button:has-text("Delete"), .modal button.primary');
    await page.waitForTimeout(3000);
  },
  async copypaste(page) {
    const select = (n) => page.locator('tbody tr').nth(n).locator('button.ui.basic.icon.button').nth(1).click();
    await openContents(page, '/uploads');
    await select(0);
    await page.click('button[aria-label="Copy"]');
    await page.click('button[aria-label="Paste"]');
    await page.waitForTimeout(2500);
    await select(0);
    await page.click('button[aria-label="Cut"]');
    // The clipboard is in Volto's store: stay in the browser app.
    await page.click('.contents-breadcrumbs a[href="/contents"]');
    await page.waitForTimeout(1500);
    await page.locator('tbody tr:has-text("Recorded page") a').first().click();
    await page.waitForTimeout(1500);
    await page.click('button[aria-label="Paste"]');
    await page.waitForTimeout(2500);
  },
  async contentsmodals(page) {
    const select = (n) => page.locator('tbody tr').nth(n).locator('button.ui.basic.icon.button').nth(1).click();
    await openContents(page, '/uploads');
    await select(0);
    await page.click('button[aria-label="Tags"]');
    await page.waitForTimeout(800);
    await page.locator('.modal .field:has(label:text-is("Tags to add")) input').fill('recorded-tag é');
    await page.waitForTimeout(800);
    await page.keyboard.press('Enter');
    await page.click('.modal button[aria-label="Save"]');
    await page.waitForTimeout(2500);
    await select(0);
    await page.click('button[aria-label="Properties"]');
    await page.waitForTimeout(800);
    await page.fill('.modal #field-rights', 'Recorded rights é');
    await page.locator('.modal .ui.checkbox:has-text("Exclude from navigation")').click();
    await page.click('.modal button[aria-label="Save"]');
    await page.waitForTimeout(2500);
  },
  async contentsorder(page) {
    await openContents(page, '/uploads');
    await page.click('.dropdown-popup-trigger.configuration-svg');
    await page.hover('.dropdown-popup .sort_sortable_title');
    await page.click('.dropdown-popup .sort_sortable_title_descending');
    await page.waitForTimeout(2500);
    await page.keyboard.press('Escape');
    const last = page.locator('tbody tr').last();
    await last.locator('td.right.aligned svg').click();
    await page.click('text=Move to top');
    await page.waitForTimeout(2500);
  },
  async media(page) {
    // A WAV file played by an audio element, as on a page that links it.
    await page.goto(`${BASE}/uploads/sound.wav`);
    await page.waitForLoadState('networkidle');
    await page.evaluate(async () => {
      const a = document.createElement('audio');
      a.src = '/uploads/sound.wav/@@download/file';
      a.muted = true;
      document.body.appendChild(a);
      await a.play().catch(() => {});
    });
    await page.waitForTimeout(3000);
  },
  // ---- Site setup (issue 53: every call Volto makes) ----
  async addons(page) {
    await page.goto(`${BASE}/controlpanel/addons`);
    await page.waitForLoadState('networkidle');
    for (const title of ['Discussion support', 'Working copy support (Iterate)', 'Workflow policy support (CMFPlacefulWorkflow)']) {
      // Already installed: skip.
      await page.click(`text=${title}`);
      if (!(await page.locator('.installAction:visible').count())) continue;
      await page.click('.installAction:visible');
      await page.waitForLoadState('networkidle');
      await page.waitForTimeout(1500);
    }
  },
  async uninstalladdon(page) {
    await page.goto(`${BASE}/controlpanel/addons`);
    await page.waitForLoadState('networkidle');
    await page.click('text=Workflow policy support (CMFPlacefulWorkflow)');
    await page.click('.uninstallAction:visible');
    await page.waitForLoadState('networkidle');
    await page.waitForTimeout(1500);
  },
  async siteinfo(page) {
    for (const p of ['/controlpanel', '/controlpanel/database', '/controlpanel/plone-upgrade']) {
      await page.goto(`${BASE}${p}`);
      await page.waitForLoadState('networkidle');
    }
  },
  async blocktypes(page) {
    await page.goto(`${BASE}/controlpanel/block-types`);
    await page.waitForLoadState('networkidle');
    await page.locator('a[href^="/controlpanel/block-types/"]').first().click();
    await page.waitForTimeout(2000);
  },
  // Undoes a change of its own: the latest transaction.
  async undo(page) {
    await openContents(page, '/uploads');
    await page.locator('tbody tr').first().locator('button.ui.basic.icon.button').nth(1).click();
    await page.click('button[aria-label="Tags"]');
    await page.waitForTimeout(800);
    await page.locator('.modal .field:has(label:text-is("Tags to add")) input').fill('undo-me');
    await page.waitForTimeout(800);
    await page.keyboard.press('Enter');
    await page.click('.modal button[aria-label="Save"]');
    await page.waitForTimeout(2500);
    await page.goto(`${BASE}/controlpanel/undo`);
    await page.waitForLoadState('networkidle');
    await page.locator('table input[type=checkbox]').first().check();
    await page.click('#undo-button');
    await page.waitForTimeout(2000);
  },
  async discussion(page) {
    await page.goto(`${BASE}/controlpanel/discussion`);
    await page.waitForLoadState('networkidle');
    for (const label of ['Globally enable comments', 'Enable anonymous comments', 'Enable editing of comments', 'Enable deleting own comments']) {
      const box = page.locator('.ui.checkbox', { has: page.locator(`label:has-text("${label}")`) });
      if (!(await box.evaluate((e) => e.classList.contains('checked')))) await box.click();
    }
    await page.click('#toolbar-save');
    await page.waitForTimeout(2000);
  },
  async addtype(page) {
    await page.goto(`${BASE}/controlpanel/dexterity-types`);
    await page.waitForLoadState('networkidle');
    await page.click('#toolbar-add');
    await page.fill('.modal #field-title', 'Recorded type');
    await page.fill('.modal #field-description', 'A type with a field, é.');
    await page.click('.modal button[aria-label="Save"]');
    await page.waitForTimeout(2500);
  },
  async typebehaviors(page) {
    await page.goto(`${BASE}/controlpanel/dexterity-types/Document`);
    await page.waitForLoadState('networkidle');
    await page.click('button.item:has-text("Behaviors")');
    // Lead Image: Allow discussion is on already once discussion is installed.
    await page.click('.ui.checkbox:has-text("Lead Image")');
    await page.click('#toolbar-save');
    await page.waitForTimeout(2500);
  },
  async typeschema(page) {
    await page.goto(`${BASE}/controlpanel/dexterity-types/recorded_type/schema`);
    await page.waitForLoadState('networkidle');
    await page.click('#addfield');
    await page.fill('.modal #field-title', 'Subtitle é');
    await page.fill('.modal #field-description', 'Shown below the title.');
    await page.click('.modal button[aria-label="Save"]');
    await page.waitForTimeout(1000);
    await page.click('#toolbar-save');
    await page.waitForTimeout(2500);
  },
  async typelayout(page) {
    await page.goto(`${BASE}/controlpanel/dexterity-types/recorded_type/layout`);
    await page.waitForLoadState('networkidle');
    await page.click('button:has-text("Enable editable Blocks")');
    await page.waitForTimeout(2000);
    await page.click('#toolbar-save');
    await page.waitForTimeout(2500);
  },
  async deletetype(page) {
    await page.goto(`${BASE}/controlpanel/dexterity-types`);
    await page.waitForLoadState('networkidle');
    await page.click('.actions-recorded_type');
    await page.click('.actions-recorded_type .item:has-text("Delete")');
    await page.waitForTimeout(500);
    await page.getByRole('button', { name: /^(yes|ok|delete)$/i }).first().click();
    await page.waitForTimeout(2500);
  },
  async userroles(page) {
    await page.goto(`${BASE}/controlpanel/users`);
    await page.waitForLoadState('networkidle');
    await page.locator('input[value="redacteur&role=Editor"]').locator('..').click();
    await page.click('#toolbar-save');
    await page.waitForTimeout(2500);
  },
  async deleteuser(page) {
    await page.goto(`${BASE}/controlpanel/users`);
    await page.waitForLoadState('networkidle');
    await page.click('#toolbar-add');
    await page.fill('.modal #field-fullname', 'Tijdelijk');
    await page.fill('.modal #field-email', 'tijdelijk@example.org');
    await page.fill('.modal #field-username', 'tijdelijk');
    await page.fill('.modal #field-password', 'Wachtwoord-123!');
    await page.click('.modal button[aria-label="Save"]');
    await page.waitForTimeout(2500);
    await page.locator('tr:has-text("(tijdelijk)") .ui.dropdown').click();
    await page.locator('tr:has-text("(tijdelijk)") #delete-user-button').click();
    await page.waitForTimeout(500);
    await page.getByRole('button', { name: /^(yes|ok|delete)$/i }).first().click();
    await page.waitForTimeout(2500);
  },
  async groups(page) {
    await page.goto(`${BASE}/controlpanel/groups`);
    await page.waitForLoadState('networkidle');
    for (const [title, name] of [['Redactie é', 'redactie'], ['Tijdelijke groep', 'tijdelijk']]) {
      await page.click('#toolbar-add');
      await page.fill('.modal #field-title', title);
      await page.fill('.modal #field-description', 'Recorded group');
      await page.fill('.modal #field-groupname', name);
      await page.fill('.modal #field-email', `${name}@example.org`);
      await page.click('.modal button[aria-label="Save"]');
      await page.waitForTimeout(2500);
    }
  },
  async grouproles(page) {
    await page.goto(`${BASE}/controlpanel/groups`);
    await page.waitForLoadState('networkidle');
    await page.locator('input[value="redactie.Editor"]').locator('..').click();
    await page.click('#toolbar-save');
    await page.waitForTimeout(2500);
    await page.locator('tr:has-text("tijdelijk") .ui.dropdown').click();
    await page.locator('tr:has-text("tijdelijk") .item:has-text("Delete")').click();
    await page.waitForTimeout(500);
    await page.getByRole('button', { name: /^(yes|ok|delete)$/i }).first().click();
    await page.waitForTimeout(2500);
  },
  async membership(page) {
    await page.goto(`${BASE}/controlpanel/usergroupmembership`);
    await page.waitForLoadState('networkidle');
    await page.fill('#user-search-input', 'redac');
    await page.keyboard.press('Enter');
    await page.waitForTimeout(1500);
    await page.click('#source-row-redacteur .checkbox_redactie');
    await page.waitForTimeout(2500);
  },
  async relations(page) {
    await page.goto(`${BASE}/recorded-page/edit`);
    await page.waitForLoadState('networkidle');
    if (!(await page.locator('.field-wrapper-relatedItems .selected-values a, .field-wrapper-relatedItems .ui.label').count())) {
      await page.locator('.field-wrapper-relatedItems button').click();
      await page.click('li[aria-label="Select Uploads"]');
      await page.keyboard.press('Escape');
      await page.waitForTimeout(500);
    }
    await save(page);
    await page.goto(`${BASE}/controlpanel/relations`);
    await page.waitForLoadState('networkidle');
    await page.click('text=Select relation');
    await page.click('.select-relation-relatedItems');
    await page.waitForTimeout(1500);
    await page.fill('#potential-sources-path-input', '/recorded-page');
    await page.fill('#potential-targets-path-input', '/uploads');
    await page.waitForTimeout(2000);
    const box = page.locator('.items .listing-row:has-text("Recorded page") .matrix_options .ui.checked.checkbox').first();
    await box.click();
    await page.waitForTimeout(1500);
    await page.locator('.items .listing-row:has-text("Recorded page") .matrix_options .ui.checkbox').first().click();
    await page.waitForTimeout(1500);
    await page.click('text=Fix relations');
    await page.click('button:has-text("rebuild relations") >> nth=0');
    await page.waitForTimeout(2500);
    await page.click('button:has-text("flush intIds and rebuild relations")');
    await page.waitForTimeout(2500);
  },
  async revert(page) {
    await moreMenu(page, '/recorded-page', 'a:has-text("History")');
    await page.waitForTimeout(1500);
    await page.locator('#page-history tbody tr:has-text("Initial version") .dropdown').click();
    await page.click('#page-history .menu.visible .item:has-text("Revert to this revision")');
    await page.waitForTimeout(2500);
  },
  async contentaliases(page) {
    await moreMenu(page, '/recorded-page', 'a:has-text("URL Management")');
    await page.waitForTimeout(1000);
    if (!(await page.locator('.ui.checkbox:has-text("/old-recorded-page")').count())) {
      await page.fill('#alternative-url-input', '/old-recorded-page');
      await page.click('#submit-alias');
      await page.waitForTimeout(2000);
    }
    await page.locator('.ui.checkbox:has-text("/old-recorded-page")').click();
    await page.click('#remove-alias');
    await page.waitForTimeout(2000);
  },
  async linksto(page) {
    await moreMenu(page, '/uploads', 'a:has-text("Links and references")');
    await page.waitForTimeout(1500);
  },
  async workingcopy(page) {
    await moreMenu(page, '/recorded-page', 'button[aria-label="Create working copy"]');
    await page.waitForTimeout(3000);
    await page.click('#toolbar-more');
    await page.click('.menu-more button[aria-label="Apply working copy"]');
    await page.waitForTimeout(3000);
    await moreMenu(page, '/recorded-page', 'button[aria-label="Create working copy"]');
    await page.waitForTimeout(3000);
    await page.click('#toolbar-more');
    await page.click('.menu-more button[aria-label="Remove working copy"]');
    await page.waitForTimeout(3000);
  },
  async addrules(page) {
    for (const [title, description] of [['Recorded rule é', 'Logs modified pages'], ['Temporary rule', 'Is deleted again']]) {
      await page.goto(`${BASE}/controlpanel/rules/add`);
      await page.waitForLoadState('networkidle');
      await page.waitForTimeout(1000);
      await field(page, 'Title').fill(title);
      await field(page, 'Description').fill(description);
      await field(page, 'Triggering event').fill('Object modified');
      await page.keyboard.press('Enter');
      await page.click('.ui.checkbox:has-text("Enabled")');
      await page.click('button:has-text("Save")');
      await page.waitForTimeout(2500);
    }
  },
  async editrule(page) {
    await page.goto(`${BASE}/controlpanel/rules`);
    await page.waitForLoadState('networkidle');
    await page.locator('tr:has-text("Recorded rule é") button:has-text("Edit")').click();
    await page.waitForLoadState('networkidle');
    await page.waitForTimeout(1000);
    await field(page, 'Description').fill('Logs modified pages, edited');
    await page.click('button:has-text("Save")');
    await page.waitForTimeout(2500);
  },
  async configurerule(page) {
    await page.goto(`${BASE}/controlpanel/rules`);
    await page.waitForLoadState('networkidle');
    await page.locator('tr:has-text("Recorded rule é") button:has-text("Configure")').click();
    await page.waitForTimeout(1500);
    const add = async (n, type, fill) => {
      await page.locator('.ui.dropdown').nth(n).click();
      await page.locator(`.ui.dropdown .menu.visible .item:has-text("${type}")`).click();
      await page.locator('button:has-text("Add")').nth(n).click();
      await page.waitForTimeout(1000);
      await fill();
      await page.click('.modal button[aria-label="Save"]');
      await page.waitForTimeout(2000);
    };
    await add(0, 'File Extension', () => page.fill('.modal input[type=text]', 'pdf'));
    await add(0, 'Content type', async () => {
      await page.locator('.modal input[type=text]').first().fill('Page');
      await page.keyboard.press('Enter');
    });
    // Volto sends loggingLevel as a string: the Logger edit form then fails
    // with a 500 in Plone, so the action edited below is the Notify user one.
    await add(1, 'Logger', async () => {
      await page.fill('.modal #field-targetLogger', 'Plone');
      await page.fill('.modal #field-loggingLevel', '20');
      await page.fill('.modal #field-message', 'Rule ${title} ran: é');
    });
    await add(1, 'Notify user', async () => {
      await page.fill('.modal #field-message', 'Page ${title} changed');
      await page.fill('.modal #field-message_type', 'info');
    });
    for (const col of [0, 1]) {
      const cards = page.locator('.ui.cards').nth(col).locator('.card');
      const n = await cards.count();
      await cards.nth(n - 1).locator('.extra button').nth(2).click();
      await page.waitForTimeout(1500);
      await cards.nth(n - 2).locator('button:has-text("Edit")').click();
      await page.waitForTimeout(1000);
      await page.click('.modal button[aria-label="Save"]');
      await page.waitForTimeout(1500);
      await cards.nth(n - 1).locator('button:has-text("Remove")').click();
      await page.waitForTimeout(1500);
    }
  },
  async contentrules(page) {
    await moreMenu(page, '/recorded-page', 'a:has-text("Rules")');
    await page.waitForTimeout(1500);
    for (const title of ['Recorded rule é', 'Temporary rule']) {
      await page.locator('.ui.dropdown:has-text("Select rule")').click();
      await page.locator(`.menu.visible .item:has-text("${title}")`).click();
      await page.click('button:has-text("Add")');
      await page.waitForTimeout(2000);
    }
    const row = 'tr:has-text("Temporary rule")';
    for (const name of ['Disable', 'Enable', 'Apply to subfolders', 'Disable apply to subfolders', 'Unassign']) {
      const box = page.locator(`${row} .ui.checkbox`).first();
      if (!(await box.evaluate((e) => e.classList.contains('checked')))) await box.click();
      await page.locator('button', { hasText: new RegExp(`^${name}$`) }).click();
      await page.waitForTimeout(2000);
    }
  },
  async deleterule(page) {
    await page.goto(`${BASE}/controlpanel/rules`);
    await page.waitForLoadState('networkidle');
    await page.locator('tr:has-text("Temporary rule") button:has-text("Delete")').click();
    await page.waitForTimeout(500);
    const confirm = page.locator('.modal').getByRole('button', { name: /^(yes|ok|delete)$/i });
    if (await confirm.count()) await confirm.first().click();
    await page.waitForTimeout(2500);
  },
  // page.goto renders on Volto's server, which asks Plone directly; these
  // calls only pass Varnish when Volto makes them in the browser, so follow
  // links instead.
  async clientnav(page) {
    await page.goto(`${BASE}/recorded-page`);
    await page.waitForLoadState('networkidle');
    await page.click('#toolbar a[aria-label="Edit"]');
    await page.waitForTimeout(2500);
    await page.click('#toolbar button[aria-label="Cancel"]');
    await page.waitForTimeout(1500);
    await page.click('#footer a:has-text("Site Map"), footer a:has-text("Site Map")');
    await page.waitForTimeout(2000);
    await page.goBack();
    await page.waitForTimeout(1500);
    await page.click('#toolbar-personal');
    await page.click('.personal-tools a[href="/controlpanel"]');
    await page.waitForTimeout(2000);
  },
  async renew(page) {
    await page.clock.install();
    await page.goto(`${BASE}/recorded-page`);
    await page.waitForLoadState('networkidle');
    await page.clock.fastForward('11:00:00');
    await page.waitForTimeout(3000);
  },
  async logout(page) {
    await page.goto(`${BASE}/recorded-page`);
    await page.waitForLoadState('networkidle');
    await page.click('#toolbar-personal');
    await page.click('.personal-tools a[href$="/logout"]');
    await page.waitForTimeout(2500);
    await login(page);
  },
  async comments(page) {
    await page.goto(`${BASE}/recorded-page/edit`);
    await page.waitForLoadState('networkidle');
    await page.locator('#field-allow_discussion').click();
    await page.locator('.react-select__option', { hasText: /^Yes$/ }).click();
    await save(page);
    await page.reload();
    await page.waitForLoadState('networkidle');
    await page.waitForTimeout(1000);
    const post = async (text) => {
      await page.fill('#comment-add-id textarea', text);
      await page.click('#comment-add-id button[type=submit]');
      await page.waitForTimeout(700);
    };
    await post('First comment: é, "quotes" & <b>tags</b>.');
    await page.locator('.comments a[aria-label="Reply"]').first().click();
    await page.fill('[id^="reply-place-"] textarea', 'A reply.');
    await page.click('[id^="reply-place-"] button[type=submit]');
    await page.waitForTimeout(1500);
    await page.locator('.comments a[aria-label="Edit"]').first().click();
    await page.waitForTimeout(800);
    await page.locator('.modal textarea').fill('First comment, edited.');
    await page.click('.modal button[aria-label="Save"]');
    await page.waitForTimeout(1500);
    await page.locator('.comments a[aria-label="Delete"]').last().click();
    await page.waitForTimeout(1500);
    // More than one batch (25), for the Load more button.
    for (let i = 2; i <= 26; i++) await post(`Comment ${i}`);
    await page.reload();
    await page.waitForLoadState('networkidle');
    await page.click('.comments button:has-text("Load more")');
    await page.waitForTimeout(1500);
  },
  async moderatecomments(page) {
    await page.goto(`${BASE}/controlpanel/moderate-comments`);
    await page.waitForLoadState('networkidle');
    const row = (text) => page.locator('tr', { has: page.locator(`td:text-is("${text}")`) }).first();
    await row('Comment 3').locator('button:has-text("Edit")').click();
    await page.waitForTimeout(800);
    await page.locator('.modal textarea').fill('Comment 3, moderated.');
    await page.click('.modal button[aria-label="Save"]');
    await page.waitForTimeout(2000);
    await row('Comment 2').locator('button:has-text("Delete")').click();
    await page.waitForTimeout(2000);
  },
  async mailsettings(page) {
    await page.goto(`${BASE}/controlpanel/mail`);
    await page.waitForLoadState('networkidle');
    await page.fill('#field-smtp_host', 'localhost');
    await page.fill('#field-smtp_port', '25');
    await page.fill('#field-email_from_name', 'Recorded site é');
    await page.fill('#field-email_from_address', 'site@example.org');
    await page.click('#toolbar-save');
    await page.waitForTimeout(2000);
  },
  async security(page) {
    await page.goto(`${BASE}/controlpanel/security`);
    await page.waitForLoadState('networkidle');
    for (const label of ['Enable self-registration', 'Let users select their own passwords']) {
      const box = page.locator('.ui.checkbox', { hasText: label });
      if (!(await box.evaluate((e) => e.classList.contains('checked')))) await box.click();
    }
    await page.click('#toolbar-save');
    await page.waitForTimeout(2000);
  },
  async contactform(page) {
    await page.goto(`${BASE}/contact-form`);
    await page.waitForLoadState('networkidle');
    await page.fill('#field-name', 'Bezoeker Één');
    await page.fill('#field-from', 'visitor@example.org');
    await page.fill('#field-subject', 'A question: é & "quotes"');
    await page.fill('#field-message', 'Hello,\nhow do I get an account?\n\n-- a visitor');
    await page.click('button[aria-label="Send"], button:has-text("Send")');
    await page.waitForTimeout(2500);
  },
  async changepassword(page) {
    // Sets the same password again, so the next steps can still log in.
    await page.goto(`${BASE}/change-password`);
    await page.waitForLoadState('networkidle');
    await page.fill('#field-oldPassword', 'admin');
    await page.fill('#field-newPassword', 'admin');
    await page.fill('#field-newPasswordRepeat', 'admin');
    await page.click('button[aria-label="Save"], button:has-text("Save")');
    await page.waitForTimeout(2500);
  },
  async anonymous(page) {
    const context = await page.context().browser().newContext({ viewport: { width: 1400, height: 1000 } });
    const anon = await context.newPage();
    try {
      await anon.goto(`${BASE}/register`);
      await anon.waitForLoadState('networkidle');
      await anon.fill('#field-fullname', 'Nieuwe Gebruiker é');
      await anon.fill('#field-email', 'nieuw@example.org');
      if (await anon.locator('#field-username').count()) await anon.fill('#field-username', 'nieuw');
      if (await anon.locator('#field-password').count()) {
        await anon.fill('#field-password', 'Recorded-secret-1');
        await anon.fill('#field-password_ctl', 'Recorded-secret-1').catch(() => {});
      }
      await anon.click('button[aria-label="Register"], button:has-text("Register"), button[aria-label="Save"]');
      await anon.waitForTimeout(2500);
      await anon.goto(`${BASE}/passwordreset`);
      await anon.waitForLoadState('networkidle');
      await anon.fill('#field-username', 'redacteur');
      await anon.click('button[aria-label="Save"], button:has-text("Save")');
      await anon.waitForTimeout(2500);
      // No mail here, so no real token: the request shape is what counts.
      await anon.goto(`${BASE}/passwordreset/0123456789abcdef0123456789abcdef`);
      await anon.waitForLoadState('networkidle');
      await anon.fill('#field-username', 'redacteur');
      await anon.fill('#field-password', 'Recorded-secret-2');
      await anon.fill('#field-passwordRepeat', 'Recorded-secret-2');
      await anon.click('button[aria-label="Save"], button:has-text("Save")');
      await anon.waitForTimeout(2500);
    } finally {
      await context.close();
    }
  },
  // A page with a search block, and the pages the visitor opens published.
  async searchblock(page) {
    await addPage(page, '', 'Page with a search');
    await typeText(page, '/search');
    await page.keyboard.press('Enter');
    await page.waitForTimeout(2500);
    await save(page);
    for (const p of ['/page-with-a-listing', '/page-with-a-search']) {
      await page.goto(`${BASE}${p}`);
      await page.waitForLoadState('networkidle');
      await page.click('#toolbar-more');
      await page.waitForTimeout(500);
      await page.click('.state-select, #state-select');
      await page.click('text=Publish');
      await page.waitForTimeout(3000);
    }
  },
  // What a visitor sends, without logging in.  Only the first page is
  // rendered on Volto's server: the visitor follows links, so Volto makes
  // its calls in the browser, through Varnish.
  async visitor(page) {
    const context = await page.context().browser().newContext({ viewport: { width: 1400, height: 1000 } });
    const anon = await context.newPage();
    anon.on('response', (r) => { if (r.status() >= 400) console.log('  HTTP', r.status(), r.request().method(), r.url(), '(visitor)'); });
    let at = '';
    const follow = async (selector) => {
      at = selector;
      await anon.locator(selector).first().click();
      await anon.waitForLoadState('networkidle');
      await anon.waitForTimeout(1500);
    };
    try {
      await anon.goto(`${BASE}/`);
      await anon.waitForLoadState('networkidle');
      await follow('a[href="/recorded-page"]');
      // Anonymous comments are on (step discussion).
      if (await anon.locator('#comment-add-id textarea').count()) {
        await anon.fill('#comment-add-id textarea', 'An anonymous comment.');
        await anon.click('#comment-add-id button[type=submit]');
        await anon.waitForTimeout(1500);
      }
      await follow('a[href="/page-with-a-listing"]');
      await follow('a[href="/page-with-a-search"]');
      await anon.fill('input[name="SearchableText"]', 'recorded');
      await anon.keyboard.press('Enter');
      await anon.waitForLoadState('networkidle');
      await anon.waitForTimeout(1500);
      await follow('footer a:has-text("Site Map"), #footer a:has-text("Site Map")');
      await follow('a[href="/contact-form"]');
      await anon.fill('#field-name', 'Bezoeker');
      await anon.fill('#field-from', 'visitor@example.org');
      await anon.fill('#field-subject', 'Anonymous question');
      await anon.fill('#field-message', 'Sent without logging in.');
      await anon.click('button[aria-label="Send"], button:has-text("Send")');
      await anon.waitForTimeout(2500);
      await follow('a[href^="/login"]');
      await follow('a[href="/passwordreset"]');
    } catch (e) {
      await anon.screenshot({ path: path.join(OUT, 'fail-visitor-anon.png') });
      throw new Error(`after ${at || 'the start'}: ${e.message}`);
    } finally {
      await context.close();
    }
  },
  // Calls default Volto only makes with other settings (apiExpanders without
  // breadcrumbs or navroot, querystringSearchGet) or in add-ons (the
  // ContextNavigation component): dispatched to Volto's own store, so its
  // API client sends them as it would.
  async dispatched(page) {
    await page.goto(`${BASE}/page-with-a-listing`);
    await page.waitForLoadState('networkidle');
    const query = {
      metadata_fields: '_all',
      b_size: 25,
      offset: 0,
      query: [{ i: 'portal_type', o: 'plone.app.querystring.operation.selection.any', v: ['Document'] }],
      sort_order: 'ascending',
      b_start: 0,
    };
    const ctx = '/page-with-a-listing/@contextnavigation?expand.contextnavigation.bottomLevel=2&expand.contextnavigation.includeTop=true';
    await dispatch(page, [
      { type: 'GET_BREADCRUMBS', request: { op: 'get', path: '/page-with-a-listing/@breadcrumbs' } },
      { type: 'GET_NAVROOT', request: { op: 'get', path: '/page-with-a-listing/@navroot' } },
      { type: 'GET_CONTEXT_NAVIGATION', url: ctx, request: { op: 'get', path: ctx } },
      {
        type: 'GET_QUERYSTRING_RESULTS',
        subrequest: 'recorded',
        request: { op: 'get', path: `/page-with-a-listing/@querystring-search?query=${encodeURIComponent(JSON.stringify(query))}` },
      },
    ]);
    await page.waitForTimeout(2000);
  },
  // Needs pending upgrades: see pending_upgrades.py.  No Dry run: Volto
  // 19.8.3 sends dryRun, plone.restapi reads dry_run, so it upgrades too.
  async upgrades(page) {
    await page.goto(`${BASE}/controlpanel/addons`);
    await page.waitForLoadState('networkidle');
    await page.click('.title.updateAvailable');
    await page.click('button:has-text("Update from version")');
    await page.waitForTimeout(3000);
    await page.goto(`${BASE}/controlpanel/plone-upgrade`);
    await page.waitForLoadState('networkidle');
    await page.click('button:has-text("Upgrade")');
    await page.waitForTimeout(4000);
  },
  async edgecases(page) {
    await addPage(page, '', 'Page about JSON and Plone');
    await typeText(page, 'In JSON, \\u0041 is the letter A; the catalog index allowedRolesAndUsers holds the roles.');
    await newTextBlock(page);
    await typeText(page, 'Quoted: "allowedRolesAndUsers", a field name like title:method or form.button:action, and a link to https://example.org/a%31b?q=%41.');
    await save(page);
  },
  // Last: with multilingual, Volto moves everything under /en and /nl.
  async multilingual(page) {
    await page.goto(`${BASE}/controlpanel/addons`);
    await page.waitForLoadState('networkidle');
    await page.click('text=Multilingual Support');
    if (await page.locator('.installAction:visible').count()) {
      await page.click('.installAction:visible');
      await page.waitForTimeout(4000);
    }
    await page.goto(`${BASE}/controlpanel/language`);
    await page.waitForLoadState('networkidle');
    await page.locator('#field-available_languages input').fill('Nederlands');
    await page.waitForTimeout(800);
    await page.locator('.react-select__option', { hasText: /^Nederlands$/ }).click();
    await page.click('#toolbar-save');
    await page.waitForTimeout(4000);
  },
  async translations(page) {
    for (const [parent, title] of [['/en', 'English page'], ['/en', 'Second English page'], ['/nl', 'Losse pagina']]) {
      await addPage(page, parent, title);
      await save(page);
    }
    // Volto's server fails on manage-translations, so open it in the browser.
    await page.goto(`${BASE}/en/english-page`);
    await page.waitForLoadState('networkidle');
    await page.click('#toolbar-add');
    await page.click('a[href$="/create-translation"]');
    // Side by side: the original left, the new translation right.
    await page.waitForSelector('.documentFirstHeading >> nth=1');
    await page.locator('.documentFirstHeading').last().click();
    await page.keyboard.type('Nederlandse pagina', { delay: 25 });
    await save(page);
  },
  async linktranslation(page) {
    await moreMenu(page, '/en/second-english-page', 'a:has-text("Manage Translations")');
    await page.waitForTimeout(1500);
    await page.click('button[aria-label="Link translation for nederlands"]');
    await page.waitForTimeout(1500);
    await page.click('button[aria-label="Search SVG"]');
    await page.locator('input[placeholder="Search content"]').pressSequentially('Losse', { delay: 25 });
    await page.waitForTimeout(1500);
    await page.locator('li[aria-label="Select Losse pagina"]').first().click();
    // Volto links the selected item once the object browser is closed.
    if (await page.locator('button.clearSVG').count()) await page.click('button.clearSVG');
    await page.waitForTimeout(2000);
    await page.click('button[aria-label="Unlink translation for nederlands"]');
    await page.waitForTimeout(2000);
  },
};

// Runs the steps (those named in argv, or all), logged in as admin.
async function run(steps) {
  const want = process.argv.slice(2);
  const browser = await chromium.launch();
  const context = await browser.newContext({ viewport: { width: 1400, height: 1000 } });
  const page = await context.newPage();
  page.on('response', (r) => { if (r.status() >= 400) console.log('  HTTP', r.status(), r.request().method(), r.url()); });
  await login(page);
  for (const [name, fn] of Object.entries(steps)) {
    if (want.length && !want.includes(name)) continue;
    const start = Date.now() / 1000;
    let ok = true;
    try { await fn(page); } catch (e) {
      ok = false;
      process.exitCode = 1;
      console.log(`FAIL ${name}: ${e.message.split('\n')[0]}`);
      await page.screenshot({ path: path.join(OUT, `fail-${name}.png`) });
    }
    fs.appendFileSync(stepsLog, JSON.stringify({ step: name, start, end: Date.now() / 1000, ok }) + '\n');
    console.log(`${ok ? 'ok  ' : 'fail'} ${name}`);
  }
  await browser.close();
}

// drive_formblock.js uses the helpers.
module.exports = { BASE, OUT, F, login, save, addPage, typeText, dispatch, run };

if (require.main === module) run(steps);
