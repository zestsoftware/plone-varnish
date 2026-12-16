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
    await page.locator('tr:has-text("Redacteur") td').nth(2).locator('.ui.checkbox').click();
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
  async edgecases(page) {
    await addPage(page, '', 'Page about JSON and Plone');
    await typeText(page, 'In JSON, \\u0041 is the letter A; the catalog index allowedRolesAndUsers holds the roles.');
    await newTextBlock(page);
    await typeText(page, 'Quoted: "allowedRolesAndUsers", a field name like title:method or form.button:action, and a link to https://example.org/a%31b?q=%41.');
    await save(page);
  },
};

(async () => {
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
})();
