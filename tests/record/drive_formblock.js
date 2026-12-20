// Drives volto-form-block in Chromium, for `make record-formblock` (see
// README.md here): every call of formblock_calls.py, with the helpers and
// the out/ of drive.js.
//
//     node drive_formblock.js [step ...]      no steps: all of them, in order
//
// The page with the forms is made through the REST API: how an editor builds
// a form is Volto's own PATCH, which volto_traffic.vtc has.  The forms are
// sent in the browser, by volto-form-block itself; the editor's calls are
// its actions, dispatched to Volto's store (see the step data).
const path = require('path');
const { BASE, OUT, F, dispatch, run } = require('./drive');

// Two forms.  One a visitor sends with a list of choices and a file, which
// is stored (no mail: the example has no mail server).  One with a code by
// mail (collective.volto.otp) for the address that gets a copy: without a
// mail server Plone answers both calls with an error, and the made-up code
// is wrong, but only what volto-form-block sends matters here.
const FORMS = {
  'b1d3f6a0-0001-4c1e-9a2b-000000000001': {
    '@type': 'form',
    title: 'Stored form',
    store: true,
    send: [],
    subblocks: [
      { id: 'name', field_id: 'name', label: 'Name', field_type: 'text', required: true },
      { id: 'colours', field_id: 'colours', label: 'Colours', field_type: 'multiple_choice', input_values: ['Red', 'Blue'] },
      { id: 'file', field_id: 'file', label: 'File', field_type: 'attachment' },
    ],
  },
  'b1d3f6a0-0002-4c1e-9a2b-000000000002': {
    '@type': 'form',
    title: 'Form with a code',
    store: true,
    send: ['recipient'],
    default_to: 'editor@example.org',
    default_from: 'site@example.org',
    email_otp_verification: true,
    subblocks: [
      { id: 'email', field_id: 'email', label: 'Email', field_type: 'from', use_as_bcc: true, required: true },
      { id: 'message', field_id: 'message', label: 'Message', field_type: 'textarea' },
    ],
  },
};

async function api(page, method, url, data) {
  const token = (await page.context().cookies()).find((c) => c.name === 'auth_token').value;
  const r = await page.request.fetch(`${BASE}/++api++${url}`, {
    method,
    headers: { Accept: 'application/json', Authorization: `Bearer ${token}` },
    data,
  });
  if (!r.ok()) throw new Error(`${method} ${url}: ${r.status()}`);
}

function form(page, field) {
  return page.locator('form', { has: page.locator(`#${field}`) });
}

const steps = {
  async formpage(page) {
    await api(page, 'POST', '/', {
      '@type': 'Document',
      id: 'form-page',
      title: 'Form page',
      blocks: { 'title-block': { '@type': 'title' }, ...FORMS },
      blocks_layout: { items: ['title-block', ...Object.keys(FORMS)] },
    });
    await api(page, 'POST', '/form-page/@workflow/publish');
  },
  // A visitor: a second browser context without the login.
  async visitor(page) {
    const context = await page.context().browser().newContext({ viewport: { width: 1400, height: 1000 } });
    const anon = await context.newPage();
    anon.on('response', (r) => { if (r.status() >= 400) console.log('  HTTP', r.status(), r.request().method(), r.url()); });
    let at = '';
    try {
      at = 'the stored form';
      await anon.goto(`${BASE}/form-page`);
      await anon.waitForLoadState('networkidle');
      await anon.fill('#field-name_name', 'Bezoeker "met" é');
      await anon.click('label[for="field-colours_colours-Red"]');
      await anon.click('label[for="field-colours_colours-Blue"]');
      await anon.setInputFiles('#field-file_file', F('small.png'));
      await anon.waitForTimeout(500);
      let sent = anon.waitForResponse((r) => r.url().endsWith('/@submit-form'));
      await form(anon, 'field-name_name').locator('button[type=submit]').click();
      await sent;

      at = 'the code by mail';
      await anon.fill('#field-email_email', 'visitor@example.org');
      await anon.fill('#field-message_message', 'With a code.');
      sent = anon.waitForResponse((r) => r.url().endsWith('/@validate-email-address'));
      await anon.click('button.send-otp-code');
      await sent;
      await anon.locator('.otp-widget input[type=text]').fill('123456');
      sent = anon.waitForResponse((r) => r.url().endsWith('/@submit-form'));
      await form(anon, 'field-email_email').locator('button[type=submit]').click();
      await sent;
      await anon.waitForTimeout(1000);
    } catch (e) {
      await anon.screenshot({ path: path.join(OUT, 'fail-visitor-formblock.png') });
      throw new Error(`at ${at}: ${e.message}`);
    } finally {
      await context.close();
    }
  },
  // The editor: the stored data of the first form, exported and cleared,
  // as the sidebar of the form does.  Its actions are dispatched to Volto's
  // store, as copied from volto-form-block's src/actions/index.js: the edit
  // form of the block fails on Volto 19 (volto-subblocks 2.1.1 asks for the
  // lazy lib reactDnd, which Volto 19 no longer has).
  async data(page) {
    await page.goto(`${BASE}/form-page`);
    await page.waitForLoadState('networkidle');
    const blockId = Object.keys(FORMS)[0];
    const done = Promise.all([
      page.waitForResponse((r) => r.url().endsWith(`/@form-data?block_id=${blockId}`)),
      page.waitForResponse((r) => r.url().endsWith(`/@form-data-export?block_id=${blockId}`)),
      page.waitForResponse((r) => r.url().endsWith('/@form-data-clear')),
    ]);
    await dispatch(page, [
      { type: 'GET_FORMDATA', request: { op: 'get', path: `/form-page/@form-data?block_id=${blockId}` } },
      { type: 'EXPORT_CSV_FORMDATA', filename: 'export-form-page.csv', request: { op: 'get', path: `/form-page/@form-data-export?block_id=${blockId}` } },
      { type: 'CLEAR_FORM_DATA', request: { op: 'del', path: '/form-page/@form-data-clear', data: { expired: false, block_id: blockId } } },
    ]);
    await done;
  },
};

if (require.main === module) run(steps);
