'use strict';

// The peer supplies only a loopback port, a view and physical UI steps.
// In --frontend mode all requests are fulfilled inside Playwright.
const {createHash} = require('node:crypto');
const {readFileSync} = require('node:fs');
const {connect} = require('node:net');
const {networkInterfaces} = require('node:os');
const {join} = require('node:path');
const {createInterface} = require('node:readline');
const {chromium} = require(require.resolve('playwright', {
  paths: [join(__dirname, '../../web/console'), process.cwd(), __dirname],
}));

const frontend = process.argv[2] === '--frontend';
const hook = '/_xshield/visitor-v1.js';
const idHeader = 'x-xshield-request-id';
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const controls = {'/login':'#login', '/orders':'#load'};
const isSubmission = path => /^\/orders\/(applyChoice|form\/[A-Za-z][A-Za-z_]{0,62})$/.test(path);
const seenScripts = [];
let browser, context, page, base, listing, firstButton, script, errors, pending, serial = 0;

function loopback(port) {
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw Error('invalid local port');
  return 'http://127.0.0.1:' + port;
}

async function startDocument(command) {
  if (context) await context.close();
  base = loopback(command.port);
  context = await browser.newContext({serviceWorkers:'block', viewport:{width:1060, height:670}});
  errors = [];
  firstButton = script = null;
  // Every live response (including the hook) must come from the edge itself.
  await context.route('**/*', route => {
    const url = new URL(route.request().url());
    if (url.origin !== base || url.search || !(url.pathname === '/' || url.pathname === hook ||
        Object.hasOwn(controls, url.pathname) || isSubmission(url.pathname))) {
      errors.push('unexpected request');
      return route.abort();
    }
    if (!frontend) return route.continue();
    const id = 'req_' + (++serial).toString(16).padStart(32, '0');
    let body, contentType = 'application/json';
    if (url.pathname === '/') {
      contentType = 'text/html; charset=utf-8';
      body = command.html.replace('<head>', '<head><script src="' + hook + '" data-page="' +
        id + '" data-business="1" data-context="1"></script>');
    } else if (url.pathname === hook) {
      contentType = 'text/javascript; charset=utf-8';
      body = ['business-v1.js','visitor-v1.js']
        .map(file => readFileSync(join(__dirname, '../../crates/xshield-edge/src', file), 'utf8')).join('\n');
    } else {
      body = url.pathname === '/orders' ? listing : url.pathname === '/login' ? '{"ready":true}' : '{"saved":true}';
    }
    return route.fulfill({status:200, headers:{[idHeader]:id}, contentType, body});
  });
  page = await context.newPage();
  page.setDefaultTimeout(10000);
  page.on('pageerror', () => errors.push('page script error'));
  page.on('response', res => {
    if (res.url() === base + hook) {
      if (script) errors.push('duplicate observer');
      script = res;
    }
  });
  return page.goto(base + '/');
}

async function step(command) {
  const {path, index, view, phase, target} = command;
  let response, sameButton, selected;
  if (phase === 'finish') {
    const first = pending;
    pending = null;
    return receiptFor(path, await first.request.response(), first.sameButton, first.selected, phase);
  }
  if (path === '/') {
    response = await startDocument(command);
    if (script) {
      seenScripts.push({request_id:script.headers()[idHeader], status:script.status(), sha256:sha(await script.body())});
    }
  } else {
    if (!Object.hasOwn(controls, path) && !isSubmission(path)) throw Error('unknown fixture operation');
    let button = page.locator(controls[path] || 'form button').first();
    if (path === '/orders') {
      if (command.prefetch) button = page.locator('#prefetch');
      if (frontend) listing = command.listing;
      firstButton = null;
    } else if (isSubmission(path)) {
      const selects = page.locator('form select[name=option]');
      const count = await selects.count();
      if (phase) {
        const active = page.locator('form[data-order-id="' + target + '"]');
        button = active.locator('button');
        await active.locator('select[name=option]').selectOption({index});
      }
      selected = [];
      for (let i = 0; i < count; ++i) {
        const select = selects.nth(i);
        if (!phase) await select.selectOption({index});
        selected.push(await select.evaluate(el => ({
          object:el.form.dataset.orderId, op:el.value, hint:el.selectedOptions[0].textContent,
          disabled:el.form.querySelector('button').disabled,
        })));
      }
      // A queued update is its own visible control. Never force a disabled button.
      if (view !== 'normal') button = page.locator('#queue');
      if (!firstButton) firstButton = await button.elementHandle();
      sameButton = await button.evaluate((el, previous) => el === previous, firstButton);
    }
    if (phase) {
      // Both POSTs use the same URL. The Playwright request object retains
      // its own response even when the second submission finishes first.
      const [request] = await Promise.all([
        page.waitForRequest(req => req.url() === base + path && req.method() === 'POST'), button.click(),
      ]);
      if (phase === 'begin') {
        if (pending) throw Error('pending submission already exists');
        pending = {request, sameButton, selected};
        return {started:true, request_sha256:sha(request.postData())};
      }
      if (phase !== 'second' || !pending) throw Error('missing pending submission');
      response = await request.response();
    } else {
      const [reply] = await Promise.all([
        page.waitForResponse(res => res.url() === base + path), button.click(),
      ]);
      response = reply;
    }
  }
  return receiptFor(path, response, sameButton, selected, phase);
}

async function receiptFor(path, response, sameButton, selected, phase) {
  let rendered;
  if (path !== '/') {
    const output = page.locator('output');
    await page.locator('output[data-finished="' + response.headers()[idHeader] + '"]').waitFor();
    rendered = await output.innerText();
  }
  const request = response.request();
  const header = request.headers()['x-xshield-page'];
  const data = request.postData();
  const body = await response.body();
  const receipt = {
    request_id:response.headers()[idHeader], status:response.status(), method:request.method(),
    path:new URL(response.url()).pathname, payload:data ? JSON.parse(data) : null, request_sha256:sha(data || ''),
    purpose:request.headers().purpose || null,
    hook:header ? JSON.parse(decodeURIComponent(header)) : null, header_bytes:header?.length || 0,
    scripts:seenScripts.splice(0), errors:errors.splice(0), sha256:sha(body), rendered, selected,
    same_button:sameButton, browser:browser.version(),
  };
  if (path === '/') {
    receipt.document_sha256 = sha(body.toString('utf8').replace(
      /<script\b[^>]*?\/_xshield\/visitor-v1\.js[^>]*><\/script>/, ''));
  }
  if (isSubmission(path)) {
    receipt.saved = body.toString('utf8') === '{"saved":true}';
    if (phase) receipt.receipts = await page.locator('main [data-receipt]').allTextContents();
    receipt.png = (await page.screenshot({fullPage:true})).toString('base64');
  }
  return receipt;
}

async function main() {
  let socket;
  if (!frontend) {
    if (process.platform !== 'linux' || Object.keys(networkInterfaces()).join() !== 'lo')
      throw Error('expected isolated Linux loopback');
    const port = Number(process.argv[2] || 18765);
    loopback(port);
    socket = connect({host:'127.0.0.1', port});
  }
  const input = createInterface({input:socket || process.stdin});
  const commands = input[Symbol.asyncIterator]();
  const output = socket || process.stdout;
  try {
    browser = await chromium.launch({
      headless:true, executablePath:process.argv[3], args:['--disable-background-networking'],
    });
    for await (const line of commands) {
      const command = JSON.parse(line);
      if (command.done) break;
      try {
        output.write(JSON.stringify(await step(command)) + '\n');
      } catch (error) {
        const shot = page && !page.isClosed() ? await page.screenshot({timeout:2000}).catch(() => null) : null;
        output.write(JSON.stringify({failure:error.name, path:command.path, png:shot?.toString('base64')}) + '\n');
        process.exitCode = 2;
        break;
      }
    }
  } finally {
    input.close();
    if (browser) await browser.close();
    if (socket) socket.end();
  }
}

main().catch(error => {
  console.error('Local browser failed', error.code || error.name);
  process.exitCode = 2;
});
