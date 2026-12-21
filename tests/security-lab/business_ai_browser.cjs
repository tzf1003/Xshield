'use strict';

// Interactive C7 client. Keep cookies inside an ephemeral Chromium context.
// Only local fixture operations cross stdin. No labels or model settings.
const { createInterface } = require('node:readline');
const { chromium } = require('../../web/console/node_modules/playwright');

async function main() {
  const port = Number(process.argv[2]);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw Error('invalid port');
  const base = 'http://127.0.0.1:' + port;
  const browser = await chromium.launch({headless: true, args: ['--disable-background-networking']});
  try {
    const context = await browser.newContext({serviceWorkers: 'block'});
    await context.route('**/*', route => new URL(route.request().url()).origin === base
      ? route.continue() : route.abort());
    const tabs = new Map();
    const sequences = new Map();
    let headerBytes = 0, controlCount = 0, documentId = null;
    const assets = [];
    const errors = [];
    context.on('response', r => {
      if (r.url() === base + '/_xshield/visitor-v1.js') {
        assets.push({id: r.headers()['x-xshield-request-id'], status: r.status()});
      }
    });
    context.on('request', request => {
      const encoded = request.headers()['x-xshield-page'];
      if (!encoded) return;
      const report = JSON.parse(decodeURIComponent(encoded));
      documentId = report.page;
      if (report.seq <= (sequences.get(documentId) || 0)) errors.push('non-increasing sequence');
      sequences.set(documentId, report.seq);
      headerBytes = encoded.length;
      controlCount = report.items.length;
    });
    for await (const line of createInterface({input: process.stdin})) {
      headerBytes = controlCount = 0;
      documentId = null;
      const {method, path, data, display, tab, native} = JSON.parse(line);
      if (!/^\/(?!\/)[-a-z0-9?=&/]*$/.test(path)) throw Error('invalid local route');
      if (!tabs.has(tab)) {
        const next = await context.newPage();
        next.setDefaultTimeout(5000);
        next.on('pageerror', () => errors.push('script error'));
        tabs.set(tab, next);
      }
      const page = tabs.get(tab);
      const invoice = path.startsWith('/invoices/') || data?.invoiceNumber;
      let response;
      if (path === '/login') {
        response = await context.request.post(base + path, {data, maxRedirects: 0});
      } else if (native && method === 'GET') {
        response = await context.request.get(base + path, {maxRedirects: 0});
      } else if (path === '/') {
        response = await page.goto(base + path);
      } else if (invoice) {
        const pending = page.waitForResponse(r => r.url() === base + path && r.request().method() === method);
        if (method === 'GET') {
          await page.evaluate(() => {
            const [{invoiceNumber}] = window.firstRows;
            const card = document.createElement('article');
            card.dataset.id = invoiceNumber;
            const control = document.createElement('button');
            control.textContent = 'View';
            control.onclick = async () => {
              const detail = await (await fetch('/invoices/' + invoiceNumber)).json();
              if (detail.invoiceNumber !== invoiceNumber || !detail.title) throw Error('unexpected invoice');
              card.prepend(detail.title);
              control.textContent = 'Edit';
              control.onclick = () => fetch('/save', {method:'POST', headers:{'Content-Type':'application/json'},
                body:JSON.stringify({invoiceNumber:detail.invoiceNumber, action:'edit', title:'Final'})})
                .then(reply => reply.text());
            };
            card.append(control);
            document.querySelector('main').replaceChildren(card);
          });
        }
        await page.getByRole('button', {name:method === 'GET' ? 'View' : 'Edit'}).click();
        response = await pending;
      } else {
        if (display) {
          await page.evaluate(view => {
            const main = document.querySelector('main');
            main.replaceChildren();
            if (view === 'second') history.pushState({}, '', '?page=2');
            if (view === 'back') history.back();
            const rows = view === 'second' ? window.nextRows : window.firstRows;
            for (const {id} of rows) {
              const card = document.createElement('article');
              card.dataset.id = id;
              const control = document.createElement(id === 1001 && view === 'inline' ? 'input' : 'button');
              control.textContent = id === 1002 ? 'View' : 'Edit';
              control.disabled = view === 'disabled' && id === 1001;
              card.append(control);
              main.append(card);
            }
          }, display);
        }
        const pending = page.waitForResponse(r => r.url() === base + path && r.request().method() === method);
        const control = data && page.locator('[data-id="' + data.id + '"] :is(input,button)');
        if (display && display !== 'disabled' && control && await control.count()) {
          await control.evaluate((el, payload) => {
            const send = () => fetch('/save', {method:'POST', headers:{'Content-Type':'application/json'},
              body:JSON.stringify(payload)});
            el.onkeydown = e => { if (e.key === 'Enter') send(); };
            el.onclick = send;
          }, data);
          if (display === 'inline') await control.press('Enter');
          else await control.click();
        } else {
          // Ordinary background save or list refresh. Let the page settle
          // across the hook's coalescing interval before a non-interactive read.
          await page.evaluate(async ({path, data, method}) => {
            await new Promise(resolve => setTimeout(resolve, 80));
            const reply = await fetch(path, data ? {method, headers:{'Content-Type':'application/json'},
              body:JSON.stringify(data)} : {method});
            const document = await reply.json();
            if (document.data) {
              if (path.includes('prefetch')) window.nextRows = document.data;
              else window.firstRows = document.data;
            }
          }, {path, data, method});
        }
        response = await pending;
      }
      const info = {status:response.status(), id:response.headers()['x-xshield-request-id'],
        body:(await response.body()).toString('base64'), headerBytes, controlCount, tab,
        sequence:sequences.get(documentId) || 0, document:documentId,
        assets:assets.splice(0), errors:errors.splice(0)};
      if (invoice) {
        const wire = response.request().headers()['x-xshield-page'];
        info.items = wire ? JSON.parse(decodeURIComponent(wire)).items : [];
      }
      process.stdout.write(JSON.stringify(info) + '\n');
    }
  } finally {
    await browser.close();
  }
}

main().catch(error => {
  console.error('local browser check failed', error.name);
  process.exitCode = 1;
});
