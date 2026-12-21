'use strict';

// With a port supplied by test_business_hook.py, talk only to its local edge.
// Standalone checks use route.fulfill for every request, even the document.
const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const {chromium} = require('../../web/console/node_modules/playwright');

const pageHeader = 'x-xshield-page';
const scriptPath = '/_xshield/visitor-v1.js';
const req = n => 'req_' + n.toString(16).padStart(32, '0');
const source = ['business-v1.js', 'visitor-v1.js']
  .map(name => readFileSync(join(__dirname, '../../crates/xshield-edge/src', name), 'utf8')).join('\n');

async function integration(browser, port) {
  assert.match(port, /^\d{1,5}$/);
  const base = 'http://127.0.0.1:' + port;
  const context = await browser.newContext({serviceWorkers:'block'});
  const page = await context.newPage();
  page.setDefaultTimeout(5000);
  const failures = [];
  page.on('pageerror', e => failures.push(e.message));
  await page.route('**/*', route => new URL(route.request().url()).origin === base ?
    route.continue() : route.abort());
  const edits = [], reports = [];
  page.on('request', request => {
    const line = request.headers()[pageHeader];
    if (line) reports.push(JSON.parse(decodeURIComponent(line)));
  });
  async function edit(row, sourceId, shortcut = false) {
    const response = page.waitForResponse(r => r.url() === base + '/save');
    if (shortcut) await page.keyboard.press('Control+s');
    else await page.getByRole('button', {name:'Edit'}).click();
    const result = await response;
    const id = result.headers()['x-xshield-request-id'];
    const item = reports.at(-1)?.items.find(i => i.object === String(row) && i.action === 'edit');
    assert.deepEqual(item, {source:sourceId, object:String(row), action:'edit', state:'enabled'});
    assert.equal(result.status(), 200);
    edits.push({id, object:row, source:sourceId});
  }
  const shell = await page.goto(base + '/');
  assert.equal(shell.status(), 200);
  const htmlId = shell.headers()['x-xshield-request-id'];
  assert.equal(await page.locator('script[data-business="1"]').getAttribute('data-page'), htmlId);
  await page.getByRole('button', {name:'Login'}).click();
  await page.getByRole('button', {name:'View'}).waitFor();
  const list = await page.evaluate(() => status['/orders?page=1'][1]);
  assert.equal(reports[0].page, htmlId);
  assert.equal(reports.at(-1).page, htmlId);
  await edit(1001, list);
  const next = await page.evaluate(async () => {
    const path = '/orders?page=2&prefetch=1';
    window.cachedRows = await send(path);
    return status[path][1];
  });
  assert.equal(reports.at(-1).prefetch, true);
  assert.ok(!reports.at(-1).items.some(i => i.object === '1018'));
  await page.evaluate(() => { history.pushState({}, '', '?page=2'); render(window.cachedRows); });
  // The cached page's edit control has never been clicked.
  await edit(1018, next, true);
  const dashboard = await page.goto(base + '/dashboard');
  assert.equal(dashboard.status(), 200);
  assert.notEqual(dashboard.headers()['x-xshield-request-id'], htmlId);
  const second = await page.evaluate(async () => {
    render(await send('/orders?page=1'));
    return status['/orders?page=1'][1];
  });
  await edit(1001, second);
  assert.equal(reports.at(-1).page, dashboard.headers()['x-xshield-request-id']);
  assert.deepEqual(failures, []);
  await context.close();
  return {edits, reports:reports.length};
}

async function main() {
  const browser = await chromium.launch({headless:true});
  try {
    const results = process.argv[2] ? await integration(browser, process.argv[2]) : await standalone(browser);
    console.log(JSON.stringify(results));
  } finally {
    await browser.close();
  }
}
module.exports = { standalone };
if (require.main === module) main().catch(error => { console.error(error); process.exitCode = 1; });

async function standalone(browser) {
  const context = await browser.newContext({offline:true, serviceWorkers:'block'});
  const tabs = [];
  let counter = 10, checks = 0, unknown = 0;
  const sizes = [], durations = [], errors = [];
  async function open(options = {}) {
    const page = await context.newPage();
    page.setDefaultTimeout(4000);
    const documentId = req(++counter), traffic = [];
    const xhr = options.xhr ? ' data-xhr="self"' : '';
    const visitor = options.visitor ? ' data-targets="1:/chat:"' : '';
    const business = options.legacy ? '' : ' data-business="1"';
    const script = '<script src="' + scriptPath + '" data-page="' + documentId + '"' +
        xhr + visitor + business + '></script>';
    const html = '<!doctype html><html><head><meta charset="utf-8">' +
        (options.missing ? '' : script) + '</head><body><main></main></body></html>';
    page.on('pageerror', e => errors.push(e.message));
    await page.route('**/*', async route => {
      const request = route.request();
      const url = new URL(request.url());
      const id = req(++counter);
      if (request.isNavigationRequest()) {
        const headers = options.xhr ? {'Content-Security-Policy':"default-src 'self'; connect-src 'self'"} : {};
        return route.fulfill({contentType:'text/html', body:html, headers});
      }
      if (url.pathname === scriptPath) return route.fulfill({contentType:'text/javascript', body:source});
      const headers = request.headers();
      const wire = headers[pageHeader];
      const report = wire && JSON.parse(decodeURIComponent(wire));
      if (wire) {
        assert.equal(report.page, documentId);
        assert.equal(report.v, 1);
        assert.deepEqual(Object.keys(report).sort(), ['items','page','prefetch','seq','v']);
        for (const item of report.items) {
          assert.deepEqual(Object.keys(item).sort(), ['action','object','source','state']);
        }
        assert.ok(report.items.length <= 32 && Buffer.byteLength(wire) <= 6144);
        assert.doesNotMatch(decodeURIComponent(wire), /PRIVATE|CONFIDENTIAL|synthetic|secret|payload|free text|session/i);
        sizes.push(wire.length);
      }
      traffic.push({id, report, visitor:headers['x-xshield-action'], path:url.pathname});
      const rows = {
        '/orders': [{id:1001},{id:1002},{id:1003},{id:1004},{id:1005},{id:1006}],
        '/xhr': [{orderId:2001}],
        '/xhr-text': [{orderId:2002}],
        '/fetch-text': [{orderId:2003}],
        '/prefetched': [{id:1018,canEdit:true}],
        // Both endpoints refresh the same collection. Their response order
        // must never choose between different kinds of object.
        '/older': [{id:3001,objectType:'order'}],
        '/newer': [{id:3001,objectType:'order'}],
        '/api/orders': [{id:4100},{id:4101},{id:4103,type:'pending'}],
        '/api/loans': [{id:4100},{id:4102},{id:4103,type:'pending'}],
        '/batch': {orders:[{id:4110}], loans:[{id:4110}]},
        '/api/orders/4110': {id:4110},
        '/typed': [{loanId:4120}],
        '/project': {data:[{orderId:4120}]},
        '/list': [{id:4130}],
        '/query': [{id:4130}],
        '/catalog': [{id:4140,type:url.searchParams.get('category')}],
        '/invoices': [{invoiceNumber:311},{invoice_number:412}],
        '/invoices/311': {'invoice-number':311},
        '/desk': {
          tickets:[{work_no:71},{workNo:72}], visits:[{work_no:71},{workNum:73}],
          drafts:[{guid:74},{id:75,invoiceNumber:76},{invoiceNumber:77,quoteNumber:78}],
          pageNumber:79, notes:[{orderLineNumber:80},{mobile_number:81},{invoicenumber:82}],
        },
      };
      const data = rows[url.pathname] || {ok:true};
      if (url.pathname === '/older') await new Promise(resolve => setTimeout(resolve, 80));
      await route.fulfill({contentType:'application/json', body:JSON.stringify(data),
        headers:{'X-Xshield-Request-Id':id, 'Access-Control-Allow-Origin':'*'}});
    });
    await page.goto('https://app.test/');
    durations.push(await page.evaluate(() => performance.getEntriesByType('navigation')[0].duration));
    async function fetchPage(path) {
      await page.evaluate(async target => { await (await fetch(target)).json(); }, path);
      return traffic.at(-1);
    }
    tabs.push(traffic);
    return {page, traffic, fetchPage, documentId};
  }
  function compare(sent, rows) {
    const actual = sent.report.items.map(i => [i.source,i.object,i.action,i.state]);
    const sort = (a,b) => JSON.stringify(a).localeCompare(JSON.stringify(b));
    assert.deepEqual(actual.sort(sort), rows.sort(sort));
    unknown += rows.filter(r => r[3] === 'unknown').length;
    checks += rows.length;
  }
  const {page, fetchPage, traffic, documentId} = await open({xhr:true});
  const list = await fetchPage('/orders?page=1');
  compare(list, []);
  await page.evaluate(() => {
    document.querySelector('main').innerHTML =
      '<table><tbody><tr data-id="1002"><td><a href="/orders/1002">View</a></td></tr>' +
      '<tr data-id="1001"><td><button>Edit</button></td></tr>' +
      '<tr><td>1003</td><td><button disabled>Approve</button></td></tr></tbody></table>' +
      '<article data-row-key="1004"><button hidden>Delete</button></article>' +
      '<article data-order-id="1005"><input name="title" value="PRIVATE">' +
      '<input type="password" value="synthetic"></article>' +
      '<section data-id="1006" aria-busy="true"><a href="/orders/1006/export">Export</a></section>' +
      '<article data-session-id="9001"><button>Edit</button></article>' +
      '<aside data-id="CONFIDENTIAL"><button>Edit</button></aside>' +
      '<article data-id="1002"><a href="https://other.test/orders/1002/edit">Edit</a></article>';
  });
  compare(await fetchPage('/observe'), [
    [list.id,'1001','edit','enabled'],[list.id,'1002','view','enabled'],
    [list.id,'1003','approve','disabled'],[list.id,'1004','delete','hidden'],
    [list.id,'1005','edit','enabled'],[list.id,'1006','export','unknown'],
  ]);
  compare(await fetchPage('/idle'), []);
  await page.evaluate(() => {
    const btn = document.querySelector('[data-id="1001"] button');
    btn.disabled = true;
    document.querySelector('section').removeAttribute('aria-busy');
    document.querySelector('main').insertAdjacentHTML('beforeend',
      '<article data-id="1002"><button aria-expanded="true" aria-controls="tools">More</button></article>' +
      '<div id="tools" role="menu"><button role="menuitem" aria-label="审批">Go</button></div>');
  });
  compare(await fetchPage('/changed'), [[list.id,'1001','edit','disabled'],
    [list.id,'1006','export','enabled'],[list.id,'1002','approve','enabled']]);
  await page.evaluate(() => {
    document.querySelector('[data-id="1001"] button').disabled = false;
    document.querySelector('[role=menuitem]').onclick = () => {
      document.querySelector('#tools').remove();
      document.querySelector('[aria-controls=tools]').setAttribute('aria-expanded','false');
      fetch('/save',{method:'POST', body:'free text'});
    };
  });
  const saving = page.waitForResponse(r => r.url().endsWith('/save'));
  await page.getByRole('menuitem').press('Enter');
  await saving;
  compare(traffic.at(-1), [[list.id,'1001','edit','enabled'],[list.id,'1002','approve','enabled']]);
  const cache = await fetchPage('/prefetched?page=2&prefetch=1');
  assert.equal(cache.report.prefetch, true);
  assert.ok(!cache.report.items.some(i => i.object === '1018'));
  await page.evaluate(() => {
    history.pushState({}, '', '?page=2');
    document.querySelector('main').innerHTML = '<div data-id="1018"><button>Edit</button></div>';
  });
  compare(await fetchPage('/display'), [[cache.id,'1018','edit','enabled']]);
  await page.evaluate(() => {
    history.replaceState({}, '', '?page=1');
    document.querySelector('main').innerHTML = '<div data-id="1001"><button>Edit</button></div>';
  });
  compare(await fetchPage('/return'), [[list.id,'1001','edit','enabled']]);
  await page.evaluate(async () => {
    await new Promise((resolve,reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open('GET','/xhr');
      xhr.responseType = 'json';
      xhr.onload = () => {
        document.querySelector('main').innerHTML = '<article data-id="' + xhr.response[0].orderId +
          '"><button aria-disabled="true">审批</button></article>';
        resolve();
      };
      xhr.onerror = reject;
      xhr.send();
    });
  });
  const xhr = traffic.at(-1);
  assert.equal(xhr.report.page, documentId);
  compare(await fetchPage('/after-xhr'), [[xhr.id,'2001','approve','disabled']]);
  await page.evaluate(async () => {
    const rows = await new Promise((resolve,reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open('GET','/xhr-text');
      xhr.onload = () => resolve(JSON.parse(xhr.responseText));
      xhr.onerror = reject;
      xhr.send();
    });
    const extra = JSON.parse(await (await fetch(new Request('/fetch-text'))).text());
    document.querySelector('main').innerHTML = [...rows,...extra].map(row =>
      '<article data-id="' + row.orderId + '"><input type="button" value="Edit"></article>').join('');
  });
  const [xhrText, fetchText] = traffic.slice(-2);
  compare(await fetchPage('/parsed'), [[xhrText.id,'2002','edit','enabled'],[fetchText.id,'2003','edit','enabled']]);
  await page.evaluate(async () => {
    await Promise.all(['/older','/newer'].map(async path => (await fetch(path)).json()));
    document.querySelector('main').innerHTML = '<div data-id="3001"><input readonly></div>';
  });
  const newer = traffic.find(r => r.path === '/newer');
  compare(await fetchPage('/after-race'), [[newer.id,'3001','edit','disabled']]);
  const collision = await open({xhr:true});
  const orders = await collision.fetchPage('/api/orders?page=1');
  const loans = await collision.fetchPage('/api/loans?page=1');
  await collision.page.evaluate(() => {
    document.querySelector('main').innerHTML =
      '<article data-order-id="4100"><button>Edit</button></article>' +
      '<article data-loan-id="4100"><button disabled>Approve</button></article>' +
      '<article data-id="4100"><button>Delete</button></article>' +
      '<article data-id="4103"><button>View</button></article>' +
      '<article data-id="4103" data-object-type="order"><button>Export</button></article>' +
      '<article data-id="4101"><button>View</button></article>' +
      '<article data-id="4102"><button>Export</button></article>';
  });
  compare(await collision.fetchPage('/mixed'), [
    [orders.id,'4100','edit','enabled'],[loans.id,'4100','approve','disabled'],
    [orders.id,'4103','export','enabled'],
    [orders.id,'4101','view','enabled'],[loans.id,'4102','export','enabled'],
  ]);
  await collision.page.evaluate(() => {
    history.pushState({}, '', '/loans');
    document.querySelector('main').innerHTML =
      '<a href="/api/loans/4100/edit">Edit</a><div data-id="4100"><button>Approve</button></div>';
  });
  compare(await collision.fetchPage('/loan-screen'), [[loans.id,'4100','edit','enabled']]);
  const refresh = await collision.fetchPage('/api/orders?page=1');
  await collision.page.evaluate(() => {
    history.replaceState({}, '', '/orders');
    document.querySelector('main').innerHTML =
      '<article data-order-id="4100"><button>Edit</button></article>' +
      '<article data-loan-id="4100"><button>Approve</button></article>';
  });
  compare(await collision.fetchPage('/updated'), [
    [refresh.id,'4100','edit','enabled'],[loans.id,'4100','approve','enabled'],
  ]);
  await collision.page.evaluate(() => {
    const main = document.querySelector('main');
    main.lastChild.firstChild.textContent = 'Edit';
    for (const button of main.querySelectorAll('button')) button.onclick = () => fetch('/chosen');
    history.pushState({}, '', '/combined');
  });
  compare(await collision.fetchPage('/no-selection'), []);
  for (const [selector, id] of [['[data-loan-id]', loans.id], ['[data-order-id]', refresh.id]]) {
    const chosen = collision.page.waitForResponse(r => r.url().endsWith('/chosen'));
    await collision.page.locator(selector + ' button').click();
    await chosen;
    compare(collision.traffic.at(-1), [[id,'4100','edit','enabled']]);
  }
  await collision.page.evaluate(() => new Promise(resolve => {
    window.addEventListener('popstate', () => {
      document.querySelector('main').innerHTML =
        '<article data-order-id="4100"><button>Edit</button></article>' +
        '<article data-id="4100"><button>Delete</button></article>' +
        '<a href="/api/loans/4100">View</a>';
      resolve();
    }, {once:true});
    history.back();
  }));
  assert.equal(new URL(collision.page.url()).pathname, '/orders');
  compare(await collision.fetchPage('/back'), [
    [refresh.id,'4100','edit','enabled'],[loans.id,'4100','view','enabled'],
  ]);
  // Consume a fetch result after the later XHR. Each refresh is scoped to its
  // own collection, regardless of the order in which the app reads the rows.
  await collision.page.evaluate(async () => {
    const loanRows = await fetch('/api/loans?page=2');
    await new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open('GET','/api/orders?page=2');
      xhr.responseType = 'json';
      xhr.onload = resolve;
      xhr.onerror = reject;
      xhr.send();
    });
    await loanRows.json();
    document.querySelector('main').innerHTML =
      '<article data-id="4100"><button>Delete</button></article>' +
      '<article data-loan-id="4100"><a href="/api/orders/4100">View</a></article>' +
      '<a href="/edit?loanId=4100">Edit</a>' +
      '<article data-order-id="4100"><button>Approve</button></article>';
  });
  const [lateLoans, xhrOrders] = collision.traffic.slice(-2);
  compare(await collision.fetchPage('/interleaved'), [
    [lateLoans.id,'4100','edit','enabled'],[xhrOrders.id,'4100','approve','enabled'],
  ]);
  const background = await collision.fetchPage('/api/orders?page=3&prefetch=1');
  assert.equal(background.report.prefetch, true);
  await collision.page.evaluate(() => history.replaceState({}, '', '/page-two'));
  compare(await collision.fetchPage('/still-visible'), [
    [lateLoans.id,'4100','edit','enabled'],[xhrOrders.id,'4100','approve','enabled'],
  ]);
  await collision.fetchPage('/batch');
  await collision.fetchPage('/typed');
  const projected = await collision.fetchPage('/project');
  await collision.page.evaluate(() => {
    document.querySelector('main').innerHTML =
      '<article data-order-id="4110"><button>Edit</button></article>' +
      '<article data-id="4120"><button>Approve</button></article>' +
      '<article data-order-id="4120"><button>Edit</button></article>';
  });
  compare(await collision.fetchPage('/shared-response'), [[projected.id,'4120','edit','enabled']]);
  // A later refresh for only one kind cannot disambiguate the old batch.
  const detail = await collision.fetchPage('/api/orders/4110');
  await collision.page.evaluate(() => {
    document.querySelector('main').innerHTML =
      '<article data-order-id="4110"><button>Edit</button></article>' +
      '<article data-loan-id="4110"><button>Approve</button></article>';
  });
  compare(await collision.fetchPage('/after-detail'), [[detail.id,'4110','edit','enabled']]);
  await collision.fetchPage('/list');
  const listRefresh = await collision.fetchPage('/list');
  await collision.page.evaluate(() => {
    document.querySelector('main').innerHTML = '<article data-id="4130"><button>View</button></article>';
  });
  compare(await collision.fetchPage('/one-list'), [[listRefresh.id,'4130','view','enabled']]);
  await collision.fetchPage('/query');
  await collision.page.evaluate(() => history.pushState({}, '', '/both'));
  compare(await collision.fetchPage('/two-lists'), []);
  const catalogOrder = await collision.fetchPage('/catalog?category=order');
  const catalogLoan = await collision.fetchPage('/catalog?category=loan');
  await collision.page.evaluate(() => {
    document.querySelector('main').innerHTML =
      '<article data-id="4140"><button>View</button></article>' +
      '<article data-order-id="4140"><button>Edit</button></article>' +
      '<article data-loan-id="4140"><button>Approve</button></article>';
  });
  compare(await collision.fetchPage('/two-types'), [
    [catalogOrder.id,'4140','edit','enabled'],[catalogLoan.id,'4140','approve','enabled'],
  ]);
  // The list supplies only references. The page alone offers editing on one row.
  const invoices = await open();
  await invoices.page.evaluate(async () => {
    const [draft, issued] = await (await fetch('/invoices')).json();
    const main = document.querySelector('main');
    main.innerHTML =
      '<article data-id="' + draft.invoiceNumber + '"><button>Edit</button></article>' +
      '<article data-invoice-id="' + issued.invoice_number + '"><button>View</button></article>';
    main.querySelector('button').onclick = () => fetch('/save', {
      method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(draft),
    });
  });
  const invoiceList = invoices.traffic.at(-1);
  const save = invoices.page.waitForResponse(r => r.url().endsWith('/save'));
  await invoices.page.getByRole('button', {name:'Edit'}).click();
  const saved = await save;
  assert.equal(saved.status(), 200);
  assert.deepEqual(saved.request().postDataJSON(), {invoiceNumber:311});
  compare(invoices.traffic.at(-1), [
    [invoiceList.id,'311','edit','enabled'],[invoiceList.id,'412','view','enabled'],
  ]);
  const invoiceDetail = await invoices.fetchPage('/invoices/311');
  compare(await invoices.fetchPage('/refreshed'), [[invoiceDetail.id,'311','edit','enabled']]);
  // A table's first cell needs a unique JSON row. The two lists share 71.
  const desk = await invoices.fetchPage('/desk');
  await invoices.page.evaluate(() => {
    document.querySelector('main').innerHTML =
      '<article data-ticket-id="72"><button>Edit</button></article>' +
      '<article data-visit-id="73"><button>View</button></article>' +
      '<table>' + [71,74,75,76,77,78,79,80,81,82].map(id =>
        '<tr><td>' + id + '</td><td><button>View</button></td></tr>').join('') + '</table>';
  });
  compare(await invoices.fetchPage('/desk-view'), [
    [desk.id,'72','edit','enabled'],[desk.id,'73','view','enabled'],
    [desk.id,'74','view','enabled'],[desk.id,'75','view','enabled'],
  ]);
  const next = await open();
  assert.notEqual(next.documentId, documentId);
  await next.page.evaluate(() => {
    document.querySelector('main').innerHTML =
      Array.from({length:350}, (_, n) => '<article data-id="' + (5000+n) + '"><button>Edit</button></article>').join('');
    document.querySelector('main').lastChild.firstChild.onclick = () => fetch('/target');
  });
  const burst = await next.fetchPage('/bounded');
  assert.ok(burst.report.items.length > 0 && burst.report.items.length <= 32);
  assert.equal(burst.report.items[0].source, next.documentId);
  const target = next.page.waitForResponse(r => r.url().endsWith('/target'));
  await next.page.getByRole('button').last().click();
  await target;
  assert.equal(next.traffic.at(-1).report.items[0].object,'5349');
  await next.page.evaluate(async () => {
    await fetch('https://other.test/request');
    await fetch('/signed', {headers:{'X-Signature':'synthetic'}});
    await fetch('/content', {mode:'no-cors'});
    await new Promise(resolve => {
      const xhr = new XMLHttpRequest();
      xhr.open('GET','/unrestricted');
      xhr.onloadend = resolve;
      xhr.send();
    });
  });
  for (const item of next.traffic.slice(-4)) assert.equal(item.report, undefined, item.path);
  for (const legacy of [true, false]) {
    const chat = await open({visitor:true, legacy});
    await chat.page.evaluate(() => {
      const b = document.createElement('button');
      b.textContent = 'Chat';
      b.onclick = () => fetch('/chat',{method:'POST', headers:{'Content-Type':'application/json'},body:'{}'});
      document.body.append(b);
    });
    const sent = chat.page.waitForResponse(r => r.url().endsWith('/chat'));
    await chat.page.getByRole('button').click();
    await sent;
    const item = chat.traffic.at(-1);
    assert.equal(item.visitor,'v1;' + chat.documentId + ';1;click;1');
    assert.equal(Boolean(item.report), !legacy);
  }
  const absent = await open({missing:true});
  assert.equal((await absent.fetchPage('/orders')).report, undefined);
  for (const tab of tabs) {
    const seq = tab.filter(r => r.report).map(r => r.report.seq);
    assert.deepEqual(seq, seq.map((_, n) => n + 1));
  }
  assert.deepEqual(errors, []);
  await context.close();
  return {browser:browser.version(), checkedControls:checks, unknown, reports:sizes.length,
    maxHeaderBytes:Math.max(...sizes), navigationMs:durations};
}
