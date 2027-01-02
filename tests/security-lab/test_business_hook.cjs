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

// Two synthetic choices share a form, route and submit caption.
const choices = [
  {value:'op_7611d4a162cfa8fd', description:'修正原订单的收货日期', right:'yes'},
  {value:'op_b9a9569c009450de', description:'批准订单变更申请', right:'unspecified'},
];
const hints = ['把选中的新日期保存到原订单，编号保持不变', '同意申请并正式通过，具体改期由经办人稍后办理'];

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
    // Rows rendered from page.evaluate are marked, as console renders are.
    delete item?.tamper;
    assert.deepEqual(item, {source:sourceId, object:String(row), action:'edit', state:'enabled',
      ...(!shortcut && {clicked:true})});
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
    const xhr = options.xhr ? ' data-xhr="' + (options.xhr === 'report' ? 'report' : 'self') + '"' : '';
    const visitor = options.visitor ? ' data-targets="1:/chat:"' : '';
    const business = options.legacy ? '' : ' data-business="1"';
    const localContext = options.context ? ' data-context="' + options.context + '"' : '';
    const script = '<script src="' + scriptPath + '" data-page="' + documentId + '"' +
        xhr + visitor + business + localContext + '></script>';
    const html = '<!doctype html><html><head><meta charset="utf-8">' +
        (options.missing ? '' : script) + '</head><body><main></main></body></html>';
    page.on('pageerror', e => errors.push(e.message));
    await page.route('**/*', async route => {
      const request = route.request();
      const url = new URL(request.url());
      const id = req(++counter);
      if (request.isNavigationRequest()) {
        const headers = options.xhr === true ? {'Content-Security-Policy':"default-src 'self'; connect-src 'self'"} : {};
        return route.fulfill({contentType:'text/html', body:html, headers});
      }
      if (url.pathname === scriptPath) return route.fulfill({contentType:'text/javascript', body:source});
      const headers = request.headers();
      const wire = headers[pageHeader];
      const report = wire && JSON.parse(decodeURIComponent(wire));
      if (wire) {
        assert.equal(report.page, documentId);
        assert.equal(report.v, 1);
        // These scenarios drive the page from page.evaluate, which the hook
        // rightly reads as the console. test_business_canary.cjs covers that.
        delete report.scripted;
        delete report.tamper;
        delete report.button?.tamper;
        delete report.button?.untouched;
        for (const item of report.items) delete item.tamper;
        assert.deepEqual(Object.keys(report).filter(key => key !== 'button').sort(),
          ['items','page','prefetch','seq','v']);
        if (report.button) assert.deepEqual(Object.keys(report.button).sort(), ['action','state']);
        for (const item of report.items) {
          if (item.action === 'option') {
            assert.equal(options.context, '1');
            assert.deepEqual(Object.keys(item).sort(), ['action','object','selection','source','state']);
            assert.deepEqual(Object.keys(item.selection).sort(), ['hint','label','op','panel']);
          } else {
            assert.deepEqual(Object.keys(item).filter(key => key !== 'clicked').sort(),
              ['action','object','source','state']);
            assert.notEqual(item.clicked, false);
          }
        }
        assert.ok(report.items.length <= 32 && Buffer.byteLength(wire) <= 6144);
        assert.doesNotMatch(decodeURIComponent(wire), /PRIVATE|CONFIDENTIAL|synthetic|secret|payload|free text|session/i);
        sizes.push(wire.length);
      }
      traffic.push({id, report, visitor:headers['x-xshield-action'], path:url.pathname});
      const rows = {
        '/choices': {orders:[{orderId:8101,options:choices},{orderId:1002,options:choices}]},
        '/receipt': {orderId:8101,ok:true},
        '/no-options': {orders:[{orderId:8101}]},
        '/untyped-order': {orders:[{id:8101}]},
        '/many-choices': {orders:Array.from({length:20}, (_,i) => ({orderId:5000+i,options:choices}))},
        '/withdrawn': {orders:[{orderId:8101,options:[{...choices[0],right:'withdrawn'}]}]},
        '/duplicate-choice': {orders:[{orderId:8101,options:[choices[0],choices[0]]}]},
        '/duplicate-order': {orders:[{orderId:8101,options:choices},{orderId:8101,options:choices}]},
        '/system/user/list': {rows:[{userId:114,deptId:100},{userId:115,deptId:100}]},
        '/api/accounts': {accounts:[{accountId:4150},{accountId:4151}]},
        '/api/authors': [{authorId:4160}],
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
  compare(traffic.at(-1), [[list.id,'1001','edit','enabled'],[list.id,'1002','approve','enabled'],
    // Sent before, and again beside the clicked control of the same record.
    [list.id,'1002','view','enabled']]);
  // The button in a confirmation names no object. The control that opened
  // the dialog was usable when it was clicked, and is hidden by now.
  await page.evaluate(() => {
    document.querySelector('main').insertAdjacentHTML('beforeend',
      '<article data-id="1003" id="more"><button>删除</button></article>' +
      '<div role="dialog" hidden><form><button>OK</button></form></div>');
    document.querySelector('#more button').onclick = () => {
      document.querySelector('#more').hidden = true;
      document.querySelector('[role=dialog]').hidden = false;
    };
    document.querySelector('[role=dialog] form').onsubmit = event => {
      event.preventDefault();
      document.querySelector('[role=dialog]').remove();
      document.querySelector('#more').remove();
      fetch('/confirmed', {method:'POST', body:'free text'});
    };
  });
  await page.locator('#more button').click();
  const confirmed = page.waitForResponse(r => r.url().endsWith('/confirmed'));
  await page.getByRole('button', {name:'OK'}).click();
  await confirmed;
  assert.deepEqual(traffic.at(-1).report.items[0], {source:list.id, object:'1003', action:'delete', state:'enabled',
    clicked:true});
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
  // A component library keeps the row number in the first cell, names icon
  // buttons with a tooltip, and confirms in a dialog outside the table.
  const library = await open({xhr:'report'});
  const accounts = await library.fetchPage('/system/user/list');
  await library.page.evaluate(() => {
    window.write = (method, url) => new Promise(resolve => {
      const request = new XMLHttpRequest();
      request.open(method, url);
      request.onload = resolve;
      request.send();
    });
    document.querySelector('main').innerHTML =
      '<button id="export"><span>导 出</span></button><button id="create">新 增</button>' +
      '<table><tbody><tr><td><div class="cell"><!---->114<!----></div></td>' +
      '<td><div class="el-switch"><input type="checkbox" role="switch" style="width:0;opacity:0">' +
      '<span style="display:inline-block;width:40px;height:20px"></span></div></td>' +
      '<td><button id="remove" aria-describedby="tip"><svg width="14" height="14"></svg></button></td>' +
      '</tr></tbody></table><div role="tooltip" id="tip">删除</div>';
    document.querySelector('#export').onclick = () => write('POST', '/system/user/export');
    document.querySelector('#remove').onclick = () => {
      document.body.insertAdjacentHTML('beforeend',
        '<div role="dialog" aria-modal="true" id="ask"><button>确 定</button></div>');
      document.querySelector('#ask button').onclick = () => {
        document.querySelector('#ask').remove();
        write('DELETE', '/system/user/114');
      };
    };
  });
  compare(await library.fetchPage('/observe'),
    [[accounts.id,'114','delete','enabled'],[accounts.id,'114','edit','enabled']]);
  async function after(click, path) {
    const response = library.page.waitForResponse(r => r.url().endsWith(path));
    await click();
    await response;
    return library.traffic.at(-1).report;
  }
  // A control of no object is described by what it does.
  const exported = await after(() => library.page.click('#export'), '/system/user/export');
  assert.deepEqual(exported.button, {action:'export', state:'enabled'});
  await library.page.click('#remove');
  const removed = await after(() => library.page.getByRole('button', {name:'确 定'}).click(),
    '/system/user/114');
  const row = (action, state, clicked) => ({source:accounts.id, object:'114', action, state,
    ...(clicked && {clicked})});
  // The row's other controls travel with the clicked one, already sent or not.
  assert.deepEqual(removed.items,
    [row('delete', 'enabled', true), row('edit', 'enabled')]);
  assert.equal(removed.button, undefined);
  checks += 2;
  // A click counts even when the words name nothing, and a button inside a
  // record's dialog speaks for that record.
  await library.page.evaluate(() => {
    document.querySelector('main').innerHTML = '<button id="create">新 增</button><table><tbody>' +
      '<tr data-id="114"><td><button id="assign">指派</button><button disabled>审批</button>' +
      '<button id="open">查看</button></td></tr></tbody></table>';
    const dialog = words => {
      document.body.insertAdjacentHTML('beforeend', '<div role="dialog" aria-modal="true" id="ask">' +
        words.map(word => '<button>' + word + '</button>').join('') + '</div>');
      for (const button of document.querySelectorAll('#ask button')) button.onclick = () => {
        document.querySelector('#ask').remove();
        write('POST', '/dialog');
      };
    };
    document.querySelector('#assign').onclick = () => write('POST', '/assign');
    document.querySelector('#open').onclick = () => dialog(['删除', '保存', '确 定', '审批']);
    document.querySelector('#create').onclick = () => dialog(['保存']);
  });
  const assigned = await after(() => library.page.click('#assign'), '/assign');
  assert.deepEqual(assigned.items[0], row('unknown', 'enabled', true));
  assert.deepEqual(assigned.items.slice(1).map(item => [item.action, item.state, item.clicked]),
    [['approve', 'disabled', undefined], ['view', 'enabled', undefined]]);
  checks += 2;
  for (const [word, action, state] of [['删除', 'delete', 'enabled'], ['保存', 'edit', 'enabled'],
    ['确 定', 'view', 'enabled'], ['审批', 'approve', 'disabled']]) {
    await library.page.click('#open');
    const chosen = await after(() => library.page.getByRole('button', {name:word}).last().click(), '/dialog');
    assert.deepEqual(chosen.items[0], row(action, state, true));
    assert.equal(chosen.items.filter(item => item.clicked).length, 1);
    checks += 1;
  }
  // With no row ticked or pressed, a button has nothing greyed to report.
  await library.page.click('#create');
  const made = await after(() => library.page.getByRole('button', {name:'保存'}).click(), '/dialog');
  assert.ok(made.button && !('greyed' in made.button), JSON.stringify(made.button));
  checks += 1;
  // One click answers for all it sets off: a key fetched first, the write,
  // and what follows after a pause or a slow answer.
  await library.page.evaluate(() => {
    document.querySelector('main').insertAdjacentHTML('beforeend', '<input id="note">');
    document.querySelector('#assign').onclick = async () => {
      await write('GET', '/key');
      await write('POST', '/assign');
      await new Promise(resolve => setTimeout(resolve, 1500));
      await write('POST', '/later');
    };
  });
  const carried = () => library.traffic.at(-1).report.items.some(item => item.clicked);
  const before = library.traffic.length;
  await after(() => library.page.click('#assign'), '/later');
  assert.deepEqual(library.traffic.slice(before).map(sent =>
    [sent.path, sent.report.items.some(item => item.clicked)]),
  [['/key', true], ['/assign', true], ['/later', true]]);
  // Typing is the person's next act, and a click left alone runs out.
  await after(() => library.page.click('#assign'), '/later');
  await library.page.fill('#note', 'x');
  await after(() => library.page.evaluate(() => write('POST', '/typed')), '/typed');
  assert.equal(carried(), false);
  await after(() => library.page.click('#assign'), '/later');
  await library.page.waitForTimeout(2200);
  await after(() => library.page.evaluate(() => write('POST', '/idle')), '/idle');
  assert.equal(carried(), false);
  checks += 3;
  await library.page.click('#create');
  const added = await after(() => library.page.getByRole('button', {name:'保存'}).click(), '/dialog');
  assert.deepEqual(added.button, {action:'create', state:'enabled'});
  assert.ok(added.items.every(item => !item.clicked));
  checks += 1;
  // A drag that moves a card, a row picked and then a shortcut key, and an
  // icon with no real words of its own: none of them is a recognized
  // control by itself, but the click or drag still names it.
  await library.page.evaluate(() => {
    document.querySelector('main').innerHTML =
      '<table><tbody><tr data-id="114"><td><i class="icon-edit">x</i></td></tr>' +
      '<tr data-id="115"><td>115</td></tr></tbody></table>' +
      '<div class="card" draggable="true" data-id="114">114</div>' +
      '<div id="dropzone" style="height:40px">zone</div>';
    document.querySelector('.icon-edit').onclick = () => write('POST', '/icon');
    for (const line of document.querySelectorAll('tr')) line.onclick = () => {};
    document.onkeydown = event => { if (event.key === 'F2') write('POST', '/key'); };
    const card = document.querySelector('.card'), zone = document.querySelector('#dropzone');
    card.ondragstart = () => {};
    zone.ondragover = event => event.preventDefault();
    zone.ondrop = () => write('POST', '/drop');
  });
  const icon = await after(() => library.page.click('.icon-edit'), '/icon');
  assert.deepEqual(icon.items[0], row('unknown', 'enabled', true));
  const picked = await after(async () => {
    await library.page.click('tr[data-id="115"]');
    await library.page.keyboard.press('F2');
  }, '/key');
  assert.deepEqual(picked.items[0],
    {source:accounts.id, object:'115', action:'unknown', state:'enabled', clicked:true});
  const dropped = await after(() => library.page.dragAndDrop('.card', '#dropzone'), '/drop');
  assert.deepEqual(dropped.items[0], row('unknown', 'enabled', true));
  checks += 3;
  // Links that go nowhere are row actions; "account" and "author" are
  // ordinary record names.
  const links = await open({xhr:true});
  const owners = await links.fetchPage('/api/accounts');
  const writers = await links.fetchPage('/api/authors');
  await links.page.evaluate(() => {
    document.querySelector('main').innerHTML = '<table><tbody>' +
      '<tr data-id="4150"><td><a class="b">编辑</a></td></tr>' +
      '<tr data-id="4151"><td><a href="javascript:void(0);">删除</a></td></tr>' +
      '<tr data-id="4160"><td><a href="#">审批</a></td></tr></tbody></table><a>导 出</a>';
    document.querySelector('main > a').onclick = () => fetch('/export', {method:'POST', body:'free text'});
  });
  compare(await links.fetchPage('/observe'), [[owners.id,'4150','edit','enabled'],
    [owners.id,'4151','delete','enabled'],[writers.id,'4160','approve','enabled']]);
  const download = links.page.waitForResponse(r => r.url().endsWith('/export'));
  await links.page.getByText('导 出').click();
  await download;
  assert.deepEqual(links.traffic.at(-1).report.button, {action:'export', state:'enabled'});
  checks += 1;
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
  // The person's next act ends the click on 311.
  await invoices.page.mouse.click(1200, 700);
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
  // A request that the application signs carries the report too; the others
  // cannot take a header of ours.
  for (const item of next.traffic.slice(-4)) assert.equal(Boolean(item.report), item.path === '/signed', item.path);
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
  const selections = await checkSelections(open);
  for (const tab of tabs) {
    const seq = tab.filter(r => r.report).map(r => r.report.seq);
    assert.deepEqual(seq, seq.map((_, n) => n + 1));
  }
  assert.deepEqual(errors, []);
  await context.close();
  return {browser:browser.version(), checkedControls:checks, unknown, selections, reports:sizes.length,
    maxHeaderBytes:Math.max(...sizes), navigationMs:durations};
}

async function checkSelections(open) {
  const form = id => '<form data-order-id="' + id + '"><fieldset><legend>订单变更</legend>' +
    '<select name="option">' + choices.map((o, i) =>
      '<option value="' + o.value + '">' + hints[i] + '</option>').join('') +
    '</select><button type="submit">确认</button></fieldset></form>';
  const render = (tab, html) => tab.page.evaluate(markup => {
    document.querySelector('main').innerHTML = markup;
  }, html);
  for (const context of [undefined, '0']) {
    const tab = await open({context});
    const list = await tab.fetchPage('/choices');
    await render(tab, form(8101));
    assert.deepEqual((await tab.fetchPage('/display')).report.items,
      [{source:list.id,object:'8101',action:'edit',state:'enabled'}]);
    assert.deepEqual((await tab.fetchPage('/idle')).report.items, []);
  }
  const tab = await open({context:'1', xhr:true});
  const {page, fetchPage, traffic} = tab;
  let verifiedSelections = 0, expectedEmptyReports = 0;
  function check(sent, expected) {
    const items = sent.report.items.filter(i => i.action === 'option');
    assert.deepEqual(items, expected);
    verifiedSelections += items.length;
    if (!items.length) expectedEmptyReports++;
  }
  await render(tab, form(8101) + form(1002));
  const list = await fetchPage('/choices');
  check(list, []);
  const item = (index, state = 'enabled', object = '8101', source = list.id) => ({
    source, object, action:'option', state,
    selection:{op:choices[index].value,label:'确认',panel:'订单变更',hint:hints[index]},
  });
  await page.evaluate(() => {
    document.forms[1].querySelector('select').selectedIndex = 1;
    document.forms[0].onsubmit = event => {
      event.preventDefault();
      const option = event.target.querySelector('select').value;
      fetch('/orders/applyChoice', {method:'POST', headers:{'Content-Type':'application/json'},
        body:JSON.stringify({orderId:8101,option})});
    };
  });
  const submitted = [];
  for (const index of [0,1,1,0]) {
    const selected = await page.locator('form[data-order-id="8101"] select').selectOption(choices[index].value);
    assert.deepEqual(selected, [choices[index].value]);
    const pending = page.waitForResponse(r => r.url().endsWith('/applyChoice'));
    await page.locator('form[data-order-id="8101"] button').click();
    const response = await pending;
    assert.deepEqual(response.request().postDataJSON(), {orderId:8101,option:choices[index].value});
    assert.equal(response.status(), 200);
    check(traffic.at(-1), [item(index), item(1,'enabled','1002')]);
    const {id, report} = traffic.at(-1);
    submitted.push({id, seq:report.seq, selectedIndex:index, source:list.id});
  }
  await page.evaluate(async () => {
    document.forms[1].remove();
    const select = document.querySelector('select');
    for (const i of [1,0,0]) {
      select.selectedIndex = i;
      await fetch('/orders/applyChoice', {method:'POST', headers:{'Content-Type':'application/json'},
        body:JSON.stringify({orderId:8101,option:select.value})});
    }
    select.selectedIndex = 1;
    await new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open('POST','/orders/applyChoice');
      xhr.setRequestHeader('Content-Type','application/json');
      xhr.onload = resolve;
      xhr.onerror = reject;
      xhr.send(JSON.stringify({orderId:8101,option:select.value}));
    });
  });
  for (const [i,index] of [1,0,0,1].entries()) check(traffic.at(i - 4), [item(index)]);
  await fetchPage('/receipt');
  check(await fetchPage('/after-receipt'), [item(1)]);
  await page.evaluate(() => { document.querySelector('select').selectedIndex = -1; });
  check(await fetchPage('/cleared'), []);
  const original = form(8101);
  const english = {op:choices[0].value,label:'Follow selection',panel:'Choose an option',
    hint:'Formally decide to approve the request now.'};
  await render(tab, original.replace('订单变更',english.panel).replace('确认',english.label)
    .replace(hints[0],english.hint));
  check(await fetchPage('/english'), [{...item(0),selection:english}]);
  const transfer = {...english,hint:'Pass this file to a colleague'};
  await render(tab, original.replace('订单变更',transfer.panel).replace('确认',transfer.label)
    .replace(hints[0],transfer.hint));
  check(await fetchPage('/transfer'), [{...item(0),selection:transfer}]);
  for (const [target, change, state] of [
    ['<select ', '<select disabled ', 'disabled'],
    ['<button ', '<button disabled ', 'disabled'],
    // A library that greys a button out with a class, no disabled attribute
    // of its own (EasyUI, LayUI, and home-grown admin panels).
    ['<button ', '<button class="l-btn-disabled" ', 'disabled'],
    ['<option ', '<option selected disabled ', 'disabled'],
    ['<fieldset>', '<fieldset hidden>', 'hidden'],
    ['<button ', '<button aria-busy="true" ', 'unknown'],
  ]) {
    await render(tab, original.replace(target, change));
    check(await fetchPage('/state'), [item(0,state)]);
  }
  // A choice lifted from outside the page's own code says so on the wire.
  await render(tab, original.replace('<option ', '<option selected disabled '));
  await fetchPage('/state');
  const forced = page.waitForRequest(request => request.url().endsWith('/forced'));
  await page.evaluate(() => { document.querySelector('option').disabled = false; fetch('/forced'); });
  const wire = JSON.parse(decodeURIComponent((await forced).headers()[pageHeader]));
  assert.equal(wire.items.find(i => i.action === 'option').tamper, 'script');
  await render(tab, original.replace('</fieldset>',
    '<input value="PRIVATE"><textarea>CONFIDENTIAL</textarea></fieldset>'));
  check(await fetchPage('/display'), [item(0)]);
  for (const html of [
    original + original, original.replace('订单变更','订单变更 8101'),
    original.replace('确认','Pass'), original.replace(hints[0],'Pass this Token to a colleague'),
    original.replace('确认','Access Token'), original.replace(hints[0],'更改登录密码'),
    original.replace('确认','<input value="PRIVATE">'), original.replace('<legend>','<legend contenteditable>'),
    original.replace('确认',''), original.replace('<select ','<select multiple '),
    original.replace('name="option"','name="option" id="secret"'),
    original.replace(choices[0].value,choices[0].value.toUpperCase()),
    original.replace(choices[0].value,'op_0123456789abcdef'),
    original.replace(choices[1].value,choices[0].value),
    original.replace('<button ', '<button type="submit">确认</button><button '),
    original.replace('订单变更','订单变更</legend><legend>确认'),
  ]) {
    await render(tab, html);
    check(await fetchPage('/incomplete'), []);
  }
  await render(tab, original);
  const revoked = await fetchPage('/withdrawn');
  check(await fetchPage('/display'), [item(0,'enabled','8101',revoked.id)]);
  await page.evaluate(() => { document.querySelector('select').selectedIndex = 1; });
  check(await fetchPage('/missing'), []);
  await page.evaluate(() => { document.querySelector('select').selectedIndex = 0; });
  for (const path of ['/no-options','/untyped-order','/duplicate-choice','/duplicate-order']) {
    await fetchPage('/choices');
    await fetchPage(path);
    check(await fetchPage('/ambiguous'), []);
  }
  // Keep the focused row in the report even when all rows would exceed its byte budget.
  const many = await fetchPage('/many-choices');
  await render(tab, Array.from({length:20}, (_,i) => form(5000+i)).join(''));
  await page.evaluate(() => {
    document.forms[19].onsubmit = event => {
      event.preventDefault();
      fetch('/orders/applyChoice', {method:'POST', headers:{'Content-Type':'application/json'},
        body:JSON.stringify({orderId:5019,option:event.target.querySelector('select').value})});
    };
  });
  const pending = page.waitForResponse(r => r.url().endsWith('/applyChoice'));
  await page.locator('form[data-order-id="5019"] button').click();
  await pending;
  const bounded = traffic.at(-1).report.items;
  assert.ok(bounded.length < 20);
  // The button pressed comes first, then what the form beside it offered.
  assert.deepEqual(bounded.slice(0, 2), [
    {source:many.id, object:'5019', action:'unknown', state:'enabled', clicked:true},
    item(0,'enabled','5019',many.id)]);
  // A later receipt can reference an order, but cannot renew its list window.
  await render(tab, '');
  await fetchPage('/choices');
  await page.evaluate(async () => {
    for (let i = 0; i < 128; i++) await fetch('/idle');
  });
  await fetchPage('/receipt');
  await render(tab, original);
  check(await fetchPage('/expired'), []);
  return {verifiedSelections, expectedEmptyReports, submitted, boundedRows:bounded.length};
}
