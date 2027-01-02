'use strict';

// The page hook's tamper marks. Every request is fulfilled locally; nothing
// reaches the network. Run: node tests/security-lab/test_business_canary.cjs
const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const {chromium} = require('../../web/console/node_modules/playwright');

const origin = 'http://app.test';
const page_ = 'req_' + '1'.padStart(32, '0');
const hook = ['business-v1.js', 'visitor-v1.js']
  .map(name => readFileSync(join(__dirname, '../../crates/xshield-edge/src', name), 'utf8')).join('\n');

// The page's own script, served from a URL as an application's code is.
const app = `addEventListener('DOMContentLoaded', () => {
  const main = document.querySelector('main');
  main.innerHTML = '<button id=ping>ping</button><span id=box><button id=del disabled>del</button></span>' +
    '<button id=edit style="display:none">edit</button><button id=off class=off>off</button>' +
    '<button id=sheet class=hid>sheet</button><a id=link href="javascript:enable()">link</a>' +
    '<a id=blank href="javascript:;">blank</a><button id=grey class="l-btn-disabled">grey</button>' +
    '<button id=cursor style="cursor:not-allowed" onclick="sendSoon()">cursor</button>' +
    '<div class=menu><span id=menu>menu</span><div class=pop><button id=hover>hover</button></div></div>';
  const el = id => document.getElementById(id);
  const style = document.head.appendChild(document.createElement('style'));
  style.sheet.insertRule('.hid{display:none}');
  // Frameworks keep a comment or text node to insert beside.
  const anchor = el('box').appendChild(document.createComment(''));
  const text = document.head.appendChild(document.createElement('style'));
  text.textContent = '.gone{display:none}';
  el('box').insertAdjacentHTML('afterend', '<button id=gone class=gone>gone</button>');
  const cached = style.sheet.cssRules[0].style;
  el('box').insertAdjacentHTML('afterend',
    '<div role=textbox id=note aria-readonly=true>note</div><button id=busy aria-busy=true>busy</button>');
  el('box').insertAdjacentHTML('afterend',
    '<select id=pick><option>a</option><option id=off2 disabled>b</option></select>' +
    '<div id=editor contenteditable=true>text</div>');
  el('box').insertAdjacentHTML('afterend',
    '<textarea id=note2 name=n1></textarea><ol><li id=li1 value=1></li></ol>');
  el('box').insertAdjacentHTML('afterend',
    '<button id=zero style="width:0;height:0;padding:0;border:0;overflow:hidden">zero</button>');
  // Rows that name their record in an attribute and in the first cell.
  el('box').insertAdjacentHTML('afterend', '<table><tbody><tr id=r1 data-id="501"><td>x</td>' +
    '<td><button>edit</button></td></tr><tr><td id=c2>502</td><td><button>edit</button></td></tr></tbody></table>');
  // Controls that say what they do, and a row that only says its number.
  el('box').insertAdjacentHTML('afterend', '<table><tbody><tr data-id="505"><td>' +
    '<button id=op class=act data-op=print title="打印">打印</button></td></tr>' +
    '<tr id=other data-id="506"><td><button class="act discharge">x</button></td></tr>' +
    '<tr id=bare data-id="507"><td>507</td></tr>' +
    '<tr id=picked data-id="508"><td><input type=checkbox id=tick value=508>' +
    '<select id=which><option value=508>a</option><option value=509>b</option></select></td></tr></tbody></table>');
  // A row's own form, and a row whose button submits a shared form by form=.
  el('box').insertAdjacentHTML('afterend', '<table><tbody><tr data-id="520"><td>' +
    '<form id=f1 action="/patient/edit.do" method=post><button id=save>保存</button></form></td></tr>' +
    '<tr data-id="521"><td><button id=save2 form=f2>保存</button></td></tr></tbody></table>' +
    '<form id=f2 action="/patient/view.do" method=post></form>');
  // A dialog turns the pointer off for its own frame and back on for its
  // content (Ant Design Vue, Bootstrap): the control's own resolved value
  // already accounts for that, so the frame's own style must not grey it.
  el('box').insertAdjacentHTML('afterend',
    '<div id=mask style="pointer-events:none"><div style="pointer-events:auto">' +
    '<button id=indialog onclick="sendSoon()">确定</button></div></div>');
  // A class on the body that locks page scroll while a dialog is open, not a
  // word about any button.
  document.body.classList.add('scroll-disabled');
  el('box').insertAdjacentHTML('afterend',
    '<button id=besidebody onclick="sendSoon()">besidebody</button>');
  // Bootstrap 3 greys a disabled page-link by its li, which has no control of
  // its own besides the one link.
  el('box').insertAdjacentHTML('afterend',
    '<ul><li class=disabled><a href="#" id=page2 onclick="sendSoon()">2</a></li></ul>');
  // Font Awesome and an open Bootstrap 3 modal both carry aria-hidden on what
  // is plainly on screen; only [hidden] names a real hiding.
  el('box').insertAdjacentHTML('afterend',
    '<button id=ariahidden aria-hidden="true" onclick="sendSoon()">ariahidden</button>');
  // A home-grown page writes a word's own press handler, with nothing a
  // selector would find on the word itself.
  el('box').insertAdjacentHTML('afterend', '<span id=heardword>heardword</span>');
  el('heardword').addEventListener('click', () => sendSoon());
  // A combobox or date picker draws its own read-only input over the real
  // one; pressing it directly is no different from pressing its opener.
  el('box').insertAdjacentHTML('afterend',
    '<input id=combo role=combobox readonly onclick="sendSoon()">');
  // Ant Design numbers its own menu entries; that number is not a record id.
  el('box').insertAdjacentHTML('afterend',
    '<div data-menu-id="9"><button id=menuitem onclick="sendSoon()">menuitem</button></div>');
  // A box only answers for a record when it has no real, visible button for
  // the same action; it never overrides a greyed one, but a box still
  // answers when the only button for the action is hidden (inline editing).
  el('box').insertAdjacentHTML('afterend',
    '<table><tbody><tr data-id="530"><td><input id=box530 value=1></td>' +
    '<td><button id=edit530 disabled>编辑</button></td></tr>' +
    '<tr data-id="531"><td><input type=checkbox role=switch id=switch531></td>' +
    '<td><button id=edit531 disabled>编辑</button></td></tr>' +
    '<tr data-id="532"><td><span contenteditable="true" id=cell532>x</span></td>' +
    '<td><button id=edit532 style="display:none">编辑</button></td></tr></tbody></table>');
  // The dialog's own confirm button names no record; Ctrl+Enter and a
  // character typed with AltGr must not lose track of who opened it.
  el('box').insertAdjacentHTML('afterend',
    '<table><tbody><tr data-id="533"><td><button id=open533>审批</button></td></tr></tbody></table>' +
    '<div id=dlg533 role="dialog" style="display:none"><textarea id=why533></textarea>' +
    '<button id=confirm533 onclick="sendSoon()">确定</button></div>');
  el('open533').onclick = () => { el('dlg533').style.display = 'block'; el('why533').focus(); };
  // A record often has to be switched off before it can be edited; a genuine
  // press of its own enabled switch, sent by the page, still counts.
  el('box').insertAdjacentHTML('afterend',
    '<table><tbody><tr data-id="536"><td><input type=checkbox role=switch id=switch536 onclick="sendSoon()"></td>' +
    '<td><button id=edit536 disabled>编辑</button></td></tr></tbody></table>');
  // A greyed edit link, a plain word beside a greyed edit button, and a row
  // whose greyed edit button the outside cases take away.
  el('box').insertAdjacentHTML('afterend',
    '<table><tbody><tr data-id="540"><td><input id=box540 value=1></td>' +
    '<td><a id=link540 href="/orders/540/edit" class=disabled>编辑</a></td></tr>' +
    '<tr data-id="541"><td><span id=word541>编辑</span></td><td><button disabled>编辑</button></td></tr>' +
    '<tr data-id="542"><td><input id=box542 value=1></td>' +
    '<td><button id=edit542 disabled>编辑</button><button id=drop542 disabled>删除</button></td></tr>' +
    '<tr data-id="543"><td id=spare543></td></tr></tbody></table>' +
    '<button id=hide542>hide</button><button id=remove542>remove</button><button id=mk>mk</button>' +
    '<button id=redraw542>redraw</button><button id=refresh542>refresh</button><button id=renew542>renew</button>' +
    '<button id=mkcells>mkcells</button><button id=mk2>mk2</button><button id=mk3>mk3</button>');
  // Buttons the page hides or shows by its rules, and editors. Built only for
  // the cases that want them.
  el('mk3').onclick = () => {
    const row = (id, cells, kind = '') => '<tr data-id="' + id + '" class="' + kind + '"><td>' + cells + '</td></tr>';
    const boxed = (id, button) => row(id, '<input id=box' + id + ' value=1></td><td><button id=e' + id + ' ' + button +
      '>编辑</button>', button.includes('hov') ? 'hov' : '');
    const bed = document.createElement('div');
    bed.innerHTML = '<table><tbody>' + boxed(560, 'class=noprint disabled') + boxed(561, 'class=slimonly disabled') +
      row(562, '<button id=e562 class=shut>编辑</button>') +
      row(563, '<button id=e563 class="shut reopened">编辑</button>') +
      row(564, '<button id=e564 class="shut insists">编辑</button>') +
      row(565, '<button id=e565 class="shut heavier">编辑</button>') +
      row(566, '<button id=e566 class=unlayered>编辑</button>') +
      boxed(567, 'class=hov') + boxed(568, 'class=hov disabled') +
      boxed(569, 'class=hov style="display:none" disabled') +
      row(570, '<span id=ed570 contenteditable=true>x</span></td><td><button>编辑</button>') +
      row(571, '<span id=cell571>1</span></td><td><button>编辑</button>') +
      row(572, '<span id=cell572>1</span></td><td><button>编辑</button>') + '</tbody></table>';
    m.append(bed);
    el('e562').onclick = () => sendSoon();
    for (const id of [560, 561]) el('box' + id).addEventListener('input', () => sendSoon());
    el('cell572').onclick = () => { el('cell572').contentEditable = 'true'; el('cell572').focus(); };
    el('cell572').addEventListener('blur', () => setTimeout(() => sendSoon(), 60));
  };
  // Grey buttons the page puts out of sight in its own ways, and controls that
  // act on the press. Built only for the cases that want them.
  el('mk2').onclick = () => {
    const row = (id, cells) => '<tr data-id="' + id + '"><td>' + cells + '</td></tr>';
    const bed = document.createElement('div');
    bed.innerHTML = '<button id=put>put</button><button id=fade>fade</button><button id=fold>fold</button>' +
      '<button id=slim>slim</button><button id=restyle>restyle</button><button id=swap>swap</button><table><tbody>' +
      row(550, '<input id=box550 value=1></td><td><button id=e550 disabled>编辑</button>') +
      row(551, '<button id=e551 disabled>编辑</button><button id=r551>修改备注</button>') +
      row(552, '<button id=open552 style="display:none">审批</button>') +
      row(553, '<button id=p553>编辑</button>') + row(554, '<button id=p554>编辑</button>') +
      row(555, '<button id=c555>编辑</button>') + row(556, '<button id=off556 disabled>编辑</button>') +
      row(557, '<span id=cell557 contenteditable=true>1</span>') + row(558, '<button id=m558>编辑</button>') +
      row(559, '<button id=open559>审批</button>') + '</tbody></table>' +
      '<div id=dlg552 role=dialog style="display:none"><button id=ok552>确定</button></div>' +
      '<div id=dlg559 role=dialog style="display:none"><button id=down559>确定</button></div>' +
      '<div><input id=free2 value=1></div><details><summary id=sum>more</summary>' +
      '<button disabled>保存</button><button id=look>查看</button></details>' +
      '<div id=cover style="display:none;position:fixed;inset:0"></div><div style="height:3000px"></div>';
    m.append(bed);
    // The page's own sheets: one it writes again, one it swaps for another.
    const written = document.head.appendChild(document.createElement('style'));
    written.id = 'written';
    written.textContent = '.none{}';
    const linked = document.head.appendChild(Object.assign(document.createElement('link'),
      {rel:'stylesheet', href:'/own1.css'}));
    el('restyle').onclick = () => { written.textContent = '#e550{display:none}'; };
    el('swap').onclick = () => { el('e550').className = ''; linked.href = '/own2.css'; };
    for (const [id, name] of [['put', 'away'], ['fade', 'faded'], ['fold', 'folded'], ['slim', 'narrow']]) {
      el(id).onclick = () => { el('e550').className = name; };
    }
    for (const id of ['box550', 'free2']) el(id).addEventListener('input', () => sendSoon());
    el('r551').onclick = el('ok552').onclick = el('c555').onclick = () => sendSoon();
    el('open552').onclick = () => { el('dlg552').style.display = 'block'; sendSoon(); };
    el('open559').onclick = () => { el('dlg559').style.display = 'block'; };
    for (const id of ['p553', 'p554', 'down559']) el(id).addEventListener('pointerdown', () => sendSoon());
    el('cell557').addEventListener('blur', () => setTimeout(() => sendSoon(), 60));
    el('m558').addEventListener('pointerdown', () => { el('cover').style.display = 'block'; });
  };
  const redraw = (grey, whole = !grey) => {
    const cells = '<td><input id=box542 value=1></td><td><button id=edit542' + (grey ? ' disabled' : '') +
      '>编辑</button></td>';
    const row = el('box542').closest('tr');
    if (!whole) row.innerHTML = cells;
    else row.outerHTML = '<tr data-id="542">' + cells + '</tr>';
    el('box542').addEventListener('input', () => sendSoon());
  };
  el('redraw542').onclick = () => redraw(true);
  el('refresh542').onclick = () => redraw(false);
  el('renew542').onclick = () => redraw(true, true);
  for (const id of ['box540', 'box542']) el(id).addEventListener('input', () => sendSoon());
  window.edit541 = () => sendSoon();
  el('hide542').onclick = () => { el('edit542').style.display = 'none'; };
  el('remove542').onclick = () => el('edit542').remove();
  // Built by the page itself, only for the cases that want them.
  el('mk').onclick = () => {
    const row = (id, cells, grey) => '<tr data-id="' + id + '">' + cells +
      '<td><button id=e' + id + (grey ? ' disabled' : '') + '>编辑</button>' +
      '<input id=n' + id + ' value=1></td></tr>';
    const big = document.createElement('div');
    const cells = Array.from({length:6}, () => '<td onclick="void 0">a</td>').join('');
    const buttons = '<td><button>查看</button><button>删除</button></td>';
    big.innerHTML = '<div id=bar><button id=save0 disabled>保存</button><input id=free value=1></div>' +
      '<span id=tab>tab</span><button id=lock>lock</button><table><tbody>' +
      Array.from({length:60}, (_, i) => row(600 + i, cells, i === 55)).join('') +
      Array.from({length:100}, (_, i) => row(700 + i, buttons, i === 90)).join('') +
      '</tbody></table>';
    m.append(big);
    for (const id of ['free', 'n655', 'n790', 'n601']) el(id).addEventListener('input', () => sendSoon());
    el('tab').addEventListener('click', () => { el('tab').className = 'c' + Math.random(); });
    el('lock').onclick = () => { el('e601').disabled = true; };
  };
  // Fewer buttons than the scan reads, among more onclick cells than it does.
  el('mkcells').onclick = () => {
    const table = document.createElement('table');
    table.innerHTML = '<tbody>' + Array.from({length:60}, () =>
      '<tr>' + Array.from({length:6}, () => '<td onclick="void 0">a</td>').join('') + '</tr>').join('') +
      '<tr><td><button id=late style="display:none">late</button></td></tr></tbody>';
    main.append(table);
  };
  const m = main;
  fetch('/api/rows').then(response => response.json());
  const sheet = () => Object.assign(document.createElement('link'), {rel:'stylesheet', href:'/reveal.css'});
  window.addSheet = () => document.head.appendChild(sheet());
  const made = () => Object.assign(document.createElement('button'), {textContent:'new'});
  window.enable = () => { el('del').disabled = false; };
  window.ways = [
    () => el('del').disabled = false,
    () => el('del').removeAttribute('disabled'),
    () => el('edit').style.display = '',
    () => el('off').classList.remove('off'),
    () => el('off').className = '',
    () => el('box').innerHTML = '<button id=del>del</button>',
    () => style.sheet.insertRule('#sheet{display:inline !important}', 1),
    () => setTimeout('document.getElementById("del").disabled = false', 0),
    () => Promise.all([1].map(async () => { await 0; enable(); })),
    () => anchor.before(made()),
    () => anchor.after(made()),
    () => anchor.replaceWith(made()),
    () => style.sheet.addRule('#sheet', 'display:inline !important'),
    () => text.firstChild.nodeValue = '',
    () => text.textContent = '',
    () => cached.display = 'inline',
    () => CSSStyleDeclaration.prototype.setProperty.call(el('edit').style, 'display', ''),
    () => { el('edit').style.transform = 'none'; el('edit').style.display = ''; },
    () => text.remove(),
    () => text.replaceWith(document.createElement('style')),
    () => text.firstChild.data = '',
    () => el('edit').attributeStyleMap.set('display', 'inline'),
    () => el('busy').ariaBusy = null,
    () => el('note').removeAttribute('aria-readonly'),
    () => el('pick').add(new Option('c')),
    () => el('pick').options.add(new Option('c')),
    () => el('pick').options[2] = new Option('c'),
    () => el('pick').length = 4,
    () => { el('editor').focus(); document.execCommand('insertHTML', false, '<a href="/x">x</a>'); },
    () => {
      const body = document.createElement('body');
      body.append(...document.body.childNodes, made());
      document.body = body;
    },
    () => window.addSheet(),
    () => { el('zero').style.width = '40px'; el('zero').style.height = '20px'; },
    () => { el('zero').style.padding = '4px 9px'; el('zero').style.setProperty('width', 'auto'); },
    () => style.disabled = true,
    () => style.sheet.disabled = true,
    () => text.disabled = true,
    () => el('r1').setAttribute('data-id', '503'),
    () => el('r1').dataset.id = '503',
    () => el('c2').textContent = '503',
    () => el('c2').firstChild.nodeValue = '503',
    () => el('c2').closest('tbody').innerHTML = '<tr><td>503</td><td><button>edit</button></td></tr>',
    () => el('r1').id = 'row-503',
    () => { el('r1').cells[0].appendChild(document.createElement('input')).id = 'field-9'; },
    () => el('op').setAttribute('data-op', 'discharge'),
    () => el('op').dataset.op = 'discharge',
    () => el('op').title = '删除',
    () => el('op').classList.add('discharge'),
    () => el('other').cells[0].appendChild(el('op')),
    () => el('bare').dataset.id = '509',
    () => {
      const gone = () => sendSoon();
      document.addEventListener('click', gone);
      document.removeEventListener('click', gone);
      el('del').addEventListener('click', {handleEvent() { this.seen = true; }});
      el('del').click();
    },
    () => setTimeout(() => sendSoon(), 0),
    () => sendLater(),
    () => el('tick').checked = true,
    () => el('picked').classList.add('on'),
    () => el('picked').setAttribute('aria-selected', 'true'),
    () => el('which').value = '509',
    () => el('bare').closest('table').insertRow().insertCell().textContent = '510',
    () => history.pushState({}, '', '/patients/508'),
    () => location.hash = '#/patient/508',
    () => el('bare').cells[0].textContent = '507',
    // Old pages renumber a dynamic form's rows by rewriting a shared
    // control's own name or value rather than recreating it.
    () => el('which').name = 'row_509',
    () => el('note2').name = 'row_509',
    () => el('f2').name = 'row_509',
    () => el('off2').value = '510',
    () => el('li1').value = 2,
    // A page giving a word something to do, and taking a grey button away.
    () => el('word541').setAttribute('onclick', 'edit541()'),
    () => el('word541').dataset.action = 'edit',
    () => el('edit542').remove(),
    () => el('edit542').style.display = 'none',
    () => el('edit542').textContent = 'x',
  ];
  // As an application that signs its requests sends them.
  window.signed = (url, headers) => fetch(url, {method:'POST', headers, body:'{}'});
  window.signedXhr = (url, headers) => new Promise(done => {
    const request = new XMLHttpRequest();
    request.open('POST', url);
    for (const [name, value] of Object.entries(headers)) request.setRequestHeader(name, value);
    request.onload = done;
    request.send('{}');
  });
  window.touch = () => { el('edit').style.color = 'red'; };
  // As a client library sends: from a promise, with no caller left on the stack.
  window.sendSoon = () => Promise.resolve().then(() => {}).then(() => fetch('/api/x'));
  // As axios sends: the request is opened at once and sent in a later task.
  window.sendLater = () => {
    const request = new XMLHttpRequest();
    request.open('POST', '/api/x');
    const channel = new MessageChannel();
    channel.port1.onmessage = () => request.send();
    channel.port2.postMessage(0);
  };
  el('ping').onclick = () => {
    const send = () => fetch('/api/ping');
    if (!window.way) return send();
    window.way();
    window.way = undefined;
    setTimeout(send, 30);
  };
});`;
const html = `<!doctype html><html><head><meta charset=utf-8>
<script src="/_xshield/visitor-v1.js" data-page="${page_}" data-business="1" data-xhr="self"></script>
<style>.off{display:none}.menu .pop{display:none}.menu:hover .pop{display:block}
.away{display:none}.faded{opacity:0}.folded{visibility:hidden}@media (max-width:5000px){.narrow{display:none}}
@page :first{margin:1cm}
@media print{.noprint{display:none}}@media (max-width:600px){.slimonly{display:none}}
.shut{display:none}.reopened{display:inline-block}.insists{display:inline-block !important}tbody tr .heavier{display:inline-block}
@layer low{#e566{display:none}}.unlayered{display:inline-block}
tr.hov button{visibility:hidden}tr.hov:hover button{visibility:visible}</style>
<script src="/app.js"></script></head><body><main></main></body></html>`;

const frame = `<!doctype html><html><head><meta charset=utf-8>
<script src="/_xshield/visitor-v1.js" data-page="${page_}" data-business="1" data-xhr="self"></script>
</head><body><button id=inner>审批</button></body></html>`;

async function open(browser) {
  const context = await browser.newContext({serviceWorkers:'block'});
  const page = await context.newPage();
  page.setDefaultTimeout(5000);
  const reports = [], errors = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.route('**/*', route => {
    const url = new URL(route.request().url());
    // A sheet from another address, without CORS: no script can read it.
    if (url.origin === 'http://cdn.test') return route.fulfill({contentType:'text/css', body:'.none{}'});
    if (url.origin !== origin) return route.abort();
    const line = route.request().headers()['x-xshield-page'];
    if (line) reports.push(JSON.parse(decodeURIComponent(line)));
    const [type, body] = url.pathname === '/' ? ['text/html', html]
      : url.pathname === '/_xshield/visitor-v1.js' ? ['text/javascript', hook]
      : url.pathname === '/frame' ? ['text/html', frame]
      : url.pathname === '/reveal.css' ? ['text/css', '#off{display:inline}']
      : url.pathname === '/own1.css' ? ['text/css', '.none{}']
      : url.pathname === '/own2.css' ? ['text/css', '#e550{display:none}']
      : url.pathname === '/app.js' ? ['text/javascript', app]
      : ['application/json', url.pathname === '/api/rows' ? '[{"id":502},{"id":503}]' : '{}'];
    return route.fulfill({contentType:type, body, headers:{'X-Xshield-Request-Id':'req_' + '2'.padStart(32, '0')}});
  });
  await page.goto(origin + '/');
  await ping(page);
  const cdp = await context.newCDPSession(page);
  // Same protocol the developer tools use for the console and the panels.
  const run = async (expression, replMode = false) => {
    const result = await cdp.send('Runtime.evaluate',
      {expression, includeCommandLineAPI:true, userGesture:true, awaitPromise:true, replMode});
    assert.equal(result.exceptionDetails, undefined, expression);
  };
  const node = async selector => {
    const {root} = await cdp.send('DOM.getDocument', {depth:-1});
    return (await cdp.send('DOM.querySelector', {nodeId:root.nodeId, selector})).nodeId;
  };
  return {context, page, cdp, run, node, reports, errors};
}

// A trusted click makes the page's own code send a request.
async function ping(page) {
  const sent = page.waitForResponse(origin + '/api/ping');
  await page.click('#ping');
  await sent;
}

// What the reports made after `act` say was done from outside the page.
async function marks(tab, act) {
  const from = tab.reports.length;
  await act(tab);
  await tab.page.waitForTimeout(50);
  await ping(tab.page);
  // A request opened in the click's own task may still send in a later one.
  await tab.page.waitForTimeout(50);
  const found = new Set();
  for (const report of tab.reports.slice(from)) {
    if (report.scripted) found.add('scripted');
    if (report.tamper) found.add(report.tamper);
    for (const item of report.items) if (item.tamper) found.add(item.tamper);
  }
  return [...found].sort();
}

async function main() {
  const browser = await chromium.launch();
  let checks = 0;
  // `untouched` is what the last button's report claims about the page.
  async function expect(name, expected, act, untouched) {
    const tab = await open(browser);
    assert.deepEqual(await marks(tab, act), expected, name);
    if (untouched !== undefined) assert.equal(tab.reports.at(-1).button.untouched === true, untouched, name);
    assert.deepEqual(tab.errors, [], name);
    await tab.context.close();
    checks++;
  }
  try {
    // The page enabling its own controls, in the ways applications do.
    const tab0 = await open(browser);
    const ways = await tab0.page.evaluate(() => window.ways.length);
    await tab0.context.close();
    for (let way = 0; way < ways; way++) {
      await expect('page way ' + way, [], tab => tab.page.evaluate(n => { window.way = window.ways[n]; }, way)
        .then(() => ping(tab.page)).then(() => tab.page.waitForTimeout(50)), true);
    }
    await expect('javascript link', [], tab => tab.page.click('#link'));
    // The window a scripted link opens for its own code must not linger long
    // enough for an unrelated console request to borrow it.
    await expect('console request well after a scripted link stays scripted', ['scripted'], async tab => {
      await tab.page.click('#link');
      await tab.page.waitForTimeout(80);
      await tab.run("fetch('/api/x')");
    });
    // A link with no real code (bare, `#`, `void(0)`) runs nothing, so it
    // must not open that window at all.
    await expect('a link with no real code opens no window', ['scripted'], async tab => {
      await tab.page.click('#blank');
      await tab.run("fetch('/api/x')");
    });
    await expect('hover menu', [], tab => tab.page.hover('#menu'));
    await expect('nothing changed', [], async () => {});

    const id = "document.getElementById('del')";
    await expect('console property', ['script'], tab => tab.run(id + '.disabled = false'));
    await expect('console attribute', ['script'], tab => tab.run(id + ".removeAttribute('disabled')"));
    await expect('console calls a page function', ['script'], tab => tab.run('enable()'));
    await expect('console style', ['script'], tab => tab.run("document.getElementById('edit').style.display = ''"));
    await expect('console style after a page write', ['script'], tab =>
      tab.run("document.getElementById('edit').style.transform; document.getElementById('edit').style.cssText = ''"));
    // A page's own string timer must not excuse what comes after it.
    await expect('console after a string timer', ['script'], async tab => {
      const kept = tab.reports.length;
      await tab.page.evaluate(() => { window.way = window.ways[7]; });
      await ping(tab.page);
      // The page greys it again itself: what something else greys and frees
      // is as the page left it.
      await tab.page.evaluate(() => { window.way = () => document.getElementById('del').setAttribute('disabled', ''); });
      await ping(tab.page);
      await tab.page.evaluate(() => { window.way = undefined; });
      await tab.page.waitForTimeout(50);
      tab.reports.length = kept;
      await ping(tab.page);
      await tab.run(id + '.disabled = false');
    });
    await expect('console string timer', ['script'], tab =>
      tab.run(`setTimeout("document.getElementById('del').disabled = false", 0)`));
    const rule = 'document.styleSheets[0].cssRules[0]';
    await expect('console rule style', ['script'], tab => tab.run(rule + ".style.display = 'inline'"));
    await expect('console style map', ['script'], tab => tab.run(rule + ".styleMap.set('display', 'inline')"));
    await expect('console insert rule', ['script'], tab =>
      tab.run("document.styleSheets[0].insertRule('#off{display:inline}', 1)"));
    await expect('console write after a page helper', ['script'], tab =>
      tab.run("touch(); document.getElementById('edit').style.display = ''"));
    await expect('console disables a style element', ['script'], tab =>
      tab.run("document.querySelector('style').disabled = true"));
    await expect('console disables a sheet', ['script'], tab => tab.run('document.styleSheets[0].disabled = true'));
    // Marks of controls that are gone must not crowd out the next one.
    await expect('console after many forced controls', ['script'], async tab => {
      await tab.run("for (let i = 0; i < 300; i++) document.querySelector('main')" +
        ".insertAdjacentHTML('beforeend', '<button class=many disabled>n</button>')");
      await tab.run("for (const el of document.querySelectorAll('.many')) el.disabled = false");
      await tab.run("for (const el of document.querySelectorAll('.many')) el.remove()");
      await tab.run(id + '.disabled = false');
    });
    await expect('console adds a stylesheet link', ['script'], tab => tab.run(
      "document.head.insertAdjacentHTML('beforeend', '<link rel=stylesheet href=/reveal.css>')"));
    await expect('console sizes a control with no box', ['script'], tab => tab.run(
      "document.getElementById('zero').style.width = '40px'; document.getElementById('zero').style.height = '20px'"));
    await expect('console pads a control with no box', ['script'], tab =>
      tab.run("document.getElementById('zero').style.padding = '4px 9px'"));
    // A change made while the tab is in the background counts once it shows.
    await expect('elements panel while hidden', ['dom_edit'], async tab => {
      const show = state => tab.page.evaluate(value => {
        Object.defineProperty(document, 'visibilityState', {configurable:true, get:() => value});
        document.dispatchEvent(new Event('visibilitychange'));
      }, state);
      await show('hidden');
      await tab.cdp.send('DOM.removeAttribute', {nodeId:await tab.node('#del'), name:'disabled'});
      await tab.page.waitForTimeout(50);
      await show('visible');
    });
    // The number of a row, changed so that its usable button means another.
    await expect('console renames a row', ['script'], tab => tab.run("document.getElementById('r1').dataset.id = '503'"));
    await expect('elements panel renames a row', ['dom_edit'], async tab => tab.cdp.send('DOM.setAttributeValue',
      {nodeId:await tab.node('#r1'), name:'data-id', value:'503'}));
    await expect('elements panel replaces a number cell', ['dom_edit'], async tab =>
      tab.cdp.send('DOM.setOuterHTML', {nodeId:await tab.node('#c2'), outerHTML:'<td id="c2">503</td>'}));
    await expect('elements panel edits a number cell', ['dom_edit'], async tab => {
      const {node} = await tab.cdp.send('DOM.describeNode', {nodeId:await tab.node('#c2'), depth:1});
      const {nodeIds} = await tab.cdp.send('DOM.pushNodesByBackendIdsToFrontend',
        {backendNodeIds:[node.children[0].backendNodeId]});
      await tab.cdp.send('DOM.setNodeValue', {nodeId:nodeIds[0], value:'503'});
    });
    // What a control is told to do, rewritten or carried to another record.
    const set = (selector, name, value) => async tab =>
      tab.cdp.send('DOM.setAttributeValue', {nodeId:await tab.node(selector), name, value});
    await expect('console rewrites an order', ['script'], tab => tab.run("document.getElementById('op').dataset.op = 'discharge'"));
    await expect('elements panel rewrites an order', ['dom_edit'], set('#op', 'data-op', 'discharge'));
    await expect('elements panel renames an operation', ['dom_edit'], set('#op', 'title', '删除'));
    await expect('a translator rewrites words', [], set('#op', 'title', 'Print'));
    await expect('an attribute of its own', [], async tab => {
      await set('#op', 'data-extension', 'a')(tab);
      await set('#op', 'data-extension', 'b')(tab);
    });
    await expect('a class of its own', [], set('#op', 'class', 'act translated'));
    await expect('elements panel borrows a class', ['dom_edit'], set('#op', 'class', 'act discharge'));
    await expect('elements panel moves a button to another row', ['dom_edit'], async tab => {
      const {root} = await tab.cdp.send('DOM.getDocument', {depth:-1});
      const [nodeId, targetNodeId] = await Promise.all(['#op', '#other td'].map(async selector =>
        (await tab.cdp.send('DOM.querySelector', {nodeId:root.nodeId, selector})).nodeId));
      await tab.cdp.send('DOM.moveTo', {nodeId, targetNodeId});
    });
    await expect('console moves a button to another row', ['script'], tab =>
      tab.run("document.querySelector('#other td').append(document.getElementById('op'))"));
    await expect('elements panel renumbers a row with no control', ['dom_edit'], set('#bare', 'data-id', '509'));
    // What a button acts on, changed where no control of a record shows it.
    const claim = (name, expected, expression) =>
      expect(name, expected, tab => tab.run(expression), false);
    await claim('console ticks a box', [], "document.getElementById('tick').checked = true");
    await claim('console clicks a box', [], "document.getElementById('tick').click()");
    await claim('console chooses an option', [], "document.getElementById('which').value = '509'");
    await claim('console marks a row as picked', [], "document.getElementById('picked').classList.add('on')");
    await claim('console marks a row as selected', [], "document.getElementById('picked').setAttribute('aria-selected', 'true')");
    await claim('console moves the address', [], "history.pushState({}, '', '/patients/508')");
    await claim('console moves the fragment', [], "location.hash = '#/patient/508'");
    await claim('console rewrites a number with no control', ['script'],
      "document.getElementById('bare').dataset.id = '509'");
    await expect('elements panel gives a box another value', ['dom_edit'], set('#tick', 'value', '509'), false);
    await expect('elements panel picks a row', [], set('#picked', 'class', 'on'), false);
    await expect('a translator leaves the claim', [], set('#op', 'title', 'Print'), true);
    await expect('an extension attribute leaves the claim', [], set('#picked', 'data-extension', 'a'), true);
    await expect('console fetch', ['scripted'], tab => tab.run("fetch('/api/x')"));
    await expect('console await fetch', ['scripted'], tab => tab.run("await fetch('/api/x')", true));
    await expect('console click', ['scripted'], tab => tab.run("document.getElementById('ping').click()"));
    // What the console leaves behind stays the console's, however it sends.
    await expect('console listener sends from a promise', ['scripted'], tab =>
      tab.run("document.addEventListener('click', () => sendSoon(), {once:true})"));
    await expect('console listener sends from a later task', ['scripted'], tab =>
      tab.run("document.addEventListener('click', () => sendLater(), {once:true})"));
    await expect('console timer sends from a promise', ['scripted'], tab =>
      tab.run("setTimeout(() => sendSoon(), 0)"));
    await expect('console listener does not taint the page after it', [], tab =>
      tab.run("window.addEventListener('click', () => Promise.resolve().then(() => {}), true)"));
    // A content script of an extension writes from its own JavaScript world.
    await expect('isolated world', ['dom_edit'], async tab => {
      const {frameTree} = await tab.cdp.send('Page.getFrameTree');
      const {executionContextId} = await tab.cdp.send('Page.createIsolatedWorld', {frameId:frameTree.frame.id});
      await tab.cdp.send('Runtime.evaluate', {contextId:executionContextId, expression:id + '.disabled = false'});
    });
    await expect('elements panel attribute', ['dom_edit'], async tab =>
      tab.cdp.send('DOM.removeAttribute', {nodeId:await tab.node('#del'), name:'disabled'}));
    // A shared form's destination is what a later request actually reaches;
    // changing it from outside the page must taint its button, whether the
    // button is nested in the form or reaches it only through `form=`.
    await expect('elements panel changes a form action', ['dom_edit'], async tab =>
      tab.cdp.send('DOM.setAttributeValue',
        {nodeId:await tab.node('#f1'), name:'action', value:'/patient/delete.do'}));
    await expect('elements panel changes a form method', ['dom_edit'], async tab =>
      tab.cdp.send('DOM.setAttributeValue', {nodeId:await tab.node('#f1'), name:'method', value:'delete'}));
    await expect('elements panel changes the action of a form=-linked form', ['dom_edit'], async tab =>
      tab.cdp.send('DOM.setAttributeValue',
        {nodeId:await tab.node('#f2'), name:'action', value:'/patient/delete.do'}));
    await expect('console changes a form action', ['script'], tab =>
      tab.run("document.getElementById('f1').action = '/patient/delete.do'"));
    // Old pages rewrite a shared form's action from their own code before
    // submitting it (one form reused for several rows' operations).
    await expect('page changes its own form action before submitting', [], tab =>
      tab.page.evaluate(() => { window.way = () => { document.getElementById('f1').action = '/patient/view.do'; }; })
        .then(() => ping(tab.page)).then(() => tab.page.waitForTimeout(50)), true);
    await expect('elements panel html', ['dom_edit'], async tab =>
      tab.cdp.send('DOM.setOuterHTML', {nodeId:await tab.node('#del'), outerHTML:'<button id="del">del</button>'}));
    await expect('elements panel lifts a choice', ['dom_edit'], async tab =>
      tab.cdp.send('DOM.removeAttribute', {nodeId:await tab.node('#off2'), name:'disabled'}));
    // A class-only "disabled" look (EasyUI, LayUI, a home-grown admin panel).
    await expect('elements panel lifts a class-only disabled look', ['dom_edit'], async tab =>
      tab.cdp.send('DOM.removeAttribute', {nodeId:await tab.node('#grey'), name:'class'}));
    // A home-grown panel that only greys text out with a cursor style, no
    // class or attribute of its own.
    {
      const tab = await open(browser);
      const sent = tab.page.waitForResponse(origin + '/api/x');
      await tab.page.click('#cursor');
      await sent;
      assert.equal(tab.reports.at(-1).button.state, 'disabled', 'a cursor-only grey button reports disabled');
      await tab.context.close();
      checks++;
    }
    await expect('elements panel lifts a cursor-only disabled look', ['dom_edit'], async tab =>
      tab.cdp.send('DOM.removeAttribute', {nodeId:await tab.node('#cursor'), name:'style'}));
    // pointer-events is inherited: a dialog frame that turns it off and its
    // own content that turns it back on (Ant Design Vue, Bootstrap) must not
    // grey a button whose own resolved value is back to auto.
    {
      const tab = await open(browser);
      const sent = tab.page.waitForResponse(origin + '/api/x');
      await tab.page.click('#indialog');
      await sent;
      assert.equal(tab.reports.at(-1).button.state, 'enabled', 'a dialog reopening the pointer for its content stays enabled');
      await tab.context.close();
      checks++;
    }
    // A class that locks page scroll while a dialog is open names no button.
    {
      const tab = await open(browser);
      const sent = tab.page.waitForResponse(origin + '/api/x');
      await tab.page.click('#besidebody');
      await sent;
      assert.equal(tab.reports.at(-1).button.state, 'enabled', 'a scroll-lock class on the body does not grey an unrelated button');
      await tab.context.close();
      checks++;
    }
    // Bootstrap 3 greys a page-link by its li, which has no other control.
    {
      const tab = await open(browser);
      const sent = tab.page.waitForResponse(origin + '/api/x');
      await tab.page.click('#page2');
      await sent;
      assert.equal(tab.reports.at(-1).button.state, 'disabled', 'a disabled class on a link\'s sole-control li still greys it');
      await tab.context.close();
      checks++;
    }
    // aria-hidden is read-screen-only; a plainly visible button still counts.
    {
      const tab = await open(browser);
      const sent = tab.page.waitForResponse(origin + '/api/x');
      await tab.page.click('#ariahidden');
      await sent;
      assert.equal(tab.reports.at(-1).button.state, 'enabled', 'aria-hidden on a button plainly on screen does not hide it');
      await tab.context.close();
      checks++;
    }
    // A word with only its own listener, nothing a selector would find.
    {
      const tab = await open(browser);
      const sent = tab.page.waitForResponse(origin + '/api/x');
      await tab.page.click('#heardword');
      await sent;
      assert.equal(tab.reports.at(-1).button.state, 'enabled', 'a word the page itself wired up is still a control');
      await tab.context.close();
      checks++;
    }
    // Pressing a combobox or date picker's own read-only input directly.
    {
      const tab = await open(browser);
      const sent = tab.page.waitForResponse(origin + '/api/x');
      await tab.page.click('#combo');
      await sent;
      assert.equal(tab.reports.at(-1).button.state, 'enabled', 'a just-pressed combobox\'s own read-only input is not disabled');
      await tab.context.close();
      checks++;
    }
    // A menu's own numbering names no record; the item is still a control.
    {
      const tab = await open(browser);
      const sent = tab.page.waitForResponse(origin + '/api/x');
      await tab.page.click('#menuitem');
      await sent;
      const report = tab.reports.at(-1);
      assert.ok(!report.items.some(item => item.object === '9'), 'data-menu-id is not a record id');
      assert.equal(report.button?.state, 'enabled', 'the menu item itself still reports as a button');
      await tab.context.close();
      checks++;
    }
    // A toolbar shortcut has no control or record of its own to bind to.
    {
      const tab = await open(browser);
      const sent = tab.page.waitForResponse(origin + '/api/x');
      await tab.page.keyboard.press('F3');
      await tab.page.evaluate(() => sendSoon());
      await sent;
      assert.deepEqual(tab.reports.at(-1).button, {action:'unknown', state:'enabled', untouched:true},
        'an F-key shortcut reports an object-less button');
      await tab.context.close();
      checks++;
    }
    // Ctrl+S is the page's own save, no less usable than that is.
    {
      const tab = await open(browser);
      const sent = tab.page.waitForResponse(origin + '/api/x');
      await tab.page.keyboard.press('Control+s');
      await tab.page.evaluate(() => sendSoon());
      await sent;
      assert.equal(tab.reports.at(-1).button?.action, 'edit', 'Ctrl+S reports the same action as the page\'s own save');
      await tab.context.close();
      checks++;
    }
    // A console-driven cursor change now leaves the same mark a class would.
    await expect('console cursor style', ['script'], tab => tab.run("document.getElementById('cursor').style.cursor = ''"));
    // A disabled button for an action still outranks a box that shares it,
    // whatever is typed into the box.
    {
      const tab = await open(browser);
      const sent = tab.page.waitForResponse(origin + '/api/x');
      await tab.page.click('#box530');
      await tab.page.keyboard.type('2');
      await tab.page.evaluate(() => sendSoon());
      await sent;
      const item = tab.reports.at(-1).items.find(i => i.object === '530' && i.action === 'edit');
      assert.equal(item?.state, 'disabled', 'a disabled button for the action still outranks a filled-in box');
      await tab.context.close();
      checks++;
    }
    // A switch reads like a pushbutton but is a choice like a checkbox; sent
    // from the console rather than by the page, it does not outrank the
    // record's own disabled button.
    {
      const tab = await open(browser);
      const sent = tab.page.waitForResponse(origin + '/api/x');
      await tab.page.click('#switch531');
      await tab.page.evaluate(() => sendSoon());
      await sent;
      const item = tab.reports.at(-1).items.find(i => i.object === '531' && i.action === 'edit');
      assert.equal(item?.state, 'disabled', 'a switch used from the console does not outrank the record\'s own disabled button');
      await tab.context.close();
      checks++;
    }
    // A record often must be switched off before it can be edited: a real
    // press of its own enabled switch, sent by the page itself, still counts
    // even though the record's own edit button is disabled.
    {
      const tab = await open(browser);
      const sent = tab.page.waitForResponse(origin + '/api/x');
      await tab.page.click('#switch536');
      await sent;
      const item = tab.reports.at(-1).items.find(i => i.object === '536' && i.action === 'edit');
      assert.equal(item?.state, 'enabled', 'a real press of an enabled switch counts even beside a disabled edit button');
      await tab.context.close();
      checks++;
    }
    // A hidden button answers for nothing; inline editing commonly hides the
    // row's own named button and leaves only the box to ask instead.
    {
      const tab = await open(browser);
      const sent = tab.page.waitForResponse(origin + '/api/x');
      await tab.page.click('#cell532');
      await tab.page.keyboard.type('y');
      await tab.page.evaluate(() => sendSoon());
      await sent;
      const item = tab.reports.at(-1).items.find(i => i.object === '532' && i.action === 'edit');
      assert.equal(item?.state, 'enabled', 'a box still answers when the record\'s only button for the action is hidden');
      assert.equal(item?.clicked, true, 'typing into the box counts as using it');
      await tab.context.close();
      checks++;
    }
    // A hidden button only gives way to a box someone actually used; an
    // untouched field beside it is not evidence on its own. open()'s own
    // warm-up ping is the first report, before anything touches the row.
    {
      const tab = await open(browser);
      const item = tab.reports[0].items.find(i => i.object === '532' && i.action === 'edit');
      assert.equal(item?.state, 'hidden', 'a box nobody touched does not stand in for a hidden button');
      await tab.context.close();
      checks++;
    }
    // A click on nothing, right after leaving a filled-in box, is the person
    // clicking elsewhere on the page, not giving up the box's own evidence.
    {
      const tab = await open(browser);
      const sent = tab.page.waitForResponse(origin + '/api/x');
      await tab.page.click('#box530');
      await tab.page.keyboard.type('3');
      // A point just inside the page, outside any element: body's own
      // margin lands on <html>, not on the page's very first button.
      await tab.page.mouse.click(2, 2);
      await tab.page.evaluate(() => sendSoon());
      await sent;
      const item = tab.reports.at(-1).items.find(i => i.object === '530' && i.action === 'edit');
      assert.equal(item?.clicked, true, 'a blank click right after leaving a box does not erase its evidence');
      await tab.context.close();
      checks++;
    }
    // Ctrl+Enter in a dialog must still answer for the control that opened
    // it, not look like an object-less toolbar shortcut.
    {
      const tab = await open(browser);
      const sent = tab.page.waitForResponse(origin + '/api/x');
      await tab.page.click('#open533');
      await tab.page.keyboard.type('ok');
      await tab.page.keyboard.press('Control+Enter');
      await tab.page.evaluate(() => sendSoon());
      await sent;
      const item = tab.reports.at(-1).items.find(i => i.object === '533' && i.action === 'approve');
      assert.equal(item?.clicked, true, 'Ctrl+Enter in a dialog still answers for the control that opened it');
      await tab.context.close();
      checks++;
    }
    // AltGr often reports as Ctrl and Alt together while a person is only
    // typing a character in the dialog, not pressing a shortcut.
    {
      const tab = await open(browser);
      const sent = tab.page.waitForResponse(origin + '/api/x');
      await tab.page.click('#open533');
      await tab.page.keyboard.down('Control');
      await tab.page.keyboard.down('Alt');
      await tab.page.keyboard.press('q');
      await tab.page.keyboard.up('Alt');
      await tab.page.keyboard.up('Control');
      await tab.page.click('#confirm533');
      await sent;
      const item = tab.reports.at(-1).items.find(i => i.object === '533' && i.action === 'approve');
      assert.equal(item?.clicked, true, 'typing a character with AltGr in a dialog is not mistaken for a shortcut');
      await tab.context.close();
      checks++;
    }
    // The box of a record answers no better than the record's own grey button,
    // and says so when something outside the page got that button out of the way.
    const report = async (name, act, box, pick, expected) => {
      const tab = await open(browser);
      await act(tab);
      await tab.page.waitForTimeout(50);
      const sent = tab.page.waitForResponse(origin + '/api/x');
      await tab.page.click(box);
      await tab.page.keyboard.type('3');
      await sent;
      const found = pick(tab.reports.at(-1));
      assert.deepEqual(found && [found.state, found.tamper || 'none'], expected, name);
      assert.deepEqual(tab.errors, [], name);
      await tab.context.close();
      checks++;
    };
    const item = (object, action = 'edit') => sent =>
      sent.items.find(i => i.object === object && i.action === action);
    const nothing = async () => {};
    const button = sent => sent.button;
    const made = act => async tab => {
      await tab.page.click('#mk');
      await act(tab);
    };
    const console_ = expression => tab => tab.run(expression);
    const panel = (selector, method, extra) => async tab =>
      tab.cdp.send(method, {nodeId:await tab.node(selector), ...extra});
    const words = async tab => {
      const {node} = await tab.cdp.send('DOM.describeNode', {nodeId:await tab.node('#edit542'), depth:1});
      const {nodeIds} = await tab.cdp.send('DOM.pushNodesByBackendIdsToFrontend',
        {backendNodeIds:[node.children[0].backendNodeId]});
      await tab.cdp.send('DOM.setNodeValue', {nodeId:nodeIds[0], value:'x'});
    };
    await report('a greyed link outranks the box beside it', nothing, '#box540', item('540'), ['disabled', 'none']);
    await report('a greyed button outranks the box beside it', nothing, '#box542', item('542'), ['disabled', 'none']);
    for (const [name, act, cause] of [
      ['elements panel hides a grey button', panel('#edit542', 'DOM.setAttributeValue',
        {name:'style', value:'display:none'}), 'dom_edit'],
      ['elements panel deletes a grey button', panel('#edit542', 'DOM.removeNode'), 'dom_edit'],
      ['elements panel hides the cell of a grey button',
        panel('[data-id="542"] td+td', 'DOM.setAttributeValue', {name:'hidden', value:''}), 'dom_edit'],
      ['console deletes a grey button', console_("document.getElementById('edit542').remove()"), 'script'],
      ['console moves a grey button away', console_(
        "document.getElementById('spare543').append(document.getElementById('edit542'))"), 'script'],
      ['console hides a grey button with a rule of its own', console_(
        "document.getElementById('edit542').className = 'x';" +
        "document.head.insertAdjacentHTML('beforeend', '<style>.x{display:none}</style>')"), 'script'],
    ]) await report(name, act, '#box542', item('542'), ['enabled', cause]);
    await report('the page hiding its own grey button leaves the box to speak',
      tab => tab.page.click('#hide542'), '#box542', item('542'), ['enabled', 'none']);
    await report('the page removing its own grey button leaves the box to speak',
      tab => tab.page.click('#remove542'), '#box542', item('542'), ['enabled', 'none']);
    // Chrome's "edit as HTML" patches the button where it stands.
    await report('elements panel editing a grey button as HTML changes nothing', panel('#edit542',
      'DOM.setOuterHTML', {outerHTML:'<button id=edit542 disabled>x</button>'}), '#box542', item('542'),
      ['disabled', 'none']);
    // A grey button reworded where it stands is still that button: a
    // translator must not cost a person anything.
    await report('elements panel rewording a grey button changes nothing', words, '#box542', item('542'),
      ['disabled', 'none']);
    await report('a translator rewriting the whole page changes nothing', console_(
      "for (const el of document.querySelectorAll('button, td')) for (const child of [...el.childNodes]) " +
      "if (child.nodeType === 3) { const font = document.createElement('font'); font.textContent = 'zz'; " +
      "child.replaceWith(font); }"), '#box542', item('542'), ['disabled', 'none']);
    await report('the page drawing its row again leaves no mark', tab => tab.page.click('#redraw542'),
      '#box542', item('542'), ['disabled', 'none']);
    await report('the page replacing a whole row leaves no mark', tab => tab.page.click('#refresh542'),
      '#box542', item('542'), ['enabled', 'none']);
    // A grey toolbar button taken away, answered for by a shortcut.
    await report('a shortcut says so when the grey toolbar button is hidden',
      made(panel('#save0', 'DOM.setAttributeValue', {name:'style', value:'display:none'})), '#free', button,
      ['enabled', 'dom_edit']);
    {
      const tab = await open(browser);
      await tab.page.click('#mk');
      await tab.cdp.send('DOM.removeNode', {nodeId:await tab.node('#save0')});
      const sent = tab.page.waitForResponse(origin + '/api/x');
      await tab.page.locator('#bar').click({position:{x:1, y:1}});
      await tab.page.keyboard.press('Control+s');
      await tab.page.evaluate(() => sendSoon());
      await sent;
      const found = button(tab.reports.at(-1));
      assert.deepEqual([found?.action, found?.state, found?.tamper, found?.untouched],
        ['edit', 'enabled', 'dom_edit', undefined], 'Ctrl+S after a grey save button was deleted');
      await tab.context.close();
      checks++;
    }
    // A handler added from outside turns a plain word into a control.
    for (const [name, act, cause] of [
      ['elements panel adds a handler to a word', panel('#word541', 'DOM.setAttributeValue',
        {name:'onclick', value:'edit541()'}), 'dom_edit'],
      ['console adds a handler to a word', console_(
        "document.getElementById('word541').setAttribute('onclick', 'edit541()')"), 'script'],
    ]) {
      const tab = await open(browser);
      await act(tab);
      const sent = tab.page.waitForResponse(origin + '/api/x');
      await tab.page.click('#word541');
      await sent;
      const found = item('541')(tab.reports.at(-1));
      assert.deepEqual([found?.clicked, found?.tamper], [true, cause], name);
      await tab.context.close();
      checks++;
    }
    await report('a grey toolbar button outranks a free box', made(nothing), '#free', button, ['disabled', 'none']);
    await report('a free box says so when the grey toolbar button is deleted',
      made(panel('#save0', 'DOM.removeNode')), '#free', button, ['enabled', 'dom_edit']);
    await report('a grey button is heard past a table of cells with onclick', made(nothing), '#n655',
      item('655'), ['disabled', 'none']);
    await report('a grey button is heard past the scan limit', made(nothing), '#n790', item('790'),
      ['disabled', 'none']);
    await report('a grey button is heard after many clicks that sent nothing', made(async tab => {
      for (let i = 0; i < 12; i++) await tab.page.click('#tab');
      await tab.page.click('#lock');
    }), '#n601', item('601'), ['disabled', 'none']);
    await expect('a button after many onclick cells is still measured', ['script'], async tab => {
      await tab.page.click('#mkcells');
      await tab.run("document.getElementById('late').style.display = ''");
    });
    // Whether a button is out of sight is for the page to say.
    const bed = act => async tab => {
      await tab.page.click('#mk2');
      await act(tab);
    };
    const inspector = css => async tab => {
      await tab.cdp.send('DOM.enable');
      await tab.cdp.send('CSS.enable');
      const {frameTree} = await tab.cdp.send('Page.getFrameTree');
      const {styleSheetId} = await tab.cdp.send('CSS.createStyleSheet', {frameId:frameTree.frame.id});
      await tab.cdp.send('CSS.setStyleSheetText', {styleSheetId, text:css});
    };
    const adopted = css => console_('{ const sheet = new CSSStyleSheet(); sheet.replaceSync(' +
      JSON.stringify(css) + '); document.adoptedStyleSheets = [sheet]; }');
    for (const [how, rule] of [['display', 'display:none'], ['visibility', 'visibility:hidden'],
      ['opacity', 'opacity:0'], ['size', 'width:0;height:0;padding:0;border:0;overflow:hidden']]) {
      for (const [at, put] of [inspector, adopted].entries()) {
        await report('a grey button out of sight without the page saying so still says no: ' + how + ' ' + at,
          bed(put('#e550{' + rule + '}')), '#box550', item('550'), ['disabled', 'none']);
      }
    }
    for (const id of ['put', 'fade', 'fold', 'slim']) {
      await report('the page\'s own rule hides its grey button: ' + id, bed(tab => tab.page.click('#' + id)),
        '#box550', item('550'), ['enabled', 'none']);
    }
    await report('a grey save in a closed panel does not answer for a box outside it', bed(nothing), '#free2',
      button, ['enabled', 'none']);
    await expect('opening a panel and using it leaves no mark', [], bed(async tab => {
      await tab.page.click('#sum');
      await tab.page.click('#look');
    }));
    // Only the page's own sheets speak for the page.
    const add = html => console_('document.head.insertAdjacentHTML("beforeend", ' + JSON.stringify(html) + ')');
    const edit = (selector, text) => async tab => {
      const {node} = await tab.cdp.send('DOM.describeNode', {nodeId:await tab.node(selector), depth:1});
      const {nodeIds} = await tab.cdp.send('DOM.pushNodesByBackendIdsToFrontend',
        {backendNodeIds:[node.children[0].backendNodeId]});
      await tab.cdp.send('DOM.setNodeValue', {nodeId:nodeIds[0], value:text});
    };
    const then = (...acts) => async tab => {
      for (const act of acts) {
        await act(tab);
        await tab.page.waitForTimeout(100);
      }
    };
    const redraw = tab => tab.page.click('#renew542');
    for (const [at, [put, cause]] of [[add('<style>#edit542{display:none}</style>'), 'script'],
      [edit('style', '#edit542{display:none}'), 'dom_edit']].entries()) {
      await report('a sheet not of the page moves a grey button and says so ' + at, put, '#box542', item('542'),
        ['enabled', cause]);
      await report('and does not move the button drawn again ' + at, then(put, redraw), '#box542',
        item('542'), ['disabled', 'none']);
    }
    await report('the page writing its sheet again speaks for itself', bed(tab => tab.page.click('#restyle')),
      '#box550', item('550'), ['enabled', 'none']);
    await report('and so does a sheet it takes back', bed(then(edit('#written', '.other{}'),
      tab => tab.page.click('#restyle'))), '#box550', item('550'), ['enabled', 'none']);
    await report('a sheet swapped for one with as many rules is read again',
      bed(then(tab => tab.page.click('#put'), tab => tab.page.click('#swap'))), '#box550', item('550'),
      ['enabled', 'none']);
    await report('a sheet from elsewhere does not unsettle what the page hides',
      bed(then(add('<style>.zz{color:red}</style>'), tab => tab.page.click('#put'))), '#box550', item('550'),
      ['enabled', 'none']);
    await report('an unreadable sheet not of the page changes nothing',
      bed(then(add('<link rel=stylesheet href="http://cdn.test/x.css">'), inspector('#e550{display:none}'))),
      '#box550', item('550'), ['disabled', 'none']);
    // What reaches the server on a press or a click, and what it says.
    const sends = async (name, act, then, pick, expected) => {
      const tab = await open(browser);
      await bed(act)(tab);
      await tab.page.waitForTimeout(50);
      const from = tab.reports.length;
      const sent = tab.page.waitForResponse(origin + '/api/x');
      await then(tab);
      await sent;
      assert.deepEqual(pick(tab.reports.slice(from).at(-1)), expected, name);
      assert.deepEqual(tab.errors, [], name);
      await tab.context.close();
      checks++;
    };
    const clicked = sent => sent.items.filter(i => i.clicked).map(i => i.object + ':' + i.state);
    const marked = id => sent => {
      const found = item(id)(sent);
      return found && [found.state, found.tamper || 'none'];
    };
    const click = selector => tab => tab.page.click(selector);
    const down = selector => async tab => {
      await tab.page.locator(selector).hover();
      await tab.page.mouse.down();
    };
    const later = tab => tab.page.evaluate(() => sendSoon());
    for (const [at, act] of [
      panel('#e551', 'DOM.setAttributeValue', {name:'style', value:'display:none'}),
      console_("document.getElementById('e551').remove()"),
    ].entries()) {
      await sends('a usable button carries no mark for the grey one beside it ' + at, act,
        click('#r551'), marked('551'), ['enabled', 'none']);
    }
    await sends('a button the page hides stays hidden',
      adopted('#open552{display:inline !important}'), click('#open552'), clicked, ['552:hidden']);
    await sends('and so does its dialog', async tab => {
      await adopted('#open552{display:inline !important}')(tab);
      await tab.page.click('#open552');
      await tab.page.waitForTimeout(50);
    }, click('#ok552'), clicked, ['552:hidden']);
    await sends('a press is a click', nothing, down('#p553'), clicked, ['553:enabled']);
    await sends('the second row pressed is the second row', async tab => {
      await tab.page.click('#p553');
      await tab.page.waitForTimeout(50);
    }, down('#p554'), clicked, ['554:enabled']);
    await sends('a long press still counts when let go', async tab => {
      await down('#c555')(tab);
      await tab.page.waitForTimeout(2300);
    }, tab => tab.page.mouse.up(), clicked, ['555:enabled']);
    await sends('a press on a disabled button is none', async tab => {
      await down('#off556')(tab);
      await tab.page.mouse.up();
    }, later, clicked, []);
    await sends('a finger that scrolls presses nothing', async tab => {
      await tab.page.locator('#c555').scrollIntoViewIfNeeded();
      const box = await tab.page.locator('#c555').boundingBox();
      const before = await tab.page.evaluate(() => scrollY);
      await tab.cdp.send('Emulation.setTouchEmulationEnabled', {enabled:true});
      const at = lift => [{x:box.x + box.width / 2, y:box.y + box.height / 2 - lift}];
      await tab.cdp.send('Input.dispatchTouchEvent', {type:'touchStart', touchPoints:at(0)});
      for (let i = 1; i < 10; i++) {
        await tab.cdp.send('Input.dispatchTouchEvent', {type:'touchMove', touchPoints:at(i * 20)});
      }
      await tab.cdp.send('Input.dispatchTouchEvent', {type:'touchEnd', touchPoints:[]});
      await tab.page.waitForTimeout(200);
      assert.ok(await tab.page.evaluate(() => scrollY) > before, 'the page scrolled');
    }, later, clicked, []);
    await sends('a made-up press does not count and does not undo a real one', down('#c555'),
      console_("document.getElementById('p554').dispatchEvent(new PointerEvent('pointerdown', {bubbles:true}))"),
      clicked, ['555:enabled']);
    await sends('a confirmation that acts on the press answers for its opener', async tab => {
      await tab.page.click('#open559');
    }, down('#down559'), clicked, ['559:enabled']);
    await sends('the cell a press leaves speaks for what it saves', async tab => {
      await tab.page.click('#cell557');
      await tab.page.keyboard.type('2');
    }, down('#c555'), clicked, ['557:enabled']);
    await sends('what covers a control on its press does not lose it', nothing, async tab => {
      await tab.page.click('#m558');
      await later(tab);
    }, clicked, ['558:enabled']);
    await sends('a click on nothing does not bring back an older box', async tab => {
      await tab.page.click('#box550');
      await tab.page.keyboard.type('2');
      await tab.page.mouse.click(600, 5);
      await tab.page.waitForTimeout(200);
      await tab.page.mouse.click(600, 5);
      await tab.page.waitForTimeout(200);
    }, later, clicked, []);
    // What the page's rules say, worked out as the browser works it out.
    const ruled = act => async tab => {
      await tab.page.click('#mk3');
      await act(tab);
    };
    const paper = tab => tab.page.emulateMedia({media:'print'});
    await report('the page\'s rules are read as they are for the screen', ruled(paper), '#box560',
      item('560'), ['disabled', 'none']);
    await report('a conditional rule of the page counts only while it applies',
      ruled(inspector('#e561{display:none}')), '#box561', item('561'), ['disabled', 'none']);
    await report('and counts while it applies', ruled(tab => tab.page.setViewportSize({width:500, height:700})),
      '#box561', item('561'), ['enabled', 'none']);
    // What is said of each row's button while the pointer is nowhere near it.
    {
      const tab = await open(browser);
      await ruled(nothing)(tab);
      await tab.page.waitForTimeout(100);
      await ping(tab.page);
      for (const [name, id, state] of [
        ['hidden by a class of the page', '562', 'hidden'], ['shown again by a later rule', '563', 'enabled'],
        ['shown again by an !important rule', '564', 'enabled'], ['shown again by a heavier rule', '565', 'enabled'],
        ['shown by a rule outside the layers', '566', 'enabled'], ['only waiting for the pointer', '567', 'enabled'],
        ['grey and waiting for the pointer', '568', 'hidden'], ['hidden outright by its own style', '569', 'hidden'],
      ]) {
        assert.equal(item(id)(tab.reports.at(-1))?.state, state, name);
      }
      assert.deepEqual(tab.errors, [], 'rules of the page');
      await tab.context.close();
      checks++;
    }
    await sends('a button hidden by a class of the page is reported so',
      ruled(inspector('#e562{display:inline !important}')), click('#e562'), clicked, ['562:hidden']);
    // What a person types into an editor of the page is theirs. A place that
    // something else made editable is no editor.
    const write = async tab => {
      await tab.page.click('#ed570');
      await tab.page.keyboard.type('abc');
      await tab.page.keyboard.insertText('<a href=/x>x</a>');
      await tab.run("document.getElementById('ed570').setAttribute('data-gramm', 'false')");
      await tab.page.keyboard.type('d');
    };
    await expect('an editor of the page is typed in', [], ruled(write));
    const edits = (id, make) => async tab => {
      if (make) await tab.run(make);
      await tab.page.click('#cell' + id);
      await tab.page.keyboard.type('2');
    };
    await sends('a cell the page makes editable is a box of its row', nothing, async tab => {
      await tab.page.click('#mk3');
      await edits('572')(tab);
      await tab.page.keyboard.press('Tab');
    }, clicked, ['572:enabled']);
    await sends('a cell something else makes editable is not', nothing, async tab => {
      await tab.page.click('#mk3');
      await edits('571', "document.getElementById('cell571').closest('tr').contentEditable = 'true'")(tab);
      await tab.page.keyboard.press('Tab');
      await later(tab);
    }, clicked, []);
    // What is changed in a page that something else made editable is a change
    // of the page, not the editing of a text.
    const erase = (on, off) => bed(async tab => {
      await on(tab);
      await tab.run("{ const range = document.createRange(); range.selectNode(document.getElementById('e550'));" +
        ' getSelection().removeAllRanges(); getSelection().addRange(range); }');
      await tab.page.keyboard.press('Delete');
      await off(tab);
      assert.equal(await tab.page.locator('#e550').count(), 0, 'the button is gone');
    });
    const cell = value => console_("document.getElementById('box550').closest('tr').cells[1].contentEditable = '" +
      value + "'");
    for (const [at, [on, off]] of [
      [console_("document.designMode = 'on'"), console_("document.designMode = 'off'")],
      [console_("document.body.contentEditable = 'true'"),
        console_("document.body.contentEditable = 'false'")],
      [async tab => { await cell('true')(tab); await tab.page.focus('[contenteditable=true]'); },
        cell('false')],
    ].entries()) {
      await report('a grey button taken out of the page by hand is marked ' + at, erase(on, off), '#box550',
        item('550'), ['enabled', 'dom_edit']);
    }
    // A signature is no reason to leave a request unreported; a credential in
    // the address, or a header of a pre-signed upload, still is.
    {
      const tab = await open(browser);
      for (const [url, headers, reported] of [
        ['/api/x', {'X-Sign':'a'}, true], ['/api/x', {signature:'a', digest:'b'}, true],
        ['/api/x?sign=a', {}, true], ['/api/x?signature=a', {}, true],
        ['/api/x?credential=a', {}, false], ['/api/x', {'x-amz-date':'a'}, false],
      ]) {
        for (const send of ['signed', 'signedXhr']) {
          const from = tab.reports.length;
          await tab.page.evaluate(([name, to, with_]) => window[name](to, with_), [send, url, headers]);
          assert.equal(tab.reports.length - from, reported ? 1 : 0, send + ' ' + url + ' ' + Object.keys(headers));
          checks++;
        }
      }
      await tab.context.close();
    }
    // A click borrowed from a frame ends by that frame's clock: a document
    // opened later counts from a later start.
    {
      const tab = await open(browser);
      await tab.page.waitForTimeout(3000);
      await tab.page.evaluate(() => {
        const frame = document.createElement('iframe');
        frame.id = 'child';
        frame.src = '/frame';
        document.body.append(frame);
      });
      const inner = tab.page.frameLocator('#child').locator('#inner');
      await inner.click();
      await tab.page.evaluate(() => sendSoon());
      await tab.page.waitForTimeout(100);
      assert.equal(tab.reports.at(-1).button?.action, 'approve', 'the click of a frame is borrowed');
      await tab.page.waitForTimeout(2500);
      await tab.page.evaluate(() => sendSoon());
      await tab.page.waitForTimeout(100);
      assert.equal(tab.reports.at(-1).button, undefined, 'a borrowed click expires as it would at home');
      await tab.context.close();
      checks++;
    }
    // The first style element of the document holds the .off rule.
    await expect('elements panel removes a style', ['dom_edit'], async tab =>
      tab.cdp.send('DOM.removeNode', {nodeId:await tab.node('style')}));
    await expect('elements panel replaces a style', ['dom_edit'], async tab =>
      tab.cdp.send('DOM.setOuterHTML', {nodeId:await tab.node('style'), outerHTML:'<style></style>'}));
    await expect('elements panel edits style text', ['dom_edit'], async tab => {
      const {node} = await tab.cdp.send('DOM.describeNode', {nodeId:await tab.node('style'), depth:1});
      const {nodeIds} = await tab.cdp.send('DOM.pushNodesByBackendIdsToFrontend',
        {backendNodeIds:[node.children[0].backendNodeId]});
      await tab.cdp.send('DOM.setNodeValue', {nodeId:nodeIds[0], value:''});
    });
    await expect('elements panel lifts aria-readonly', ['dom_edit'], async tab =>
      tab.cdp.send('DOM.removeAttribute', {nodeId:await tab.node('#note'), name:'aria-readonly'}));
    await expect('elements panel lifts aria-busy', ['dom_edit'], async tab =>
      tab.cdp.send('DOM.removeAttribute', {nodeId:await tab.node('#busy'), name:'aria-busy'}));
    await expect('styles panel rule', ['dom_edit'], async tab => {
      const sheets = [];
      tab.cdp.on('CSS.styleSheetAdded', event => sheets.push(event.header));
      await tab.cdp.send('DOM.enable');
      await tab.cdp.send('CSS.enable');
      await tab.page.waitForTimeout(100);
      const sheet = sheets.find(header => header.startLine > 0);
      const {text} = await tab.cdp.send('CSS.getStyleSheetText', {styleSheetId:sheet.styleSheetId});
      await tab.cdp.send('CSS.setStyleSheetText',
        {styleSheetId:sheet.styleSheetId, text:text.replace('.off{display:none}', '.off{}')});
    });
  } finally {
    await browser.close();
  }
  console.log(JSON.stringify({canaryChecks:checks}));
}
main().catch(error => { console.error(error); process.exitCode = 1; });
