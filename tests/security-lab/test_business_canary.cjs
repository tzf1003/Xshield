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
</head><body><button id=inner>审批</button>
<button id=once onclick="setTimeout(() => { this.disabled = true; }, 50)">删除</button></body></html>`;

// A list page with a toolbar, for what the rows that a button works on have
// greyed, and for what only the page itself may free. `#a,b` picks variants.
const listApp = `addEventListener('DOMContentLoaded', () => {
  // As a client library sends: from a promise, with no caller left on the stack.
  window.sendSoon = () => Promise.resolve().then(() => {}).then(() => fetch('/api/x'));
  const main = document.querySelector('main'), options = new Set(location.hash.slice(1).split(','));
  const has = name => options.has(name), el = id => document.getElementById(id);
  const may = id => id % 100 !== 5 && id % 100 !== 6;
  const count = has('long') ? 300 : has('forty') ? 40 : 6;
  const ids = has('forty') ? Array.from({length:40}, (_, i) => 101 + i) : Array.from({length:count}, (_, i) => 101 + i);
  const grey = id => has('long') ? id === 350 || (has('top') && id === 101) : has('forty') ? id === 140 : !may(id);
  const note = has('lib') ? ' data-row-key="name' : '';
  const cell = id => {
    const off = grey(id) ? has('soft') ? '' : ' disabled' : '', soft = grey(id) && has('soft') ? ' no' : '';
    if (has('pair')) return '<button class=e' + off + '>编辑</button><button class=d>删除</button><button class=s' +
      (id === 106 ? ' disabled' : '') + '>停用</button>';
    if (has('inline')) return '<button class=e' + off + '>编辑</button><input class=cell' + (has('filling') ? '' : ' style="display:none"') +
      '><button class=ok' + (has('filling') ? '' : ' style="display:none"') + '>确定</button>';
    return '<input class=box value=1><button class="e' + soft + '"' + off + '>' + (has('spaced') ? '编 辑' : '编辑') + '</button>' +
      '<span class="act' + (grey(id) && has('no') ? ' no' : '') + (grey(id) && has('stop') ? ' stop' : '') +
      (grey(id) && has('gone') ? ' gone' : '') + '">改</span>' + (has('show') ? '<span class="act fade">看</span>' : '');
  };
  const number = id => has('nameless') ? '' : ' data-id="' + id + '"';
  const line = id => '<tr class="r' + id + '"' + (has('key') ? ' data-row-key="' + (id === 105 ? 'zhangsan' : 'f3a9c1d2e4b5a6978877665544332211') + '"' : number(id)) +
    '><td><input type=checkbox class=ck></td><td>' + (has('seq') || has('hashed') || has('counted') ? ids.indexOf(id) + 1 : has('nameless') ? 'n' + (id % 7) : id) + '</td><td>' + cell(id) + '</td></tr>';
  const table = (rows, head = '<thead><tr><th></th><th>' + (has('seq') ? '序号' : has('hashed') ? '#' : '编号') + '</th><th>操作</th></tr></thead>') =>
    '<table>' + head + '<tbody>' + rows.map(line).join('') + '</tbody></table>';
  const bar = (id = '') => '<div class=bar><button id=tedit' + id + '>编辑</button><button id=tdel' + id +
    '>批量删除</button><button id=tstop' + id + '>停用</button><button id=tsave' + id + '>保存</button></div>';
  let list;
  if (has('twin')) {
    list = '<div style="display:flex"><table><thead><tr><th></th><th>编号</th></tr></thead><tbody>' +
      ids.map(id => '<tr class="r' + id + '" data-id="' + id + '" style="height:30px"><td><input type=checkbox class=ck></td><td>' + id + '</td></tr>').join('') +
      '</tbody></table><table><thead><tr><th>操作</th></tr></thead><tbody>' +
      ids.map(id => '<tr data-id="' + id + '" style="height:30px"><td><button class=e' + (grey(id) ? ' disabled' : '') + '>编辑</button></td></tr>').join('') +
      '</tbody></table></div>';
  } else list = table(ids);
  // Two lists of a kind: each in a section of its own, with its own toolbar.
  const second = has('two') ? '</section><section>' + bar('2') + '<div id=orders>' +
    table(has('equal') ? ids.map(id => id + 102) : [201, 202]) + '</div></section>' : '';
  main.innerHTML = (second && '<section>') + bar() + '<button id=again>again</button><button id=own>own</button><button id=aside>-</button>' +
    '<div id=wrap><div id=list class=list>' + list + '</div></div>' + second +
    '<div id=dlg role=dialog style="display:none"><button id=other>校验</button><button id=save>保存</button><button id=cancel>取消</button></div>' +
    '<ul id=menu role=menu><li id=panel>其他面板</li></ul><div id=page2 style="display:none"><button id=save2>保存</button></div>';
  if (has('headed')) {
    const cell = main.querySelector('thead').insertRow(0).appendChild(document.createElement('th'));
    cell.colSpan = 3;
    cell.append(main.querySelector('.bar'));
  }
  if (has('layout')) {
    const grid = document.createElement('table'), bar = main.querySelector('.bar');
    bar.before(grid);
    grid.insertRow().insertCell().append(bar);
    grid.insertRow().insertCell().append(el('wrap'));
  }
  const body = () => el('list').querySelector('tbody');
  for (const button of main.querySelectorAll('.bar button')) button.onclick = () => {
    if (button.id === 'tedit' && has('dialog')) el('dlg').style.display = 'block';
    if (button.id === 'tedit' && has('push')) { history.pushState({}, '', '/w/edit'); el('list').remove(); el('dlg').style.display = 'block'; }
    sendSoon();
  };
  el('save').onclick = el('save2').onclick = el('other').onclick = () => sendSoon();
  el('cancel').onclick = () => { el('dlg').style.display = 'none'; };
  addEventListener('keydown', event => { if (event.key === 'Escape') el('dlg').style.display = 'none'; });
  el('panel').onclick = () => { el('page2').style.display = 'block'; };
  const wire = () => {
    for (const button of main.querySelectorAll('tbody button.e')) button.onclick = () => {
      const row = button.closest('tr');
      if (has('inline')) {
        button.style.display = 'none';
        row.querySelector('.cell').style.display = row.querySelector('.ok').style.display = '';
      } else if (has('dialog')) el('dlg').style.display = 'block';
      sendSoon();
    };
    for (const button of main.querySelectorAll('tbody button:not(.e)')) button.onclick = () => sendSoon();
    for (const act of main.querySelectorAll('.act')) act.addEventListener('click', () => sendSoon());
    // A button that locks itself once its own request has left.
    // No second button on the page that would answer for the toolbar's verb.
    if (has('locks')) for (const other of main.querySelectorAll('#tstop, #tsave, #dlg, #page2')) other.remove();
    if (has('locks')) for (const button of main.querySelectorAll('tbody button.e, #tedit')) {
      button.addEventListener('click', () => setTimeout(() => { button.disabled = true; }, 0));
    }
    for (const box of main.querySelectorAll('.box')) box.addEventListener('input', () => { if (!has('saving')) sendSoon(); });
  };
  const draw = window.draw = () => { body().innerHTML = ids.map(line).join(''); wire(); };
  wire();
  // The toolbar's own 编辑, greyed by the page while a protected row is ticked.
  const picked = () => [...main.querySelectorAll('.ck:checked')].every(box => may(Number(box.closest('tr').dataset.id)));
  const say = {off: ok => el('tedit').disabled = !ok, cls: ok => el('tedit').classList.toggle('is-disabled', !ok),
    css: ok => el('tedit').style.display = ok ? '' : 'none', hid: ok => el('tedit').hidden = !ok};
  const how = Object.keys(say).find(has);
  if (how) body().addEventListener('click', event => {
    if (event.target.matches('.ck')) { if (has('first')) { document.title = 'p'; main.tabIndex = -1; } say[how](picked()); }
  });
  if (has('select')) body().addEventListener('click', event => event.target.closest('tr').classList.add('selected'));
  if (has('locked')) el('list').classList.add('locked');
  if (has('read')) document.body.classList.add('read');
  if (has('wrapped')) el('wrap').className = 'shut';
  const aside = () => {
    if (has('unlock')) el('list').classList.toggle('locked');
    if (has('append')) { el('wrap').append(el('list')); body().append(body().firstElementChild); }
    if (has('before')) body().insertBefore(body().lastElementChild, body().firstElementChild);
    if (has('adopt')) el('wrap').append(document.adoptNode(el('list')));
    if (has('fragment')) { const part = document.createDocumentFragment(); part.append(...body().children); body().append(part); }
    if (has('detached')) { const box = document.createElement('div'); box.append(el('list')); box.className = 'new'; el('wrap').append(box); }
    if (has('head')) main.querySelector('table').deleteTHead();
    if (has('outer')) el('aside').outerText = '-';
    if (has('tab')) { const table = window.kept ||= main.querySelector('table'); if (table.isConnected) table.remove(); else el('list').append(table); }
    if (has('rebuild')) {
      const table = main.querySelector('table'), box = document.createElement('div');
      table.remove(); table.style.width = '90%'; table.className = 'grid'; box.append(table); el('list').append(box);
    }
    if (has('toggle')) el('list').classList.toggle('editing');
  };
  el('own').onclick = aside;
  if (has('rebuild') && has('early')) aside();
  el('again').onclick = draw;
  // The page's own motion, drawing a button in.
  if (has('show')) {
    for (const act of main.querySelectorAll('.fade')) {
      const motion = act.animate([{opacity:0}, {opacity:1}], {duration:50, fill:'forwards'});
      motion.finished.then(() => { motion.commitStyles(); motion.cancel(); });
    }
    for (const button of main.querySelectorAll('tbody button.e')) {
      button.style.opacity = '0';
      button.style.transition = 'opacity 50ms';
    }
    requestAnimationFrame(() => requestAnimationFrame(() => {
      for (const button of main.querySelectorAll('tbody button.e')) button.style.opacity = '1';
    }));
  }
  if (has('overlay')) el('own').onclick = () => { el('wrap').inert = true; };
  if (has('veil')) el('own').onclick = () => { el('wrap').style.pointerEvents = 'none'; };
  if (has('form')) el('own').onclick = () => { el('list').style.display = 'none'; };
  if (has('menus')) {
    for (const button of main.querySelectorAll('tbody button.e')) {
      const menu = document.createElement(has('folded') ? 'details' : 'div');
      menu.className = 'dropdown';
      if (has('folded')) menu.innerHTML = '<summary>更多</summary>';
      else menu.style.visibility = has('faded') ? 'visible' : 'hidden';
      if (has('faded')) menu.style.opacity = '0';
      button.before(menu);
      menu.append(button);
      if (!has('folded') && !has('shut')) {
        const more = document.createElement('button');
        more.textContent = '更多';
        menu.before(more);
      }
    }
  }
  // A form that saves what was typed a while later: shortly after a 9, or when
  // a 0 makes it take the tab for one that has gone out of sight.
  if (has('saving')) {
    main.insertAdjacentHTML('afterbegin', '<input id=auto>');
    let waiting;
    const save = () => { clearTimeout(waiting); waiting = 0; sendSoon(); };
    const leave = () => {
      el('own').textContent = 'saving';
      Object.defineProperty(document, 'visibilityState', {configurable:true, get:() => 'hidden'});
      document.dispatchEvent(new Event('visibilitychange'));
    };
    document.addEventListener('input', () => { clearTimeout(waiting); waiting = setTimeout(save, 60000); });
    document.addEventListener('keydown', event => {
      if (event.key === '9') setTimeout(save, 400);
      if (event.key === '0') setTimeout(leave, 100);
    });
    document.addEventListener('visibilitychange', () => { if (waiting) save(); });
  }
  if (has('alone')) for (const part of [main.querySelector('.bar'), el('wrap')]) part.remove();
  fetch('/api/w').then(response => response.json()).then(() => document.body.classList.add('ready'));
});`;
const listPage = `<!doctype html><html><head><meta charset=utf-8>
<script src="/_xshield/visitor-v1.js" data-page="${page_}" data-business="1" data-xhr="self"></script>
<style id=w>.no{pointer-events:none}.stop{cursor:not-allowed}.gone{display:none}.locked .act{pointer-events:none}
body.read .act{pointer-events:none}.shut .act{pointer-events:none}.is-disabled{pointer-events:none;opacity:.5}
.fade{animation:come .1s}@keyframes come{from{opacity:0}to{opacity:1}}</style>
<script src="/w.js"></script></head><body><main></main></body></html>`;

// One list page, opened with its variants. \`early\` runs before the page does.
async function openList(browser, variants, early) {
  const tab = await open(browser);
  if (early) await early(tab);
  await tab.page.goto(origin + '/w#' + variants);
  await tab.page.waitForFunction(() => document.body?.classList.contains('ready'));
  await tab.page.waitForTimeout(100);
  return tab;
}
// The report of the request that `act` makes the page send.
async function sentBy(tab, act) {
  const from = tab.reports.length;
  const sent = tab.page.waitForResponse(origin + '/api/x');
  await act(tab);
  await sent;
  await tab.page.waitForTimeout(50);
  return tab.reports.slice(from).filter(report => report.button || report.items.some(item => item.clicked)).at(-1) ||
    tab.reports.at(-1);
}
// An extension's own world: none of the page's code, and none of its hooks.
async function outsider(tab, code) {
  const frame = (await tab.cdp.send('Page.getFrameTree')).frameTree.frame.id;
  const {executionContextId} = await tab.cdp.send('Page.createIsolatedWorld', {frameId:frame, worldName:'extension'});
  const result = await tab.cdp.send('Runtime.evaluate', {expression:'{' + code + '}', contextId:executionContextId});
  assert.equal(result.exceptionDetails, undefined, code);
}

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
      : url.pathname === '/w' ? ['text/html', listPage]
      : url.pathname === '/w.js' ? ['text/javascript', listApp]
      : url.pathname === '/api/w' ? ['application/json', JSON.stringify(Array.from({length:360}, (_, i) => ({id:101 + i})).concat({id:3}))]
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

// What only the page may free, and what the rows that a button works on have
// greyed. Each case is a fresh tab.
async function listCases(browser) {
  let checks = 0;
  const done = async (tab, name) => {
    assert.deepEqual(tab.errors, [], name);
    await tab.context.close();
    checks++;
  };
  const click = (selector, options) => tab => tab.page.click(selector, options);
  const ticked = id => click('.r' + id + ' .ck');
  const press = selector => tab => sentBy(tab, click(selector));
  const ask = tab => sentBy(tab, () => tab.page.evaluate(() => sendSoon()));
  const found = (report, id, action = 'edit') => report.items.find(item => item.object === String(id) && item.action === action);
  const greyedBy = report => report.button?.greyed || [];
  // Nothing says of it that it may be used, unless the change is said as well.
  const held = (reports, id, name) => {
    const claims = reports.flatMap(report => [report.button, ...report.items.filter(item => item.object === String(id))]).filter(Boolean);
    assert.ok(claims.length, 'nothing was said at all: ' + name);
    for (const claim of claims) assert.ok(claim.state !== 'enabled' || claim.tamper, name + ' ' + JSON.stringify(claim));
  };
  const plain = (report, id, action, name) => {
    const claim = found(report, id, action) || report.button;
    assert.deepEqual([claim?.state, claim?.tamper || 'none'], ['enabled', 'none'], name);
  };

  // An answer in the same turn as the page's own change is not the page's.
  const freeing = {off:["#tedit:disabled", 'e.disabled=false'], cls:['#tedit.is-disabled', "e.classList.remove('is-disabled')"],
    css:["#tedit[style*=none]", "e.style.display=''"], hid:['#tedit[hidden]', 'e.hidden=false']};
  const answering = how => 'new MutationObserver(()=>{for(const e of document.querySelectorAll("' + freeing[how][0].replace(/"/g, '\\"') +
    '"))' + freeing[how][1] + '}).observe(document,{subtree:true,childList:true,attributes:true});';
  const worlds = [
    ['a world of its own', code => tab => tab.cdp.send('Page.enable').then(() =>
      tab.cdp.send('Page.addScriptToEvaluateOnNewDocument', {source:code, worldName:'extension'})), null],
    ['the page\'s world', code => tab => tab.cdp.send('Page.enable').then(() => tab.cdp.send('Page.addScriptToEvaluateOnNewDocument',
      {source:code + '\n//# sourceURL=chrome-extension://abc/answer.js'})), null],
    ['the console', null, code => tab => tab.run(code)],
  ];
  for (const how of Object.keys(freeing)) {
    for (const [at, [world, early, late]] of worlds.entries()) {
      for (const first of at ? [''] : ['', ',first']) {
        const tab = await openList(browser, how + first, early?.(answering(how)));
        if (late) await late(answering(how))(tab);
        await ticked(105)(tab);
        const report = await press('#tedit')(tab);
        assert.ok(report.button?.tamper, 'freed at once: ' + how + first + ' by ' + world);
        await done(tab, how);
      }
    }
  }
  for (const undo of ["e.style.display='none'", 'e.remove()']) {
    const code = 'new MutationObserver(()=>{for(const e of document.querySelectorAll("button.e:disabled"))if(e.style.display!=="none")' +
      undo + '}).observe(document,{subtree:true,childList:true,attributes:true});';
    const tab = await openList(browser, 'plain', worlds[0][1](code));
    const report = await sentBy(tab, current => current.page.click('.r105 .box').then(() => current.page.keyboard.type('2')));
    assert.ok(found(report, 105)?.tamper, 'a grey button got out of the way at once: ' + undo);
    await done(tab, undo);
  }

  // The page taking its table apart and putting it back is no change of it.
  for (const variants of ['rebuild', 'rebuild,early']) {
    const tab = await openList(browser, variants);
    if (variants === 'rebuild') await click('#own')(tab);
    await tab.page.waitForTimeout(100);
    const report = await press('#tedit')(tab);
    assert.deepEqual([report.button.tamper, report.button.untouched], [undefined, true], variants);
    await done(tab, variants);
  }
  {
    const tab = await openList(browser, 'plain');
    await tab.run("{ const table = document.querySelector('table'), box = document.createElement('div');" +
      " table.remove(); table.style.width = '90%'; table.className = 'grid'; box.append(table); document.getElementById('list').append(box); }");
    const report = await press('#tedit')(tab);
    assert.notEqual(report.button.untouched, true, 'the same from the console is seen');
    await done(tab, 'rebuilt from outside');
  }

  // Greyed by a style rule alone: only the page's own rules free it.
  const lit = '.act,.is-disabled,button.no{pointer-events:auto!important;cursor:pointer!important;display:inline-block!important}';
  const sheetOf = async tab => {
    const sheets = [];
    tab.cdp.on('CSS.styleSheetAdded', event => sheets.push(event.header));
    await tab.cdp.send('DOM.enable');
    await tab.cdp.send('CSS.enable');
    await tab.page.waitForTimeout(100);
    return sheets.find(header => header.startLine > 0).styleSheetId;
  };
  const ways = {
    'a rule in the page\'s sheet': tab => tab.run('document.styleSheets[0].insertRule(' + JSON.stringify(lit) + ', 0)'),
    'the page\'s sheet rewritten in the styles panel': async tab => tab.cdp.send('CSS.setStyleSheetText',
      {styleSheetId:await sheetOf(tab), text:lit}),
    'a rule added in the styles panel': async tab => {
      await tab.cdp.send('DOM.enable');
      await tab.cdp.send('CSS.enable');
      const {frameTree} = await tab.cdp.send('Page.getFrameTree');
      const {styleSheetId} = await tab.cdp.send('CSS.createStyleSheet', {frameId:frameTree.frame.id});
      await tab.cdp.send('CSS.addRule', {styleSheetId, ruleText:lit.split('}')[0] + '}',
        location:{startLine:0, startColumn:0, endLine:0, endColumn:0}});
    },
    'an adopted sheet': tab => tab.run('{ const sheet = new CSSStyleSheet(); sheet.replaceSync(' + JSON.stringify(lit) +
      '); document.adoptedStyleSheets = [sheet]; }'),
    'a style element of a tool': tab => outsider(tab, 'const e = document.createElement("style"); e.textContent = ' +
      JSON.stringify(lit) + '; document.head.append(e);'),
    'the page\'s sheet switched off': tab => tab.run('document.styleSheets[0].disabled = true'),
    'the page\'s sheet taken away': tab => tab.run("document.getElementById('w').remove()"),
  };
  for (const [variants, target, way] of [
    ['no', '.r105 .act', 'a rule in the page\'s sheet'], ['stop', '.r105 .act', 'the page\'s sheet rewritten in the styles panel'],
    ['gone', '.r105 .act', 'an adopted sheet'], ['locked', '.r105 .act', 'a style element of a tool'],
    ['read', '.r105 .act', 'the page\'s sheet switched off'], ['soft', '.r105 .e', 'the page\'s sheet taken away'],
    ['cls', '#tedit', 'a rule in the page\'s sheet'], ['no', '.r105 .act', 'a rule added in the styles panel'],
  ]) {
    const tab = await openList(browser, variants);
    if (variants === 'cls') await ticked(105)(tab);
    await ways[way](tab);
    await tab.page.waitForTimeout(100);
    const from = tab.reports.length;
    await tab.page.click(target, {force:true});
    await tab.page.waitForTimeout(100);
    await ask(tab);
    held(tab.reports.slice(from), 105, variants + ', ' + way);
    await done(tab, variants);
  }
  {
    const tab = await openList(browser, 'no');
    plain(await press('.r101 .act')(tab), 101, 'unknown', 'a text the page leaves usable');
    await done(tab, 'control');
  }

  // Motion that is not the page's frees nothing; the page's own hides nothing.
  const moved = "{pointerEvents:'auto'}";
  for (const [name, act] of [
    ['an animation from the console', tab => tab.run("document.querySelector('.r105 .act').animate([" + moved + ',' + moved + '], {duration:1e9})')],
    ['an animation of a tool', tab => outsider(tab, "document.querySelector('.r105 .act').animate([" + moved + ',' + moved + '], {duration:1e9})')],
    ['keyframes from the console', tab => tab.run("document.head.insertAdjacentHTML('beforeend', '<style>@keyframes zz{from,to{pointer-events:auto}}.act{animation:zz 1e6s}</style>')")],
    ['an endless transition', async tab => {
      await tab.run("document.head.insertAdjacentHTML('beforeend', '<style>.act{transition:all 1000000s allow-discrete}</style>')");
      await tab.run("document.querySelector('.r105 .act').classList.remove('no')");
      await tab.page.evaluate(() => document.querySelector('.r105 .act').classList.add('no'));
    }],
  ]) {
    const tab = await openList(browser, 'no');
    await act(tab);
    await tab.page.waitForTimeout(100);
    const from = tab.reports.length;
    await tab.page.click('.r105 .act', {force:true});
    await tab.page.waitForTimeout(100);
    await ask(tab);
    held(tab.reports.slice(from), 105, name);
    await done(tab, name);
  }
  {
    const tab = await openList(browser, 'show');
    await tab.page.waitForTimeout(300);
    plain(await press('.r101 .fade')(tab), 101, 'unknown', 'a text the page draws in with motion');
    plain(await press('.r101 .e')(tab), 101, 'edit', 'a button the page fades in');
    await done(tab, 'show');
  }

  // A lock taken off around the list: what the page draws there afterwards is
  // free for no other reason.
  for (const [variants, off] of [
    ['locked', "document.getElementById('list').classList.remove('locked')"],
    ['read', "document.body.classList.remove('read')"],
    ['wrapped', "document.getElementById('wrap').after(document.getElementById('list'))"],
  ]) {
    const tab = await openList(browser, variants);
    await tab.run(off);
    await tab.page.evaluate(() => draw());
    const from = tab.reports.length;
    await tab.page.click('.r101 .act', {force:true});
    await tab.page.waitForTimeout(100);
    await ask(tab);
    held(tab.reports.slice(from), 101, 'unlocked from outside: ' + variants);
    await done(tab, variants);
  }
  {
    const tab = await openList(browser, 'locked,unlock');
    await click('#own')(tab);
    plain(await press('.r101 .act')(tab), 101, 'unknown', 'unlocked by the page');
    await done(tab, 'unlock');
  }

  // What a tool hides and shows again is as the page left it.
  const calm = async (tab, name) => {
    plain(await press('.r101 .e')(tab), 101, 'edit', name);
    const report = await press('#tedit')(tab);
    assert.deepEqual([report.button.tamper, report.button.untouched], [undefined, true], name);
  };
  const list = "document.getElementById('list')";
  for (const [hide, restore] of [
    [list + ".style.visibility='hidden'", list + ".style.visibility=''"],
    [list + ".style.display='none'", list + ".style.display=''"],
    ["window.veil=document.head.appendChild(document.createElement('style'));veil.textContent='#list{display:none}'", 'veil.remove()'],
    [list + ".setAttribute('aria-hidden','true')", list + ".removeAttribute('aria-hidden')"],
    [list + '.inert=true', list + '.inert=false'],
  ]) {
    const tab = await openList(browser, 'toggle');
    await outsider(tab, hide + ';setTimeout(()=>{' + restore + '},300)');
    await tab.page.waitForTimeout(100);
    // Meanwhile the page marks the same box and draws its list again.
    await click('#own', {force:true})(tab);
    await click('#again', {force:true})(tab);
    await tab.page.waitForTimeout(500);
    await calm(tab, 'hidden for a moment: ' + hide);
    await tab.run("document.querySelector('.r105 .e').disabled = false");
    assert.ok(found(await press('.r105 .e')(tab), 105)?.tamper, 'freed after it was back: ' + hide);
    await done(tab, hide);
  }

  // A tool's own boxes and marks are nothing of the page.
  {
    const tab = await openList(browser, 'plain');
    await outsider(tab, "const box=document.createElement('div');box.id='bubble';box.style.cssText='position:fixed;right:0;bottom:0';" +
      "box.innerHTML='<button>翻译</button><input>';document.body.append(box);box.style.bottom='20px';box.style.display='none';" +
      "box.style.display='';const panel=document.createElement('div');panel.innerHTML='<button>+</button>'.repeat(300);" +
      "document.body.append(panel);panel.remove();document.documentElement.setAttribute('data-darkreader-mode','dynamic');" +
      "for(const e of document.querySelectorAll('.e')){e.setAttribute('data-darkreader-inline-color','');" +
      "e.style.setProperty('--darkreader-inline-color','#ddd');e.style.userSelect='auto'}" +
      "for(const e of document.querySelectorAll('.box'))e.style.backgroundImage='linear-gradient(#fff,#eee)'");
    await tab.page.waitForTimeout(100);
    await calm(tab, 'a tool\'s bubble, panel and marks');
    await done(tab, 'tools');
  }
  for (const where of ["document.body.prepend(box)", "document.querySelector('.bar').append(box)",
    "document.querySelector('.r101 td').append(box)"]) {
    const tab = await openList(browser, 'plain');
    await outsider(tab, "const box=document.createElement('input');box.type='checkbox';box.checked=true;box.value='105';" + where);
    const report = await press('#tedit')(tab);
    assert.notEqual(report.button.untouched, true, 'a ticked box from elsewhere: ' + where);
    await done(tab, where);
  }

  // The page moving its own elements.
  for (const variants of ['append', 'before', 'adopt', 'fragment', 'detached', 'head', 'outer']) {
    const tab = await openList(browser, variants);
    await click('#own')(tab);
    plain(await press('.r101 .act')(tab), 101, 'unknown', 'moved by the page: ' + variants);
    await done(tab, variants);
  }

  // A tab that is left and come back to shows the same table again.
  {
    const tab = await openList(browser, 'tab,locked');
    await tab.run(list + ".classList.remove('locked')");
    await click('#own')(tab);
    await click('#aside')(tab);
    await click('#own')(tab);
    const from = tab.reports.length;
    await tab.page.click('.r105 .act', {force:true});
    await tab.page.waitForTimeout(100);
    await ask(tab);
    held(tab.reports.slice(from), 105, 'unlocked before the tab was left');
    await done(tab, 'tab');
  }
  {
    const tab = await openList(browser, 'tab');
    await tab.run("window.mine = document.querySelector('.r105 .e')");
    await click('#own')(tab);
    await tab.run('mine.disabled = false');
    await click('#own')(tab);
    const report = await press('.r105 .e')(tab);
    assert.equal(found(report, 105)?.tamper, 'script', 'a kept button changed while it was away');
    await done(tab, 'kept');
  }

  // The selected rows travel, however far down they stand.
  {
    const tab = await openList(browser, 'long');
    await ticked(350)(tab);
    const report = await press('#tedit')(tab);
    assert.equal(found(report, 350)?.state, 'disabled', 'the ticked row 250 of 300');
    assert.deepEqual(greyedBy(report), ['edit'], 'the ticked row 250 of 300');
    assert.equal(found(report, 101)?.state, 'enabled', 'and the first rows as before');
    await done(tab, 'long');
  }
  {
    const tab = await openList(browser, 'forty');
    await tab.page.evaluate(() => { for (const box of document.querySelectorAll('.ck')) box.checked = true; });
    const report = await press('#tedit')(tab);
    assert.equal(found(report, 140)?.state, 'disabled', 'the greyed one of forty ticked rows');
    assert.ok(report.items.length <= 32);
    await done(tab, 'forty');
  }
  for (const [variants, pickIt] of [['long,select', click('.r350 td:nth-child(2)')],
    ['long', click('.r350 td:nth-child(2)', {button:'right'})]]) {
    const tab = await openList(browser, variants);
    await pickIt(tab);
    const report = await press('#tedit')(tab);
    assert.equal(found(report, 350)?.state, 'disabled', 'a row marked or pointed at: ' + variants);
    await done(tab, variants);
  }

  // The same operation by name, and only that one.
  const toolbar = async (variants, rows, button, expected, name) => {
    const tab = await openList(browser, variants);
    for (const id of rows) await ticked(id)(tab);
    const report = await press(button)(tab);
    assert.deepEqual(greyedBy(report), expected, name);
    await done(tab, name);
  };
  await toolbar('pair', [105], '#tedit', ['edit'], '编辑 greyed in the row');
  await toolbar('pair', [105], '#tdel', [], '批量删除 beside a usable 删除');
  await toolbar('pair', [105], '#tstop', [], '停用 beside a usable 停用');
  await toolbar('pair', [106], '#tstop', ['edit'], '停用 greyed in the row');
  await toolbar('pair', [101], '#tedit', [], 'a row with nothing greyed');
  await toolbar('twin', [105], '#tedit', ['edit'], 'ticked in one part, greyed in the other');
  await toolbar('nameless', [105], '#tedit', ['edit'], 'a row without a number');
  await toolbar('nameless', [101], '#tedit', [], 'a usable row without a number');
  await toolbar('key,nameless', [105], '#tedit', ['edit'], 'a key that is a name');
  await toolbar('key,nameless', [101], '#tedit', [], 'a key that is a random mark');
  await toolbar('spaced', [105], '#tedit', ['edit'], 'words spaced apart');
  await toolbar('headed', [105], '#tedit', ['edit'], 'a toolbar in the head of the table');
  await toolbar('headed', [101], '#tedit', [], 'the same with a usable row');
  await toolbar('layout', [105], '#tedit', ['edit'], 'a toolbar in a row of a layout table');
  await toolbar('layout', [101], '#tedit', [], 'the same with a usable row');
  await toolbar('two', [105], '#tsave2', [], '保存 under the other table');
  await toolbar('two', [105, 201], '#tedit2', [], 'the toolbar of the other table');
  await toolbar('two', [105, 201], '#tedit', ['edit'], 'the toolbar of its own table');
  await toolbar('two,equal', [101, 205], '#tedit', [], 'the upper of two tables of the same length');
  await toolbar('two,equal', [207], '#tedit2', [], 'the same line of another table is not the same row');
  await toolbar('two,equal', [205], '#tedit2', ['edit'], 'a greyed row of the lower table');

  // What comes up after a press goes on with what that press asked for.
  for (const [name, variants, steps] of [
    ['its own dialog', 'dialog', ['#tedit', '#save']], ['after another button there', 'dialog', ['#tedit', '#other', '#save']],
    ['saved twice', 'dialog', ['#tedit', '#save', '#save']], ['pressed twice', 'dialog', ['#tedit', '#tedit', '#save']],
    ['a page of its own', 'dialog,push', ['#tedit', '#save']],
  ]) {
    const tab = await openList(browser, variants);
    await ticked(105)(tab);
    let report;
    for (const step of steps) report = await press(step)(tab);
    assert.deepEqual(greyedBy(report), ['edit'], name);
    await done(tab, name);
  }
  {
    const tab = await openList(browser, 'dialog');
    await ticked(105)(tab);
    await press('#tedit')(tab);
    await tab.page.keyboard.press('Escape');
    await click('#panel')(tab);
    assert.deepEqual(greyedBy(await press('#save2')(tab)), [], 'another panel, opened by a menu');
    await done(tab, 'menu');
  }
  {
    const tab = await openList(browser, 'dialog');
    await ticked(105)(tab);
    await press('.r101 .e')(tab);
    assert.deepEqual(greyedBy(await press('#save')(tab)), [], 'opened from a usable row of its own');
    await done(tab, 'own');
  }
  {
    const tab = await openList(browser, 'dialog');
    await ticked(105)(tab);
    await press('#tedit')(tab);
    await click('#cancel')(tab);
    await ticked(105)(tab);
    await ticked(101)(tab);
    await press('#tedit')(tab);
    assert.deepEqual(greyedBy(await press('#save')(tab)), [], 'started over with a usable row');
    await done(tab, 'over');
  }

  // Out of use for a reason that is not the record's.
  for (const variants of ['overlay', 'veil', 'form']) {
    const tab = await openList(browser, variants);
    await click('#own')(tab);
    const report = await ask(tab);
    // A list that the page itself takes out of sight leaves its grey button hidden.
    assert.deepEqual([found(report, 101)?.state, found(report, 105)?.state], ['unknown', variants === 'form' ? 'hidden' : 'disabled'], variants);
    await done(tab, variants);
  }
  for (const [variants, state] of [['menus', 'unknown'], ['menus,faded', 'unknown'], ['menus,folded', 'unknown'], ['menus,shut', 'hidden']]) {
    const tab = await openList(browser, variants);
    const report = await ask(tab);
    assert.equal(found(report, 101)?.state, state, variants);
    await done(tab, variants);
  }
  {
    const tab = await openList(browser, 'plain');
    await ticked(105)(tab);
    await tab.run(list + ".style.display = 'none'");
    assert.deepEqual(greyedBy(await press('#tedit')(tab)), ['edit'], 'a table hidden from outside still counts');
    await done(tab, 'covered from outside');
  }

  // A row that is edited in place.
  {
    const tab = await openList(browser, 'inline');
    await press('.r101 .e')(tab);
    await tab.page.fill('.r101 .cell', '2');
    plain(await press('.r101 .ok')(tab), 101, 'edit', 'confirmed after typing in the row');
    await done(tab, 'inline');
  }
  {
    const tab = await openList(browser, 'inline');
    await press('.r101 .e')(tab);
    assert.notEqual(found(await press('.r101 .ok')(tab), 101)?.state, 'enabled', 'confirmed with nothing typed');
    await done(tab, 'untyped');
  }
  {
    const tab = await openList(browser, 'inline,filling');
    await tab.page.fill('.r105 .cell', '2');
    assert.notEqual(found(await press('.r105 .ok')(tab), 105)?.state, 'enabled', 'a grey 编辑 still says no');
    await done(tab, 'grey inline');
  }

  // What was typed is sent later: the page is judged as it is by then.
  const save = (tab, meanwhile) => sentBy(tab, async () => { await tab.page.keyboard.type('9'); await meanwhile?.(); });
  const typed = async (variants, picked, box) => {
    const tab = await openList(browser, variants);
    if (picked) await tab.page.click('.r' + picked + ' td:nth-child(2)');
    await tab.page.click(box);
    await tab.page.keyboard.type('234');
    return tab;
  };
  for (const [picked, box] of [[105, '#auto'], [undefined, '.r105 .box']]) {
    const tab = await typed('saving,select', picked, box);
    const report = await save(tab, () => tab.run("document.querySelector('.r105 .e').disabled = false"));
    const claim = picked ? report.button : found(report, 105);
    assert.ok(claim.tamper || (claim.state !== 'enabled' && !claim.untouched) || (picked && !claim.untouched),
      'freed after the last key: ' + box + ' ' + JSON.stringify(claim));
    await done(tab, box);
  }
  // Out of sight every button reads as hidden, which is no reason for a box
  // beside a greyed one to speak for the record.
  for (const [who, send] of [['the page', tab => tab.page.keyboard.type('0')], ['the console', tab => tab.run(
    "Object.defineProperty(document, 'visibilityState', {configurable:true, get:() => 'hidden'}); fetch('/api/x')")]]) {
    const tab = await typed('saving', undefined, '.r105 .box');
    const claim = found(await sentBy(tab, send), 105);
    assert.ok(['disabled', 'hidden'].includes(claim?.state), 'a box beside a greyed button, sent by ' + who + ': ' + claim?.state);
    await done(tab, who);
  }
  // The same with a page that is out of sight at every press and back at the
  // next move: what was read meanwhile is read again.
  const flip = "window.away = 0; Object.defineProperty(document, 'visibilityState', " +
    "{configurable:true, get:() => away ? 'hidden' : 'visible'}); " +
    "for (const type of ['pointermove', 'keydown']) addEventListener(type, () => { away = 0; }, true); " +
    "for (const type of ['pointerdown', 'input']) addEventListener(type, () => { away = 1; }, true)";
  for (const [who, send] of [['the page', tab => tab.page.keyboard.type('9')], ['the console', tab => tab.run("fetch('/api/x')")]]) {
    const tab = await openList(browser, 'saving');
    await tab.run(flip);
    await tab.page.click('.r101 td:nth-child(2)');
    await tab.page.click('.r105 .box');
    await tab.page.keyboard.type('234');
    const claim = found(await sentBy(tab, send), 105);
    assert.ok(['disabled', 'hidden'].includes(claim?.state), 'a box beside a greyed button after presses out of sight, sent by ' + who + ': ' + claim?.state);
    await done(tab, who);
  }
  {
    // A page that edits one record and has no button: it saves as it is left.
    const tab = await typed('saving,alone', undefined, '#auto');
    const {button} = await sentBy(tab, () => tab.page.keyboard.type('0'));
    assert.deepEqual([button.state, button.tamper, button.untouched], ['enabled', undefined, true],
      'saved as the tab is left');
    await done(tab, 'saved as left');
  }

  // A press on a button that could be used does not speak for what somebody
  // else sends once the page has greyed it.
  for (const [pressed, read] of [['.r101 .e', report => found(report, 101)], ['#tedit', report => report.button]]) {
    const tab = await openList(browser, 'locks');
    await press(pressed)(tab);
    await tab.page.waitForTimeout(50);
    const claim = read(await sentBy(tab, () => tab.run("fetch('/api/x')")));
    assert.equal(claim?.state, 'disabled', 'greyed since the press, sent from the console: ' + pressed);
    await done(tab, pressed);
  }
  {
    // Too long to read whole and out of sight: a greyed button is still told.
    const tab = await openList(browser, 'long,top,saving');
    await tab.page.keyboard.type('0');
    await tab.page.waitForTimeout(200);
    const claim = found(await sentBy(tab, () => tab.run("fetch('/api/x')")), 101);
    assert.ok(['disabled', 'hidden'].includes(claim?.state), 'a long list out of sight: ' + claim?.state);
    await done(tab, 'long and out of sight');
  }

  // A column that counts the lines holds no number of a record.
  for (const [variants, numbered] of [['seq,nameless', false], ['hashed,nameless', false], ['counted,nameless', true]]) {
    const tab = await openList(browser, variants);
    const report = await press('.r103 .e')(tab);
    assert.equal(Boolean(found(report, 3)), numbered, variants);
    await done(tab, variants);
  }
  return checks;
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
    // What the other frame asks for first keeps the borrowed click alive, as it
    // would at home; and a button the page has greyed since is still greyed for
    // a request that is not the page's own.
    {
      const tab = await open(browser);
      await tab.page.waitForTimeout(3000);
      await tab.page.evaluate(() => {
        const frame = document.createElement('iframe');
        frame.id = 'child';
        frame.src = '/frame';
        document.body.append(frame);
      });
      const ask = async (wait, send = () => tab.page.evaluate(() => sendSoon())) => {
        await tab.page.waitForTimeout(wait);
        const from = tab.reports.length;
        await send();
        await tab.page.waitForTimeout(50);
        return tab.reports[from];
      };
      const child = tab.page.frameLocator('#child');
      await child.locator('#inner').click();
      await ask(1500);
      await ask(450);
      assert.equal((await ask(450)).button?.action, 'approve', 'a borrowed click lasts while it is answered');
      assert.equal((await ask(1600)).button, undefined, 'and ends when nothing answers it any more');
      await child.locator('#once').click();
      const report = await ask(200, () => tab.run("fetch('/api/x')"));
      assert.equal(report.button?.state, 'disabled', 'the button of the other frame is greyed by now');
      await tab.context.close();
      checks += 2;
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
    checks += await listCases(browser);
  } finally {
    await browser.close();
  }
  console.log(JSON.stringify({canaryChecks:checks}));
}
main().catch(error => { console.error(error); process.exitCode = 1; });
