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
  ];
  el('ping').onclick = () => {
    const send = () => fetch('/api/ping');
    if (!window.way) return send();
    window.way();
    window.way = undefined;
    setTimeout(send, 30);
  };
});`;
const html = `<!doctype html><html><head><meta charset=utf-8>
<script src="/_xshield/visitor-v1.js" data-page="${page_}" data-business="1"></script>
<style>.off{display:none}.menu .pop{display:none}.menu:hover .pop{display:block}</style>
<script src="/app.js"></script></head><body><main></main></body></html>`;

async function open(browser) {
  const context = await browser.newContext({serviceWorkers:'block'});
  const page = await context.newPage();
  page.setDefaultTimeout(5000);
  const reports = [], errors = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.route('**/*', route => {
    const url = new URL(route.request().url());
    if (url.origin !== origin) return route.abort();
    const line = route.request().headers()['x-xshield-page'];
    if (line) reports.push(JSON.parse(decodeURIComponent(line)));
    const [type, body] = url.pathname === '/' ? ['text/html', html]
      : url.pathname === '/_xshield/visitor-v1.js' ? ['text/javascript', hook]
      : url.pathname === '/app.js' ? ['text/javascript', app] : ['application/json', '{}'];
    return route.fulfill({contentType:type, body});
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
  async function expect(name, expected, act) {
    const tab = await open(browser);
    assert.deepEqual(await marks(tab, act), expected, name);
    assert.deepEqual(tab.errors, [], name);
    await tab.context.close();
    checks++;
  }
  try {
    // The page enabling its own controls, in the ways applications do.
    for (let way = 0; way < 18; way++) {
      await expect('page way ' + way, [], tab => tab.page.evaluate(n => { window.way = window.ways[n]; }, way)
        .then(() => ping(tab.page)).then(() => tab.page.waitForTimeout(50)));
    }
    await expect('javascript link', [], tab => tab.page.click('#link'));
    await expect('hover menu', [], tab => tab.page.hover('#menu'));
    await expect('nothing changed', [], async () => {});

    const id = "document.getElementById('del')";
    await expect('console property', ['script'], tab => tab.run(id + '.disabled = false'));
    await expect('console attribute', ['script'], tab => tab.run(id + ".removeAttribute('disabled')"));
    await expect('console calls a page function', ['script'], tab => tab.run('enable()'));
    await expect('console style', ['script'], tab => tab.run("document.getElementById('edit').style.display = ''"));
    await expect('console style after a page write', ['script'], tab =>
      tab.run("document.getElementById('edit').style.transform; document.getElementById('edit').style.cssText = ''"));
    await expect('console fetch', ['scripted'], tab => tab.run("fetch('/api/x')"));
    await expect('console await fetch', ['scripted'], tab => tab.run("await fetch('/api/x')", true));
    await expect('console click', ['scripted'], tab => tab.run("document.getElementById('ping').click()"));
    // A content script of an extension writes from its own JavaScript world.
    await expect('isolated world', ['dom_edit'], async tab => {
      const {frameTree} = await tab.cdp.send('Page.getFrameTree');
      const {executionContextId} = await tab.cdp.send('Page.createIsolatedWorld', {frameId:frameTree.frame.id});
      await tab.cdp.send('Runtime.evaluate', {contextId:executionContextId, expression:id + '.disabled = false'});
    });
    await expect('elements panel attribute', ['dom_edit'], async tab =>
      tab.cdp.send('DOM.removeAttribute', {nodeId:await tab.node('#del'), name:'disabled'}));
    await expect('elements panel html', ['dom_edit'], async tab =>
      tab.cdp.send('DOM.setOuterHTML', {nodeId:await tab.node('#del'), outerHTML:'<button id="del">del</button>'}));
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
