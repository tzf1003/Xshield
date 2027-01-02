'use strict';

// The short-lived `_pgc` cookie: carried only on a top-level navigation the
// page script cannot otherwise report (a script-built address, a submitted
// form, a new tab or window). Run: node tests/security-lab/test_nav_cookie.cjs
const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const {chromium} = require('../../web/console/node_modules/playwright');

const origin = 'http://app.test';
const page_ = 'req_' + '1'.padStart(32, '0');
const hook = ['business-v1.js', 'visitor-v1.js']
  .map(name => readFileSync(join(__dirname, '../../crates/xshield-edge/src', name), 'utf8')).join('\n');
const app = `addEventListener('DOMContentLoaded', () => {
  // \`/?long\` lists far more records than one cookie can report.
  const rows = location.search === '?long' ? Array.from({length:100}, (_, i) => 200 + i) : [];
  document.querySelector('main').innerHTML =
    '<table><tbody><tr data-id="101"><td><button class="del">delete</button></td></tr>' +
    rows.map(id => '<tr data-id="' + id + '"><td><button class="go">delete</button></td></tr>').join('') +
    '</tbody></table>' +
    '<button id="blank">open</button><button id="post">post</button><a id="bare" href="#">审批</a>' +
    '<button id="frame">frame</button><iframe name="side" src="/blank"></iframe>' +
    '<button id="targeted">targeted</button>' +
    '<form target="side" action="/patients/101/print2" method="get"></form>';
  document.querySelector('.del').onclick = () => { location.href = '/patients/101/delete'; };
  for (const button of document.querySelectorAll('.go')) {
    button.onclick = () => { location.href = '/patients/' + button.closest('tr').dataset.id + '/delete'; };
  }
  document.getElementById('blank').onclick = () => window.open('/patients/101/print');
  document.getElementById('post').onclick = () => {
    const f = document.createElement('form');
    f.method = 'post'; f.action = '/patients/101/discharge';
    document.body.append(f); f.submit();
  };
  document.getElementById('frame').onclick = () => {
    document.querySelector('iframe').src = '/patients/101/preview';
  };
  document.getElementById('targeted').onclick = () => document.querySelector('form').requestSubmit();
});`;
const html = `<!doctype html><html><head><meta charset=utf-8>
<script src="/_xshield/visitor-v1.js" data-page="${page_}" data-business="1"></script>
<script src="/app.js"></script></head><body><main></main></body></html>`;

async function open(browser, path = '/') {
  const context = await browser.newContext({serviceWorkers:'block'});
  const page = await context.newPage();
  page.setDefaultTimeout(5000);
  const navigations = [];
  await context.route('**/*', route => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin !== origin) return route.abort();
    if (request.isNavigationRequest()) navigations.push({url:request.url(), cookie:request.headers()['cookie']});
    const [type, body] = url.pathname === '/' ? ['text/html', html]
      : url.pathname === '/_xshield/visitor-v1.js' ? ['text/javascript', hook]
      : url.pathname === '/app.js' ? ['text/javascript', app]
      : ['text/html', '<!doctype html><title>t</title>'];
    return route.fulfill({contentType:type, body});
  });
  await page.goto(origin + path);
  const cdp = await context.newCDPSession(page);
  const run = code => cdp.send('Runtime.evaluate', {expression:code, userGesture:true});
  return {context, page, cdp, run, navigations};
}

function decode(cookie) {
  const match = /(?:^|; )_pgc=([^;]+)/.exec(cookie || '');
  if (!match) return;
  const [encoded, to] = match[1].split(':');
  return {report:JSON.parse(decodeURIComponent(encoded)), to:decodeURIComponent(to)};
}

async function main() {
  const browser = await chromium.launch();
  let checks = 0;
  try {
    // A script-built address, left by a trusted click.
    {
      const {page, navigations} = await open(browser);
      await page.click('.del');
      await page.waitForTimeout(200);
      const carried = decode(navigations.at(-1).cookie);
      assert.ok(carried, 'a script-built address carries the cookie');
      assert.equal(carried.to, '/patients/101/delete');
      assert.equal(carried.report.items[0].object, '101');
      assert.equal(carried.report.scripted, undefined);
      checks++;
      await page.context().close();
    }
    // A long table: what travels is cut to what one cookie holds, the click first.
    {
      const {page, navigations} = await open(browser, '/?long');
      await page.click('tr[data-id="250"] button');
      await page.waitForTimeout(200);
      const {cookie} = navigations.at(-1);
      const carried = decode(cookie);
      assert.ok(carried, 'a long table still leaves a cookie');
      assert.ok(/_pgc=[^;]*/.exec(cookie)[0].length <= 4096, 'no longer than a browser keeps');
      assert.equal(carried.report.items[0].object, '250');
      assert.equal(carried.report.items[0].clicked, true);
      assert.ok(carried.report.items.length < 101, 'the report was cut to fit');
      checks++;
      await page.context().close();
    }
    // window.open: a new tab's own first request.
    {
      const {page, context, navigations} = await open(browser);
      const opened = context.waitForEvent('page');
      await page.click('#blank');
      const tab = await opened;
      await tab.waitForTimeout(200);
      const carried = decode(navigations.find(n => n.url.endsWith('/print'))?.cookie);
      assert.ok(carried, 'window.open carries the cookie');
      assert.equal(carried.to, '/patients/101/print');
      checks++;
      await context.close();
    }
    // A submitted form: no useful stack on its own, judged at the call site.
    {
      const {page, navigations} = await open(browser);
      await page.click('#post');
      await page.waitForTimeout(200);
      const carried = decode(navigations.at(-1).cookie);
      assert.ok(carried, 'a submitted form carries the cookie');
      assert.equal(carried.to, '/patients/101/discharge');
      assert.equal(carried.report.scripted, undefined, 'the submitting click was trusted');
      checks++;
      await page.context().close();
    }
    // The console builds the same address: left behind as scripted.
    {
      const {page, run, navigations} = await open(browser);
      await run("location.href = '/patients/101/delete'");
      await page.waitForTimeout(200);
      const carried = decode(navigations.at(-1).cookie);
      assert.ok(carried, 'a console navigation still carries a cookie');
      assert.equal(carried.report.scripted, true);
      checks++;
      await page.context().close();
    }
    // A bare link with no address, typed by a person without a click first.
    {
      const {page, navigations} = await open(browser);
      const before = navigations.length;
      await page.click('#bare');
      await page.waitForTimeout(200);
      assert.equal(navigations.length, before, 'no address to leave, the fragment stays in the document');
      checks++;
      await page.context().close();
    }
    // A script loads a frame by address: that frame's own navigation.
    {
      const {page, navigations} = await open(browser);
      await page.click('#frame');
      await page.waitForTimeout(200);
      const carried = decode(navigations.find(n => n.url.endsWith('/preview'))?.cookie);
      assert.ok(carried, 'setting an iframe src carries the cookie');
      assert.equal(carried.to, '/patients/101/preview');
      checks++;
      await page.context().close();
    }
    // A form aimed at a frame navigates that frame, not this document.
    {
      const {page, navigations} = await open(browser);
      await page.click('#targeted');
      await page.waitForTimeout(200);
      const carried = decode(navigations.find(n => n.url.includes('/print2'))?.cookie);
      assert.ok(carried, 'a form targeting a frame carries the cookie');
      assert.equal(carried.to, '/patients/101/print2');
      checks++;
      await page.context().close();
    }
  } finally {
    await browser.close();
  }
  console.log(JSON.stringify({navCookieChecks:checks}));
}
main().catch(error => { console.error(error); process.exitCode = 1; });
