'use strict';

// rtk node --test scripts/test_record_visitor_chat.cjs
const assert = require('node:assert/strict');
const { test } = require('node:test');
const http = require('node:http');
const { once } = require('node:events');
const { execFile } = require('node:child_process');
const { createHash } = require('node:crypto');
const { localOrigin, verifyChat } = require('./record_visitor_chat.cjs');

const headers = { 'content-type': 'application/json; charset=utf-8' };
const messages = [{ role: 'user', content: 'sample' }];
const valid = JSON.stringify({ messages });

test('仅接受已知横幅偏好，拒绝混入身份、重复项或自定义值', () => {
  const verify = cookie => verifyChat({ ...headers, cookie }, Buffer.from(valid), messages);
  const banner = 'welcomebanner_status=dismiss';
  verify(`${banner}; cookieconsent_status=dismiss`);
  for (const cookie of [`${banner}; ${banner}`, `${banner}; session=page-private`,
    'welcomebanner_status=page-private', 'cookieconsent_status=page-private']) {
    assert.throws(() => verify(cookie), /匿名页面/);
  }
});

test('只接受明确的本机隔离地址', () => {
  assert.equal(localOrigin('http://127.0.0.1:53000/'), 'http://127.0.0.1:53000');
  for (const address of ['http://localhost:53000', 'http://127.1:53000', 'http://127.0.0.1:80',
    'http://127.0.0.1:65536', 'http://other.invalid:53000', 'http://user@127.0.0.1:53000',
    'http://127.0.0.1:53000/?q=x', 'http://127.0.0.1:53000/#x', 'http://127.0.0.1:53000/rest/chat']) {
    assert.throws(() => localOrigin(address));
  }
});

test('合成 JSON 字段封闭，接受不同键顺序，拒绝重复键、非预期内容和身份信息', () => {
  const verify = (text, extra) => verifyChat({ ...headers, ...extra }, Buffer.from(text), messages);
  verify('{ "messages": [ {"content":"sample", "role":"user"} ] }');
  for (const text of ['{', '{}', '{"messages":[]}', valid.replace('user', 'system'),
    valid.replace('sample', 'page-private'), valid.replace('"sample"', '42'),
    valid.replace('"role"', '"role":"user","role"'),
    valid.replace('"role"', '"r\\u006fle":"admin","role"'),
    valid.replace('"messages"', '"messages":[],"messages"'),
    valid.replace('"role"', '"extra":1,"role"'), valid.replace('{', '{"id":1,')]) {
    assert.throws(() => verify(text));
  }
  for (const key of ['authorization', 'cookie', 'x-http-method-override', 'x-method-override',
    'x-api-key', 'x-user', 'content-encoding', 'content-type']) {
    assert.throws(() => verify(valid, { [key]: 'unexpected' }));
  }
});

const html = `<!doctype html><meta charset="utf-8"><title>page-private</title>
  <button aria-label="Close Welcome Banner"
    onclick="document.cookie='welcomebanner_status=dismiss';this.remove()">Close</button>
  <button aria-label="Open Sidenav">Menu</button>
  <a hidden aria-label="Go to AI chat page" href="#/chatbot">Chat</a>
  <section hidden><textarea class="chat-textarea"></textarea><button class="send-button">Send</button></section>
  <script src="/main.js"></script>`;
const chunk = 'window.readyForChat = true;';
const main = `
  if (localStorage.getItem('visited') || document.cookie) throw Error('context reused');
  localStorage.setItem('visited', 'yes');
  const menu = document.querySelector('[aria-label="Open Sidenav"]');
  const link = document.querySelector('a');
  const field = document.querySelector('textarea');
  const button = document.querySelector('.send-button');
  const messages = [];
  menu.onclick = () => link.hidden = false;
  link.onclick = async () => {
    await import('/chunk-ABCD1234.js');
    if (window.readyForChat) document.querySelector('section').hidden = false;
  };
  async function send(action) {
    const previous = messages.length;
    if (previous && action === window.lastAction) throw Error('expected alternate control');
    window.lastAction = action;
    messages.push({ role: 'user', content: field.value });
    field.value = '';
    location.hash = '/chatbot/conversation/page-private?input=page-private';
    const response = await fetch('/rest/chat', { method: 'POST', headers: ${JSON.stringify(headers)},
      body: JSON.stringify({ messages }) });
    const [first, done] = (await response.text()).split('\\n\\n');
    if (!response.headers.get('content-type').startsWith('text/event-stream') || done !== 'data: [DONE]') return;
    const content = JSON.parse(first.slice(6)).choices[0].delta.content;
    messages.push({ role: 'assistant', content });
    const reply = document.createElement('p');
    reply.textContent = content;
    document.body.append(reply);
  }
  button.onclick = () => send('button');
  field.onkeydown = event => { if (event.key === 'Enter') send('enter'); };
`;

// 运行真实 CLI，检查两个输出流，以及本机模拟源站实际收到的请求。
async function run(t, change = () => {}, extraScripts = {}) {
  const received = [];
  const assets = { '/': html, '/main.js': main, '/chunk-ABCD1234.js': chunk, ...extraScripts };
  const server = http.createServer((req, res) => {
    const path = req.url;
    received.push([req.method, path, Object.keys(req.headers).sort()]);
    const asset = assets[path];
    if (!asset) return res.writeHead(405).end();
    const reply = { status: 200, body: asset,
      headers: { 'Content-Type': path === '/' ? 'text/html' : 'text/javascript' } };
    change(reply, path, received.filter(([, p]) => p === path).length);
    res.writeHead(reply.status, reply.headers).end(reply.body);
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const root = `http://127.0.0.1:${server.address().port}`;
  const result = await new Promise(resolve => {
    execFile(process.execPath, [require.resolve('./record_visitor_chat.cjs'), root],
      { timeout: 45000 }, (error, stdout, stderr) => resolve({ error, stdout, stderr }));
  });
  for (const [method, path, keys] of received) {
    assert.equal(method, 'GET');
    assert.ok(Object.hasOwn(assets, path));
    assert.deepEqual(keys, ['accept-encoding', 'connection', 'host']);
  }
  assert.doesNotMatch(result.stdout + result.stderr, /page-private|127\.0\.0\.1|Error:|Call log/);
  return { ...result, paths: received.map(([, path]) => path) };
}

const hash = text => createHash('sha256').update(text).digest('hex');
const startup = Object.fromEntries(['rolldown-runtime-aB_1-uY2', 'chunk-abCdZ_91', 'chunk-xydA_ab2',
  'chunk-aBcdE_fg', 'chunk-Ab_2345X', 'polyfills', 'scripts'].map(name => [`/${name}.js`, 'void 0;']));
const tags = scripts => Object.keys(scripts).map(path => `<script src="${path}"></script>`).join('');

test('两组全新访客交叉发送，模拟 SSE 完成两轮，输出精确的预览片段', async t => {
  // 启动脚本与聊天包合计超过八个，功能只依赖 main 与聊天页独立分包。
  const home = html.replace('<button aria-label="Close', '<button hidden aria-label="Close') + tags(startup) + `
    <script src="http://127.0.0.1:1/analytics.js?tag=page-private"></script>
    <button onclick="document.cookie='cookieconsent_status=dismiss';this.remove()">Me want it!</button>
    <script>
      const welcome = document.querySelector('[aria-label="Close Welcome Banner"]');
      setTimeout(() => welcome.hidden = false, 150);
      menu.disabled = true;
      welcome.addEventListener('click', () => menu.disabled = false);
    </script>`;
  const { stdout, stderr, error, paths } = await run(t, (reply, path) => {
    if (path === '/') reply.body = home;
  }, startup);
  assert.ifError(error);
  assert.equal(stderr, '');
  assert.deepEqual(paths.sort(), Array(2).fill(['/', '/main.js', ...Object.keys(startup), '/chunk-ABCD1234.js']).flat().sort());
  assert.deepEqual(JSON.parse(stdout), { visitor_actions: { mode: 'preview', rules: [{
    key: 'POST /rest/chat',
    from: { entry: '/', html_sha256: hash(home), scripts: [
      { path: '/chunk-ABCD1234.js', sha256: hash(chunk) }, { path: '/main.js', sha256: hash(main) },
    ] },
    json: { messages: [{ role: ['user', 'assistant'], content: 'string' }] },
  }] } });
});

test('预加载的聊天分包计入上限，超过八个必需脚本时整次拒绝', async t => {
  const preloads = Object.fromEntries(Array.from({ length: 8 }, (_, i) => [`/chunk-aBcdExy${i}.js`, '// chat-textarea']));
  const { error, stdout, stderr } = await run(t, (reply, path) => {
    if (path === '/') reply.body += tags(preloads);
  }, preloads);
  assert.equal(error?.code, 1);
  assert.equal(stdout, '');
  assert.match(stderr, /必需脚本超过/);
});

async function rejects(t, change, reason) {
  const { stdout, stderr, error, paths } = await run(t, change);
  assert.equal(error?.code, 1);
  assert.equal(stdout, '');
  assert.match(stderr, reason);
  return paths;
}

test('拒绝入口跳转，停止在第一次 GET', async t => {
  const paths = await rejects(t, reply => {
    reply.status = 307;
    reply.headers.Location = '/rest/chat?input=page-private';
  }, /匿名资源/);
  assert.deepEqual(paths, ['/']);
});

test('脚本查询值和跨源脚本均在读取前拒绝', async t => {
  for (const src of ['/main.js?input=page-private', 'http://127.0.0.1:1/main.js']) {
    const paths = await rejects(t, (reply, path) => {
      if (path === '/') reply.body = html.replace('/main.js', src);
    }, /脚本来源/);
    assert.deepEqual(paths, ['/']);
  }
});

test('阻断其他写操作和未登记 GET，检查模拟源站收包', async t => {
  const paths = await rejects(t, (reply, path) => {
    if (path === '/main.js') reply.body = `
      fetch('/other?input=page-private').catch(() => {}).finally(() =>
        fetch('/other', { method: 'PUT', body: 'page-private' }));`;
  }, /其他写操作/);
  assert.deepEqual(paths, ['/', '/main.js']);
});

test('脚本下发身份信息时中止', async t => {
  await rejects(t, (reply, path) => {
    if (path === '/main.js') reply.headers['Set-Cookie'] = 'fixture=page-private';
  }, /匿名资源/);
});

for (const [name, script, reason] of [
  ['页面设置的未知 Cookie', `document.cookie = 'unknown=page-private'`, /匿名页面/],
  ['空闲期聊天', `link.addEventListener('click', () => send('idle'))`, /额外请求/],
  ['控件就绪前由输入触发的延迟请求', `
    field.oninput = () => {
      button.disabled = true;
      setTimeout(() => send('input'), 450);
      setTimeout(() => button.disabled = false, 1200);
    };`, /无法一一对应|额外请求/],
  ['单次操作重复发包', `button.addEventListener('click', () => fetch('/rest/chat', { method: 'POST' }))`, /额外请求/],
  ['附带查询参数', `window.fetch = () => window.original('/rest/chat?input=page-private', { method: 'POST' })`, /聊天目标/],
  ['方法覆盖头', `window.fetch = (url, init) => {
    init.headers['X-HTTP-Method-Override'] = 'DELETE'; return window.original(url, init);
  }`, /请求头/],
  ['第二轮历史被修改', `window.fetch = (url, init) => {
    if (messages.length > 1) init.body = JSON.stringify({ messages: messages.slice(-1) });
    return window.original(url, init);
  }`, /聊天字段/],
]) {
  test(`拒绝${name}`, async t => {
    await rejects(t, (reply, path) => {
      if (path === '/main.js') reply.body += `window.original = window.fetch;\n${script}`;
    }, reason);
  });
}

test('重复录制时分包版本变化，提示复核', async t => {
  await rejects(t, (reply, path, count) => {
    if (path === '/chunk-ABCD1234.js' && count === 2) reply.body += '// changed';
  }, /版本不一致/);
});
