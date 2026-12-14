#!/usr/bin/env node
'use strict';

// rtk node scripts/record_visitor_chat.cjs http://127.0.0.1:53000
// 仅供隔离的 Juice Shop 测试副本使用。stdout 是待审阅的站点配置片段。
// 浏览器保持离线。只有 readAsset 能向本机发请求，且它独立构造只读 GET。
const http = require('node:http');
const { createHash, randomBytes } = require('node:crypto');
const { isDeepStrictEqual } = require('node:util');

const CHAT = '/rest/chat';
const WAIT_MS = 2400;
const TYPES = {
  '/': 'text/html',
  '/styles.css': 'text/css',
  '/assets/i18n/en.json': 'application/json',
  '/rest/admin/application-configuration': 'application/json',
};
// 只读取试点构建的固定文件和带构建哈希的同源分包。
const SCRIPT = /^\/(?:main|runtime|polyfills|scripts|chatbot|(?:chunk|rolldown-runtime|chatbot\.component)-[A-Za-z0-9_-]{8})\.js$/;
const JSON_TYPE = /^application\/json(?:\s*;\s*charset=utf-8)?$/i;
const PREFERENCES = new Set(['welcomebanner_status=dismiss', 'cookieconsent_status=dismiss']);

class Rejected extends Error {}
function check(ok, reason) {
  if (!ok) throw new Rejected(reason);
}

function localOrigin(value) {
  const match = /^http:\/\/127\.0\.0\.1:([1-9]\d{0,4})\/?$/.exec(value);
  check(match && +match[1] >= 1024 && +match[1] <= 65535,
    '请指定隔离测试副本的 http://127.0.0.1:端口，端口范围 1024–65535');
  return new URL(value).origin;
}

async function readAsset(origin, path) {
  const script = SCRIPT.test(path);
  check(script || Object.hasOwn(TYPES, path), '资源路径超出录制范围');
  const response = await new Promise((resolve, reject) => {
    http.get({ hostname: '127.0.0.1', port: new URL(origin).port, path,
      agent: false, proxyEnv: null, signal: AbortSignal.timeout(6000),
      headers: { 'Accept-Encoding': 'identity' } }, resolve).on('error', reject);
  });
  try {
    const headers = response.headersDistinct;
    const type = headers['content-type']?.[0]?.split(';')[0].trim().toLowerCase();
    check(response.statusCode === 200 && !headers['set-cookie'] && !headers['content-range'] &&
      !headers['content-encoding'] && headers['content-type']?.length === 1 &&
      (script ? ['application/javascript', 'text/javascript'].includes(type) : type === TYPES[path]),
      '请核对匿名资源的状态、编码和类型');
    const chunks = [];
    let size = 0;
    for await (const chunk of response) {
      size += chunk.length;
      check(size <= (script ? 2 : 1) * 1024 * 1024, '资源超过采集上限');
      chunks.push(chunk);
    }
    check(response.complete && size > 0, '资源内容不完整');
    const body = Buffer.concat(chunks);
    new TextDecoder('utf-8', { fatal: true }).decode(body);
    const csp = headers['content-security-policy'];
    return { body, contentType: headers['content-type'][0],
      headers: csp ? { 'content-security-policy': csp.join(', ') } : {} };
  } finally {
    response.destroy();
  }
}

function verifyPreferences(pairs) {
  check(new Set(pairs).size === pairs.length && pairs.every(pair => PREFERENCES.has(pair)),
    '请核对匿名页面的 Cookie');
}

function requiresDigest(path, body, duringChat) {
  // main 标识试点版本。独立聊天包、打开聊天才加载的分包也需要绑定。
  // 代码中的控件、路由或请求标记用于保守纳入预加载的聊天包，交互仍须独立验证。
  return path === '/main.js' || path.startsWith('/chatbot') ||
    (duringChat && path.startsWith('/chunk-')) ||
    /chat-textarea|chatbot\/conversation|rest\/chat\b/.test(body.toString('utf8'));
}

function verifyChat(headers, body, messages) {
  // 只接收浏览器常规头。凭证、自定义身份头和方法覆盖均会使样本失效。
  const standard = /^(?:accept|accept-language|accept-encoding|connection|content-length|content-type|host|origin|referer|user-agent|priority|pragma|cache-control|sec-[a-z-]+)$/;
  if (headers.cookie !== undefined) verifyPreferences(headers.cookie.split(/;\s*/));
  check(Object.keys(headers).every(key => key === 'cookie' || standard.test(key)) && JSON_TYPE.test(headers['content-type']),
    '请核对匿名聊天请求头');
  check(body && body.length <= 4096, '聊天请求体超出录制范围');
  const raw = body.toString('utf8');
  let data;
  try { data = JSON.parse(raw); } catch { throw new Rejected('聊天请求需要完整 JSON'); }
  // 所有预期键和值都是无空白的 ASCII。回写再比较可检出重复键（包括转义拼写）。
  check(isDeepStrictEqual(data, { messages }) && raw.replace(/[ \t\r\n]/g, '') === JSON.stringify(data),
    '聊天字段、角色或合成消息与本轮操作不一致');
}

function chatRoute(page, origin) {
  const url = new URL(page.url());
  check(url.origin === origin && url.pathname === '/' && !url.search, '入口页面发生变化');
  const route = url.hash.split('?')[0];
  if (route === '#/chatbot') return route;
  check(/^#\/chatbot\/conversation\/[^/]+$/.test(route), '请核对聊天页面路由');
  return '#/chatbot/conversation/:id';
}

async function observe(browser, origin, order) {
  const context = await browser.newContext({ serviceWorkers: 'block', offline: true,
    acceptDownloads: false, locale: 'en-US', viewport: { width: 1420, height: 960 } });
  const page = await context.newPage();
  page.setDefaultTimeout(6500);
  const scripts = new Map();
  const required = new Set();
  async function verifyAnonymous() {
    // 全新上下文只容许页面自己生成的两种固定偏好。独立 GET 始终省略浏览器头。
    verifyPreferences((await context.cookies()).map(({ name, value }) => `${name}=${value}`));
  }
  let openingChat = false;
  let stage = '加载首页';
  const messages = [];
  let html, pending, events, failure, firstFailure, loading = 0;
  // 路由回调和界面等待并行。首个异常立即中止等待，关闭上下文后再检查迟到请求。
  const failed = new Promise((_, reject) => {
    failure = reason => {
      firstFailure ??= reason;
      reject(reason);
    };
  });
  async function intercept(route) {
    const req = route.request();
    const url = new URL(req.url());
    const path = url.pathname;
    const exact = req.url() === origin + path && req.frame() === page.mainFrame();
    const kind = req.resourceType();
    // 外域统计和其他旁路资源一律断开。入口、聊天和构建脚本仍要严格核对来源。
    if (url.origin !== origin && req.method() === 'GET' && kind !== 'document' &&
        path !== CHAT && !SCRIPT.test(path)) return route.abort();
    if (req.method() !== 'GET' || path === CHAT) {
      check(exact && req.method() === 'POST' && path === CHAT && ['fetch', 'xhr'].includes(kind),
        '发现其他写操作或不确定的聊天目标');
      const turn = pending;
      check(turn && !turn.sent, '空闲期或单次操作出现额外请求');
      turn.sent = true;
      const actions = await events.evaluate(list => list.splice(0));
      check(isDeepStrictEqual(actions, [turn.action]), '请求与发送动作无法一一对应');
      await verifyAnonymous();
      verifyChat(await req.allHeaders(), req.postDataBuffer(), messages);
      const delta = JSON.stringify({ choices: [{ delta: { content: turn.reply } }] });
      await route.fulfill({ contentType: 'text/event-stream; charset=utf-8',
        body: `data: ${delta}\n\ndata: [DONE]\n\n` });
      return;
    }
    const script = kind === 'script';
    const document = kind === 'document';
    const duringChat = openingChat;
    if (document || script) {
      check(exact && !messages.length && (document ? path === '/' && !html : SCRIPT.test(path)),
        '入口或脚本来源不确定');
      check(document || scripts.size + loading < 256, '页面静态依赖超过采集上限');
      loading++;
    } else if (!exact || path === '/' || !Object.hasOwn(TYPES, path) || messages.length) {
      // 轮询、图片、统计及其他 API 均在浏览器内终止。
      return route.abort();
    }
    const asset = await readAsset(origin, path);
    if (document || script) {
      const sha256 = createHash('sha256').update(asset.body).digest('hex');
      if (document) html = sha256;
      else {
        check(!scripts.has(path), '脚本来源重复');
        scripts.set(path, sha256);
        if (requiresDigest(path, asset.body, duringChat)) {
          required.add(path);
          check(required.size <= 8, '必需脚本超过采集上限');
        }
      }
      loading--;
    }
    await route.fulfill(asset);
  }

  async function interact() {
    await context.routeWebSocket('**/*', socket => socket.close());
    await context.route('**/*', async route => {
      try { await intercept(route); } catch (error) {
        failure(error);
        await route.abort().catch(() => {});
      }
    });
    await page.goto(origin + '/', { waitUntil: 'domcontentloaded' });
    stage = '打开侧栏';
    const banner = page.getByLabel('Close Welcome Banner', { exact: true });
    const menu = page.getByLabel('Open Sidenav', { exact: true });
    const consent = page.getByText('Me want it!', { exact: true });
    // 欢迎对话框等应用配置到达才出现，遮罩会挡住先出现的 Cookie 提示。
    // 串行处理，避免两个自动点击回调同时等待彼此的遮罩消失。
    await menu.waitFor();
    try {
      await banner.waitFor({ timeout: 1800 });
    } catch (error) {
      if (error.name !== 'TimeoutError') throw error;
    }
    if (await banner.isVisible()) await banner.click();
    if (await consent.isVisible()) await consent.click();
    await menu.click();
    stage = '进入聊天页';
    const chat = page.getByLabel('Go to AI chat page', { exact: true });
    await chat.waitFor();
    openingChat = true;
    await chat.click();
    const input = page.locator('textarea.chat-textarea');
    const button = page.locator('button.send-button');
    await input.waitFor();
    await page.waitForTimeout(WAIT_MS);
    await verifyAnonymous();
    check(html && scripts.has('/main.js') && !loading && chatRoute(page, origin) === '#/chatbot',
      '请核对首页、主脚本和聊天入口');
    // 只记录真实控件事件的类别，排除等待控件可用期间由输入、聚焦等触发的请求。
    events = await page.evaluateHandle(() => {
      const list = [];
      window.addEventListener('click', event => {
        if (event.isTrusted && event.target.closest('button.send-button')) list.push('button');
      }, true);
      window.addEventListener('keydown', event => {
        if (event.isTrusted && event.key === 'Enter' && event.target.matches('textarea.chat-textarea')) {
          list.push('enter');
        }
      }, true);
      return list;
    });
    for (const action of order) {
      const content = randomBytes(12).toString('hex');
      const reply = randomBytes(12).toString('hex');
      stage = '填写合成消息';
      await input.fill(content);
      await page.waitForTimeout(250); // 单独输入也不能触发发送
      check(!loading, '发送前脚本加载尚未完成');
      messages.push({ role: 'user', content });
      pending = { action, reply, sent: false };
      stage = action === 'button' ? '点击发送' : '回车发送';
      if (action === 'button') await button.click();
      else await input.press('Enter');
      stage = '等待模拟回复';
      await page.getByText(reply, { exact: true }).waitFor();
      check(pending.sent && chatRoute(page, origin) === '#/chatbot/conversation/:id',
        '请核对发送动作和会话路由');
      pending = null;
      messages.push({ role: 'assistant', content: reply });
      await page.waitForTimeout(WAIT_MS);
    }
    check(await events.evaluate(list => !list.length), '存在未匹配的发送动作');
    await verifyAnonymous();
  }
  try {
    await Promise.race([interact(), failed]);
  } catch (error) {
    if (error.name === 'TimeoutError') throw new Rejected(`录制超时（${stage}）`);
    throw error;
  } finally {
    await context.close();
  }
  if (firstFailure) throw firstFailure;
  // 比对两次录制的完整脚本集合，候选只带功能版本必需的摘要。
  return { scripts, from: { entry: '/', html_sha256: html,
    scripts: [...required].sort().map(path => ({ path, sha256: scripts.get(path) })) } };
}

async function record(value) {
  const origin = localOrigin(value);
  const { chromium } = require('../web/console/node_modules/playwright');
  const browser = await chromium.launch({ channel: 'chrome', headless: true,
    args: ['--host-resolver-rules=MAP * ~NOTFOUND', '--proxy-server=http://127.0.0.1:0',
      '--proxy-bypass-list=<-loopback>', '--disable-background-networking'] });
  try {
    const first = await observe(browser, origin, ['button', 'enter']);
    const repeat = await observe(browser, origin, ['enter', 'button']);
    check(isDeepStrictEqual(first, repeat), '两组页面或脚本版本不一致，请复核');
    return { visitor_actions: { mode: 'preview', rules: [{ key: 'POST /rest/chat', from: first.from,
      json: { messages: [{ role: ['user', 'assistant'], content: 'string' }] } }] } };
  } finally {
    await browser.close();
  }
}

if (require.main === module) {
  // Playwright 调试输出会包含页面数据。
  delete process.env.DEBUG;
  delete process.env.PWDEBUG;
  record(process.argv.length === 3 ? process.argv[2] : '').then(candidate => {
    console.log(JSON.stringify(candidate, null, 2));
  }).catch(error => {
    // Playwright 的调用栈可能含 URL、页面文字和输入值。
    console.error(error instanceof Rejected ? error.message : '录制中止，请检查本机资源、Chrome 和页面控件');
    process.exitCode = 1;
  });
}

module.exports = { localOrigin, verifyChat };
