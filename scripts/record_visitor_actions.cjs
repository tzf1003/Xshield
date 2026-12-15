'use strict';

const { createHash, randomBytes } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { isDeepStrictEqual } = require('node:util');
const { localOrigin } = require('./record_visitor_chat.cjs');

function check(condition, message) {
  if (!condition) throw Error(message);
}

function fixed(path) {
  return typeof path === 'string' && /^\/[a-zA-Z0-9_./-]*$/.test(path) &&
    !path.includes('//') && !path.split('/').some(part => part === '.' || part === '..');
}

function shape(value, prefix = '', fields = []) {
  check(value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length,
    '仅支持非空 JSON 对象');
  for (const key of Object.keys(value).sort()) {
    const path = prefix + key;
    check(/^[a-zA-Z_][a-zA-Z0-9_-]*$/.test(key) && !['__proto__','prototype','constructor'].includes(key) &&
      path.length <= 128 && path.split('.').length <= 5 && fields.length < 32, '字段超出录制范围');
    const kind = typeof value[key];
    if (kind === 'object') shape(value[key], `${path}.`, fields);
    else {
      check(['string', 'boolean', 'number'].includes(kind), '不支持此字段类型');
      fields.push({ path, kind });
    }
  }
  return fields;
}

function readPath(object,path) {
  return path.split('.').reduce((value,part)=>value && Object.hasOwn(value,part)?value[part]:undefined,object);
}

function generated(path,number){
  check(/^[\w-]+(?:\.[\w-]+){0,4}$/.test(path),'创建字段路径无效');
  return path.split('.').reduceRight((value,part)=>({[part]:value}),number);
}

async function record(browser, origin, scenario, idle, trial=0) {
  const {entry, scripts, assets = [], route = '', steps, submit} = scenario;
  const flow=scenario.continuation;
  const selection=flow?.selection;
  const allocated=713001+trial;
  const rejected=trial===2;
  let selected, choices, delivered=false;
  check(fixed(entry) && scripts.length && scripts.length <= 8 &&
    scripts.every(path => fixed(path) && /\.m?js$/.test(path)) && assets.every(fixed) &&
    (!route || fixed(route.replace(/^#/, ''))), '请列出固定页面、脚本、资源及路由');
  const context = await browser.newContext({ serviceWorkers:'block', locale:'en-US', offline:true });
  const hashes = new Map();
  const operations = [];
  let stage = 'setup';
  try {
    await context.routeWebSocket('**/*', socket => socket.close());
    await context.route('**/*', async intercepted => {
      const req = intercepted.request();
      const url = new URL(req.url());
      const path = url.pathname;
      if (url.origin !== origin || url.search || !fixed(path)) {
        if(stage==='sample' && req.method()!=='GET')operations.push(null);
        return intercepted.abort();
      }
      if (req.method() === 'POST') {
        if (stage !== 'setup') {
          const payload = req.postDataBuffer();
          try {
            check(payload && payload.length <= 65536 && /^application\/json(?:;\s*charset=utf-8)?$/i.test(req.headers()['content-type']), 'JSON');
            const text=new TextDecoder('utf-8',{fatal:true}).decode(payload);
            const object=JSON.parse(text);
            check(JSON.stringify(object)===text, '需要标准 JSON 序列化');
            const operation={key:`POST ${path}`, json:{fields:shape(object)}};
            if(flow && !operations.length && !idle){
              if(selection){
                selected=readPath(object,selection.chosen);
                check(Number.isSafeInteger(selected)&&selected>0&&selected===choices?.[trial%2],'选择来源不符');
              }
              operations.push(operation);
              const response=generated(flow.created,allocated);
              if(trial===1)await new Promise(resolve=>setTimeout(resolve,1500));
              delivered=!rejected;
              return intercepted.fulfill({status:rejected?400:201,json:rejected?{}:response});
            }
            if(flow){
              check(delivered && readPath(object,flow.into)===allocated &&
                (!selection || readPath(object,selection.into)===selected),'后继字段来源不符');
            }
            operations.push(operation);
          } catch { operations.push(null); }
        }
        return intercepted.fulfill({status:204});
      }
      if (req.method() !== 'GET' || ![entry,...scripts,...assets].includes(path)) return intercepted.abort();
      try {
        const response = await fetch(origin+path, {redirect:'error', signal:AbortSignal.timeout(5000),
          headers:{'Accept-Encoding':'identity'}});
        const mime = response.headers.get('content-type') || '';
        check(response.status === 200 && !response.headers.get('content-encoding') && !response.headers.has('set-cookie'), '资源无效');
        const chunks = [];
        let length = 0;
        for await (const chunk of response.body) {
          length += chunk.length;
          check(length <= (path === entry ? 1 : 2)*1024*1024, '资源过大');
          chunks.push(chunk);
        }
        const body = Buffer.concat(chunks);
        if(selection && path===selection.list){
          const [array,leaf]=selection.items.split('[].');
          choices=readPath(JSON.parse(body),array).map(row=>readPath(row,leaf));
          check(choices.length>=2&&choices.length<=64&&new Set(choices).size===choices.length,'请选择含不同编号的列表');
        }
        if (path === entry || scripts.includes(path)) {
          check(path === entry ? /^text\/html\b/i.test(mime) : /^(application|text)\/javascript\b/i.test(mime),'类型错误');
          hashes.set(path,createHash('sha256').update(body).digest('hex'));
        }
        const policy=response.headers.get('content-security-policy');
        return intercepted.fulfill({body,contentType:mime,headers:policy?{'content-security-policy':policy}:{}});
      } catch {return intercepted.abort();}
    });
    const page = await context.newPage();
    page.setDefaultTimeout(7000);
    await page.goto(origin+entry+(route.startsWith('#')?route:''),{waitUntil:'domcontentloaded'});
    const synthetic = randomBytes(10).toString('hex');
    for (const step of steps) {
      const element = page.locator(step.selector).nth(step.choice && selection ? trial%2 : 0);
      if (step.action==='click') await element.click();
      else if (step.action==='fill') await element.fill(step.format==='email'?`${synthetic}@example.invalid`:synthetic);
      else throw Error('未知步骤');
    }
    const target=page.locator(submit.selector);
    await target.waitFor();
    const current=new URL(page.url());
    check(current.origin===origin && !current.search && !current.hash.includes('?'),'页面路由不匹配');
    const observed=route || current.hash || current.pathname;
    check((observed.startsWith('#')?current.hash:current.pathname)===observed &&
      fixed(observed.replace(/^#/,'')),'页面路由不匹配');
    check([entry,...scripts].every(path=>hashes.has(path)),'请核对页面和脚本');
    stage='sample';
    if (!idle) {
      if(submit.action==='enter') await target.press('Enter');
      else if(submit.action==='click') await target.click();
      else throw Error('请指定回车或点击');
    }
    await page.waitForTimeout(flow && trial===1 ? 2700 : 1200);
    const expected=idle?0:flow&&!rejected?2:1;
    check(operations.length===expected && operations.every(Boolean), '空闲或操作期间的请求无法唯一归因');
    const from={entry,html_sha256:hashes.get(entry),scripts:scripts.map(path=>({path,sha256:hashes.get(path)}))};
    if(flow&&expected===2){
      const [primary,child]=operations;
      check(primary.key!==child.key,'创建与后继请求路径须独立');
      const next={mode:'preview',key:child.key,fields:child.json.fields,created:flow.created,into:flow.into};
      if(selection){
        const {list,items,chosen,into}=selection;
        next.selection={list,items,chosen,into};
      }
      primary.continuation=next;
    }
    return {from,route:observed,...operations[0]};
  } finally {await context.close();}
}

async function candidates(origin, scenarios) {
  const root=localOrigin(origin);
  check(Array.isArray(scenarios)&&scenarios.length>0&&scenarios.length<=32,'请指定录制场景');
  const { chromium } = require('../web/console/node_modules/playwright');
  const browser=await chromium.launch({channel:'chrome'});
  const rules=[];
  try {
    for(const scenario of scenarios) {
      const idle=await record(browser,root,scenario,true);
      const first=await record(browser,root,scenario,false);
      const second=await record(browser,root,scenario,false,1);
      check(isDeepStrictEqual(first,second)&&isDeepStrictEqual(idle.from,first.from),'两次录制不一致');
      if(scenario.continuation){
        const failed=await record(browser,root,scenario,false,2);
        const {continuation,...creation}=first;
        check(continuation&&isDeepStrictEqual(failed,creation),'失败对照不一致');
      }
      check(!rules.some(rule=>rule.key===first.key),'目标重复');
      rules.push(first);
    }
    return {visitor_actions:{mode:'preview',rules}};
  } finally {await browser.close();}
}

module.exports={candidates,shape};
if(require.main===module) {
  delete process.env.DEBUG;
  delete process.env.PWDEBUG;
  Promise.resolve().then(()=>candidates(process.argv[2],JSON.parse(readFileSync(process.argv[3],'utf8'))))
    .then(value=>console.log(JSON.stringify(value,null,2)))
    .catch(()=>{console.error('未生成候选。请核对本机副本、资源清单、交互步骤与空闲对照。');process.exitCode=1;});
}
