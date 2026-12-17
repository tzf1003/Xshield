'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const http = require('node:http');
const { once } = require('node:events');
const { readFileSync } = require('node:fs');
const { candidates, shape } = require('./record_visitor_actions.cjs');

test('只保留封闭对象的字段和类型', () => {
  assert.deepEqual(shape({profile:{display:'Demo'}, agreed:true}), [
    {path:'agreed',kind:'boolean'}, {path:'profile.display',kind:'string'},
  ]);
  for(const value of [{}, {'profile.display':'demo'}, {items:[1]}, {empty:null},
    {deep:{a:{b:{c:{d:{e:1}}}}}}, {constructor:true}]) {
    assert.throws(()=>shape(value));
  }
});

test('动态表单录制对比空闲页，合成提交留在浏览器', async () => {
  const received=[];
  const server=http.createServer((req,res)=>{
    received.push(req.method);
    if(req.url==='/'){
      res.setHeader('Content-Type','text/html');
      res.end('<button>Join</button><script src="/app.js"></script>');
    } else {
      res.setHeader('Content-Type','application/javascript');
      res.end(`history.pushState({},'', '/join');
        function send(){fetch('/api/join/',{method:'POST',headers:{'Content-Type':'application/json'},
          body:JSON.stringify({profile:{display:'sample'}})});}
        document.querySelector('button').onclick=send;`);
    }
  });
  server.listen(0,'127.0.0.1');
  try {
    await once(server,'listening');
    const origin=`http://127.0.0.1:${server.address().port}`;
    const proposal=await candidates(origin,[{entry:'/',scripts:['/app.js'],steps:[],
      submit:{action:'click',selector:'button'}}]);
    const [rule]=proposal.visitor_actions.rules;
    assert.equal(proposal.visitor_actions.mode,'preview');
    assert.equal(rule.route,'/join');
    assert.equal(rule.key,'POST /api/join/');
    assert.deepEqual(rule.json.fields,[{path:'profile.display',kind:'string'}]);
    assert.deepEqual(received,Array(6).fill('GET'));
  } finally {server.close();}
});

test('录制创建成功后才产生的后继请求，核对动态编号和延迟结果',async()=>{
  const methods=[];
  const server=http.createServer((req,res)=>{
    methods.push(req.method);
    if(req.url==='/'){
      res.setHeader('Content-Type','text/html');
      res.end('<button>Submit</button><script src="/app.js"></script>');
    }else{
      res.setHeader('Content-Type','application/javascript');
      res.end(`const post=(path,data)=>fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});
        document.querySelector('button').onclick=async()=>{
          const response=await post('/create',{name:'example'});
          if(response.ok) await post('/done',{createdId:(await response.json()).data.id});
        };`);
    }
  });
  server.listen(0,'127.0.0.1');
  try{
    await once(server,'listening');
    const proposal=await candidates(`http://127.0.0.1:${server.address().port}`,[{entry:'/',scripts:['/app.js'],steps:[],
      submit:{action:'click',selector:'button'},continuation:{created:'data.id',into:'createdId'}}]);
    assert.deepEqual(proposal.visitor_actions.rules[0].continuation,{mode:'preview',key:'POST /done',created:'data.id',into:'createdId',fields:[{path:'createdId',kind:'number'}]});
    assert.deepEqual(methods,Array(8).fill('GET'));
  }finally{server.close();}
});

test('路由匹配、动态控件、后台请求与受限 XHR',async()=>{
  const { chromium }=require('../web/console/node_modules/playwright');
  const browser=await chromium.launch({channel:'chrome'});
  try {
    const page=await browser.newPage({serviceWorkers:'block'});
    const reports=[];
    const ref=`req_${'a'.repeat(32)}`;
    await page.route('**/*',async route=>{
      const request=route.request();
      if(request.method()==='POST'){
        reports.push(request.headers()['x-xshield-action']??null);
        return route.fulfill({status:204});
      }
      if(request.url().endsWith('/hook.js'))return route.fulfill({contentType:'application/javascript',
        body:readFileSync('crates/xshield-edge/src/visitor-v1.js')});
      return route.fulfill({contentType:'text/html',headers:{'Content-Security-Policy':"connect-src 'self'"},
        body:`<script src="/hook.js" data-page="${ref}" data-targets="2:/join:/signup" data-xhr="self"></script>`});
    });
    await page.goto('http://127.0.0.1:5177/signup');
    await page.evaluate(()=>{
      const button=document.createElement('button');
      button.textContent='Join';
      document.body.append(button);
      button.onclick=()=>{
        if(location.hash==='#xhr'){
          const xhr=new XMLHttpRequest();
          xhr.open('POST','/join');
          xhr.setRequestHeader('Content-Type','application/json');
          xhr.send('{}');
        }else{
          fetch(new Request('/join',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'}));
        }
      };
    });
    const send=async()=>{
      const response=page.waitForResponse(res=>res.url().endsWith('/join'));
      await page.getByText('Join').click();
      await response;
    };
    await page.evaluate(()=>fetch('/join',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'}));
    await send();
    await page.evaluate(()=>history.pushState({},'', '/signup#xhr'));
    await send();
    await page.evaluate(()=>history.pushState({},'', '/elsewhere'));
    await send();
    assert.deepEqual(reports,[null,`v2;${ref};2;click;1`,`v2;${ref};2;click;2`,null]);
  }finally{await browser.close();}
});
