"""Exercise the gateway with a local public page, streamed chat and a scripted Jev.

Run after building xshield-edge. Pass --browser for the Chrome/Playwright check.
"""
from contextlib import contextmanager
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest

from fake_jev import FakeJev
from labkit import Edge, ROOT, free_port, request

HOST = '127.0.0.1'
CHAT = '/rest/chat'
HEADER = 'X-Xshield-Action'
HOOK = '/_xshield/visitor-v1.js'
PAGE = b'''<!doctype html><html><head><title>Chat</title></head><body>
<textarea class="chat-textarea"></textarea><button class="send-button">Send</button>
<script src="/main.js"></script></body></html>'''
SCRIPT = b'''
const messages = [];
const input = document.querySelector('textarea');
async function send() {
  messages.push({role:'user',content:input.value});
  const res = await fetch('/rest/chat', {method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({messages})});
  if (!res.ok) throw Error('chat failed');
  const text = await res.text();
  if (!text.endsWith('data: [DONE]\\n\\n')) throw Error('incomplete stream');
  messages.push({role:'assistant',content:'hello'});
  document.title = String(messages.length);
}
document.querySelector('button').onclick = send;
input.onkeydown = e => {if (e.key==='Enter') send()};'''
MESSAGE = {'messages': [{'role': 'user', 'content': 'hi'}]}
STREAM = b'data: hello\n\ndata: [DONE]\n\n'
REGISTER_BODY = b'{"profile":{"display":"demo"},"securityAnswer":"sample","password":"example","choice":{"id":5}}'
COMPLETE_BODY = b'{"UserId":42,"QuestionId":5,"answer":"synthetic-answer"}'


class Origin(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path in ['/', '/join']:
            mime, payload = 'text/html', PAGE
        elif self.path == '/main.js':
            mime, payload = 'application/javascript', self.server.script
        elif self.path == '/options':
            mime, payload = 'application/json', b'{"data":[{"id":5},{"id":6}]}'
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header('Content-Type', mime)
        self.send_header('Content-Length', str(len(payload)))
        if self.server.csp:
            self.send_header('Content-Security-Policy', self.server.csp)
        self.end_headers()
        self.wfile.write(payload)

    def do_POST(self):
        body = self.rfile.read(int(self.headers['Content-Length']))
        self.server.posts.append((self.path, HEADER in self.headers, 'Cookie' in self.headers, json.loads(body)))
        if self.server.flow and self.path in ('/api/Users/', '/complete'):
            self.send_response(201)
            self.send_header('Content-Type','application/json')
            self.end_headers()
            self.wfile.write(b'{"data":{"id":42}}')
            return
        self.send_response(200)
        if self.path == '/login':
            self.send_header('Set-Cookie', 'SID=synthetic-business-context; HttpOnly; Path=/')
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(b'{"ok":true}')
            return
        self.send_header('Content-Type', 'text/event-stream')
        self.end_headers()
        self.wfile.write(b'data: hello\n\n')
        self.wfile.flush()
        self.wfile.write(b'data: [DONE]\n\n')


@contextmanager
def gateway(mode='active', diagnostics=True, observe=False, multi=False, flow=None, previews=0):
    origin = ThreadingHTTPServer((HOST, 0), Origin)
    origin.script, origin.posts, origin.csp = SCRIPT, [], ''
    origin.flow = flow
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    jev = FakeJev()
    jev.start()
    spec = {'name': 'juice', 'hosts': [HOST], 'origin': f'http://{HOST}:{origin.server_port}',
            'entries': ['/'], 'bypass': ['/main.js'], 'session': {'cookie': 'SID'},
            'mode': 'observe' if observe else 'enforce'}
    if mode:
        spec['visitor_actions'] = {'mode': mode, 'diagnostics': diagnostics, 'rules': [{
            'key': 'POST /rest/chat',
            'from': {'entry': '/', 'html_sha256': sha256(PAGE).hexdigest(),
                     'scripts': [{'path': '/main.js', 'sha256': sha256(SCRIPT).hexdigest()}]},
            'json': {'messages': [{'role': ['user', 'assistant'], 'content': 'string'}]},
        }]}
    if multi:
        spec['entries'].extend(['/join','/login'])
        rules=spec['visitor_actions']['rules']
        rules.append({'key':'POST /api/Users/', 'route':'#/register',
                      'from':{**rules[0]['from'],'entry':'/join'},
                      'json':{'fields':[{'path':'profile.display','kind':'string'},
                                        {'path':'securityAnswer','kind':'string'},
                                        {'path':'password','kind':'string'}]}})
    if flow:
        spec['entries'].extend(['/options','/complete'])
        spec['advanced']={'secret_fields':['answer']}
        root=spec['visitor_actions']['rules'][1]
        root['json']['fields'].append({'path':'choice.id','kind':'number'})
        root['continuation']={'mode':flow,'key':'POST /complete','created':'data.id','into':'UserId',
            'fields':[{'path':'UserId','kind':'number'},{'path':'QuestionId','kind':'number'},
                      {'path':'answer','kind':'string'}],
            'selection':{'list':'/options','items':'data[].id','chosen':'choice.id','into':'QuestionId'}}
    for index in range(previews):
        rules=spec['visitor_actions']['rules']
        root=rules[1]
        rules.append({'key':f'POST /api/Users/preview-{index}','from':root['from'],'json':root['json'],
                      'continuation':{**root['continuation'],'mode':'preview','key':f'POST /complete-{index}'}})
    try:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'sites.json'
            path.write_text(json.dumps([spec]))
            edge = Edge(path, jev.url, free_port())
            try:
                yield edge, origin, jev
            finally:
                edge.stop()
    finally:
        jev.stop()
        origin.shutdown()
        origin.server_close()


def home(edge):
    page = request(edge.port, HOST, 'GET', '/')
    cookie = next(v.partition(';')[0] for h, v in page.headers if h.lower() == 'set-cookie')
    return page, cookie


def chat(edge, cookie, report=None, payload=None):
    result = request(edge.port, HOST, 'POST', CHAT, cookie=cookie, json_body=payload or MESSAGE,
                     headers={HEADER: report} if report else {})
    row = edge.record_for(result.request_id)
    return result, row['trace'].get('action', {})


class VisitorActions(unittest.TestCase):
    @unittest.skipUnless('--browser' in sys.argv, 'pass --browser')
    def test_followup_after_click_window_with_and_without_reports(self):
        for mode, diagnostics in [('preview',True),('active',True),('active',False)]:
            with self.subTest(mode=mode, diagnostics=diagnostics), gateway(
                    multi=True,flow=mode,diagnostics=diagnostics) as (edge,origin,jev):
                result=subprocess.run(['node','-e',FLOW,f'http://{HOST}:{edge.port}'],
                                      cwd=ROOT,check=True,capture_output=True,text=True,timeout=30)
                rows=[edge.record_for(item) for item in json.loads(result.stdout)]
                self.assertEqual([row['status'] for row in rows],[200,201,201])
                options,created,child=rows
                action=child['trace']['action']
                self.assertEqual(action['flow']['root'],created['request_id'])
                self.assertEqual(action['flow']['list'],options['request_id'])
                self.assertEqual(action['flow']['reason'],'matched')
                self.assertEqual(action.get('report'),'matched' if diagnostics else None)
                self.assertEqual(len(origin.posts),2)
                self.assertTrue(all(not item[1] for item in origin.posts))
                calls=[state for state in jev.states if state['request']['path']=='/complete']
                self.assertEqual(len(calls),1)
                self.assertEqual(calls[0]['entry']['matched'],mode=='preview')
                sources={v['at']:v.get('seen_as') for v in calls[0]['request']['values'] if v.get('verified')}
                self.assertEqual(sources,{'body.UserId':['data.id @ POST /api/Users/'],
                                          'body.QuestionId':['data[].id @ GET /options']} if mode=='active' else {})
                for marker in ['securitySample','passwordSample','v3;req_']:
                    self.assertNotIn(marker,json.dumps([rows,jev.bodies]))

    def test_page_scope_and_closed_registration(self):
        with gateway(multi=True) as (edge, origin, jev):
            _, cookie = home(edge)
            request(edge.port, HOST, 'GET', '/main.js', cookie=cookie)
            def send(body):
                result=request(edge.port, HOST, 'POST', '/api/Users/', cookie=cookie,
                               body=body,headers={'Content-Type':'application/json'})
                return result.status,edge.record_for(result.request_id)['trace']['action']['reason']
            payload=b'{"profile":{"display":"demo"},"securityAnswer":"sample","password":"example"}'
            self.assertEqual(send(payload),(401,'page_missing'))
            request(edge.port, HOST, 'GET', '/join', cookie=cookie)
            self.assertEqual(send(payload),(401,'script_missing'))
            request(edge.port, HOST, 'GET', '/main.js', cookie=cookie)
            for invalid in [payload.replace(b'"demo"',b'42'),
                            payload.replace(b'"demo"',b'"demo","display":"demo"'),
                            payload.replace(b'"profile":',b'"other":true,"profile":'),
                            payload.replace(b'"profile":',b'"profile.display":')]:
                self.assertEqual(send(invalid),(403,'shape_mismatch'))
            self.assertEqual((len(jev.states),len(origin.posts)),(0,0))
            self.assertEqual(send(payload),(200,'action_matched'))
            self.assertEqual(len(origin.posts),1)
            self.assertNotIn('"sample"',json.dumps(jev.states))
            self.assertNotIn('"example"',json.dumps(jev.states))

    def test_formal_registration_is_forwarded_once_beside_preview_rules(self):
        for previews in (0, 4):
            with self.subTest(previews=previews), gateway(multi=True,flow='active',
                                                          previews=previews) as (edge,origin,jev):
                _, cookie = home(edge)
                for path in ['/join','/main.js','/options']:
                    request(edge.port, HOST, 'GET', path, cookie=cookie)
                json_headers={'Content-Type':'application/json'}
                created=request(edge.port, HOST, 'POST', '/api/Users/', cookie=cookie,
                                body=REGISTER_BODY, headers=json_headers)
                self.assertEqual(created.status,201,edge.record_for(created.request_id)['trace'].get('action'))
                follow=request(edge.port, HOST, 'POST', '/complete', cookie=cookie,
                               body=COMPLETE_BODY, headers=json_headers)
                self.assertEqual(follow.status,201)
                flow=edge.record_for(follow.request_id)['trace']['action']['flow']
                self.assertEqual((flow['root'],flow['reason']),(created.request_id,'matched'))
                self.assertEqual([path for path, *_ in origin.posts],['/api/Users/','/complete'])
                self.assertNotIn('synthetic-answer',json.dumps(jev.bodies))

    @unittest.skipUnless('--browser' in sys.argv, 'pass --browser')
    def test_dynamic_registration_and_business_session(self):
        with gateway(multi=True) as (edge, origin, jev):
            result=subprocess.run(['node','-e',REGISTRATION,f'http://{HOST}:{edge.port}'],
                                  cwd=ROOT,check=True,capture_output=True,text=True,timeout=30)
            rows=[edge.record_for(item) for item in json.loads(result.stdout)]
            self.assertEqual([row['status'] for row in rows],[200,401,401,200,200,200])
            action=rows[0]['trace']['action']
            self.assertEqual((action['key'],action['report']),('POST /api/Users/','matched'))
            self.assertTrue(all('action' not in row['trace'] for row in rows[1:]))
            self.assertTrue(all(row['session'] for row in rows[-2:]))
            self.assertTrue(all(not item[1] for item in origin.posts))
            for marker in ['securitySample','passwordSample','v2;req_']:
                self.assertNotIn(marker,json.dumps([rows,jev.bodies]))

    def test_baseline_and_preview(self):
        for mode in (None, 'preview'):
            with self.subTest(mode=mode), gateway(mode) as (edge, origin, jev):
                _, cookie = home(edge)
                request(edge.port, HOST, 'GET', '/main.js', cookie=cookie)
                reply, action = chat(edge, cookie)
                self.assertEqual((reply.status, len(jev.states), len(origin.posts)), (401, 0, 0))
                self.assertEqual(action.get('reason'), 'action_matched' if mode else None)

    def test_diagnostics_only_change_the_trace(self):
        with gateway() as (edge, origin, jev):
            page, cookie = home(edge)
            self.assertIn(HOOK.encode(), page.body)
            report = f'v1;{page.request_id};1;click;2'
            self.assertEqual(chat(edge, cookie, report[:-1] + '1')[0].status, 401)
            script = request(edge.port, HOST, 'GET', '/main.js', cookie=cookie)
            _, other = home(edge)
            self.assertEqual(chat(edge, other, report)[0].status, 401)
            self.assertEqual((len(jev.states), len(origin.posts)), (0, 0))
            for value, status in [(None, 'missing'), ('invalid', 'invalid'), (report, 'matched'),
                                  (report, 'duplicate'), (report[:-1] + '4', 'matched'), (report[:-1] + '3', 'late'),
                                  (report.replace(page.request_id, script.request_id), 'mismatch')]:
                reply, action = chat(edge, cookie, value)
                self.assertEqual((reply.status, reply.body), (200, STREAM))
                self.assertEqual(action['report'], status)
                self.assertEqual(action['page_source'], page.request_id)
                self.assertEqual(action['script_sources'], [script.request_id])
                self.assertEqual(origin.posts[-1], (CHAT, False, False, MESSAGE))
                # The session clock can tick between requests. All other inputs
                # to the model must be identical across diagnostic outcomes.
                state = jev.states[-1]
                self.assertFalse(state['entry']['matched'])
                expected = jev.states[0]
                self.assertEqual(state, {**expected, 'session': {
                    **expected['session'], 'age_seconds': state['session']['age_seconds']}})
                self.assertNotIn(HEADER.lower(), json.dumps(edge.record_for(reply.request_id)).lower())
            self.assertEqual((len(jev.states), len(origin.posts)), (7, 7))
            origin.script = b'changed'
            request(edge.port, HOST, 'GET', '/main.js', cookie=cookie)
            reply, action = chat(edge, cookie)
            self.assertEqual((reply.status, action['reason']), (401, 'release_changed'))
            self.assertEqual((len(jev.states), len(origin.posts)), (7, 7))

    def test_policy_skips_injection_and_observation_is_explicit(self):
        with gateway(observe=True) as (edge, origin, jev):
            origin.csp = "script-src 'none'"
            page, cookie = home(edge)
            self.assertEqual(page.body, PAGE)
            request(edge.port, HOST, 'GET', '/main.js', cookie=cookie)
            result, _ = chat(edge, cookie)
            self.assertEqual(result.body, STREAM)
            result, _ = chat(edge, cookie, payload={'messages': []})
            row = edge.record_for(result.request_id)
            self.assertEqual((row['decision_path'], row['outcome']), ('visitor_rejected', 'would_block'))
            self.assertEqual((len(jev.states), len(origin.posts)), (1, 2))

    @unittest.skipUnless('--browser' in sys.argv, 'requires local Chrome and console Playwright')
    def test_browser(self):
        for diagnostics in (False, True):
            with gateway(diagnostics=diagnostics) as (edge, origin, jev):
                result = subprocess.run(['node', '-e', BROWSER, f'http://{HOST}:{edge.port}/#/chatbot'],
                                        cwd=ROOT, capture_output=True, text=True, timeout=35)
                if result.returncode:
                    self.fail(result.stderr)
                rows = [edge.record_for(i) for i in json.loads(result.stdout)]
                self.assertEqual((len(rows), len(jev.states), len(origin.posts)), (2, 2, 2))
                for row in rows:
                    self.assertEqual(row['decision_path'], 'jev_allow')
                    self.assertEqual(row['trace']['action'].get('report'), 'matched' if diagnostics else None)
                self.assertEqual([m['role'] for m in origin.posts[-1][-1]['messages']], ['user', 'assistant', 'user'])


BROWSER = r'''
const {chromium} = require('./web/console/node_modules/playwright');
(async () => {
  const browser = await chromium.launch({channel:'chrome'});
  try {
    const page = await browser.newPage();
    page.setDefaultTimeout(6000);
    await page.goto(process.argv[1]);
    const ids = [];
    for (const action of ['click','enter']) {
      await page.fill('textarea','hi');
      const sent = page.waitForResponse(r => r.url().endsWith('/rest/chat'));
      if (action === 'click') await page.click('button');
      else await page.press('textarea', 'Enter');
      ids.push((await sent).headers()['x-xshield-request-id']);
      await page.waitForFunction(n => document.title === String(n), ids.length*2);
    }
    console.log(JSON.stringify(ids));
  } finally { await browser.close(); }
})();'''

FLOW = r'''
const {chromium}=require('./web/console/node_modules/playwright');
(async()=>{
  const browser=await chromium.launch({channel:'chrome'});
  try {
    const page=await browser.newPage();
    await page.goto(process.argv[1]+'/join#/register');
    await page.evaluate(async()=>{
      const options=await fetch('/options');
      const choice=(await options.json()).data[0];
      const post=(path,body)=>fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
      window.done=new Promise(resolve=>{
        document.querySelector('button').onclick=async()=>{
          const root=await post('/api/Users/',{profile:{display:'Demo'},securityAnswer:'securitySample',password:'passwordSample',choice});
          const user=(await root.json()).data;
          await new Promise(ready=>setTimeout(ready,1500));
          const child=await post('/complete',{UserId:user.id,QuestionId:choice.id,answer:'securitySample'});
          await child.text();
          resolve([options,root,child].map(response=>response.headers.get('x-xshield-request-id')));
        };
      });
    });
    await page.locator('button').click();
    console.log(JSON.stringify(await page.evaluate(()=>window.done)));
  } finally {await browser.close()}
})();'''

REGISTRATION = r'''
const {chromium}=require('./web/console/node_modules/playwright');
(async()=>{
  const browser=await chromium.launch({channel:'chrome'});
  try {
    const page=await browser.newPage();
    await page.goto(process.argv[1]+'/join');
    await page.evaluate(()=>{
      history.pushState({},'', '/join#/register');
      const form=document.createElement('form');
      form.innerHTML='<input name="display"><button type="submit">Register</button>';
      document.body.append(form);
      form.onsubmit=event=>{
        event.preventDefault();
        fetch('/api/Users/',{method:'POST',headers:{'Content-Type':'application/json'},
          body:JSON.stringify({profile:{display:'Demo'},securityAnswer:'securitySample',password:'passwordSample'})});
      };
    });
    const registration=page.waitForResponse(res=>res.url().endsWith('/api/Users/'));
    await page.getByRole('button',{name:'Register'}).click();
    const ids=[(await registration).headers()['x-xshield-request-id']];
    for(const path of ['/basket','/orders','/login','/basket','/orders']){
      ids.push(await page.evaluate(async path=>{
        const body=path==='/login'?{password:'passwordSample'}:{};
        const response=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
        await response.text();
        return response.headers.get('x-xshield-request-id');
      },path));
    }
    console.log(JSON.stringify(ids));
  } finally {await browser.close()}
})();'''

if __name__ == '__main__':
    if '--browser' in sys.argv:
        sys.argv.remove('--browser')
    unittest.main(verbosity=2)
