(() => {
  'use strict';
  const tag = document.currentScript;
  const page = tag?.dataset.page;
  if (!/^req_[0-9a-f]{32}$/.test(page)) return;
  const header = 'X-Xshield-Action';
  if (!tag.dataset.targets) return;
  let pending, expiry, sequence = 0;
  const targets = tag.dataset.targets.split(',').map(item => item.split(':'));
  function routes() {
    return targets.filter(([, ,route]) => !route ||
      route === (route.startsWith('#') ? location.hash.split('?')[0] : location.pathname));
  }
  const current = () => pending && performance.now() - pending.at < 1000;
  const usable = el => el instanceof Element && !el.closest(':disabled, [aria-disabled="true"],[inert]') &&
    el.getClientRects().length && getComputedStyle(el).visibility === 'visible';
  function note(event, element, kind) {
    if (!event.isTrusted || !usable(element)) return;
    if (current()) {
      if (kind === 'submit' && pending.kind !== 'submit' && pending.form === element) return;
      if (kind === 'click' && pending.kind === 'enter' && !event.detail && element.form === pending.form) return;
      kind = 'ambiguous';
    }
    pending = { kind, at: performance.now(), form: kind==='submit' ? element : element.form, routes: routes() };
    clearTimeout(expiry);
    expiry=setTimeout(() => { pending = undefined; }, 1000);
  }
  const button='button,a[href],input[type=submit],input[type=button],[role=button],[role=link],[role=menuitem]';
  addEventListener('click', event => note(event, event.composedPath().find(item => item.matches?.(button)), 'click'), true);
  addEventListener('keydown', e => {
    if (e.key === 'Enter' && !e.isComposing && !e.repeat && !e.shiftKey &&
        e.target.matches?.(`textarea,input,[contenteditable=true],${button}`)) note(e, e.target, 'enter');
  }, true);
  addEventListener('submit', event => note(event, event.target, 'submit'), true);
  for (const type of ['hashchange','popstate','pagehide']) addEventListener(type, () => { pending = undefined; roots.clear(); });

  const roots = new Map();
  const follows = new Map(targets.filter(item => item[3]).map(item => [item[3],item[0]]));
  function created(slot, status, url, id) {
    const item=targets.find(item => item[0]===slot);
    if (!item?.[3] || status!==201 || url!==location.origin+item[1] ||
        !routes().includes(item) || !/^req_[0-9a-f]{32}$/.test(id)) return;
    const now=performance.now();
    const fresh=(roots.get(slot)||[]).filter(root=>now-root.at<30000);
    roots.set(slot,[...fresh.slice(-1),{id,at:now}]);
  }
  function target(method, url) {
    if (method !== 'POST' || !(typeof url === 'string' || url instanceof URL)) return;
    const resolved=new URL(url, document.baseURI);
    if (resolved.href===location.origin+resolved.pathname && follows.has(resolved.pathname)) return 'follow-'+follows.get(resolved.pathname);
    return targets.find(([,path]) => resolved.href === location.origin + path)?.[0];
  }
  function report(slot) {
    if (slot?.startsWith('follow-')) {
      const parent=slot.slice(7);
      const fresh=(roots.get(parent)||[]).filter(root=>performance.now()-root.at<30000);
      if (fresh.length!==1 || sequence>=0xffffffff || !routes().some(item=>item[0]===parent)) return;
      roots.delete(parent);
      return `v3;${page};${parent};follow;${++sequence};${fresh[0].id}`;
    }
    if (!slot || !current() || sequence >= 0xffffffff) return;
    if (!routes().some(item => item[0] === slot && pending.routes.includes(item))) return;
    const kind = pending.kind;
    pending = undefined;
    return `${slot==='1'?'v1':'v2'};${page};${slot};${kind};${++sequence}`;
  }
  const json = value => /^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(value);
  const fetch = window.fetch;
  window.fetch = function(input, init) {
    let next = init, root;
    try {
      const request=input instanceof Request ? input : undefined;
      const slot=(current() || roots.size) && target(init?.method ?? request?.method, request?.url ?? input);
      const mode=init?.mode ?? request?.mode;
      if (slot && (!mode || ['cors', 'same-origin'].includes(mode))) {
        const headers = new Headers(init?.headers ?? request?.headers);
        // Restrict to the recorded unsigned request. A new application header
        // may be part of a signature.
        if ([...headers.keys()].every(k => k === 'accept' || k === 'content-type') && json(headers.get('content-type'))) {
          const value = report(slot);
          if (value) {
            headers.set(header, value);
            if (targets.some(item=>item[0]===slot && item[3])) root=slot;
            next = { ...init, headers, mode: 'same-origin' };
          }
        }
      }
    } catch { next = init; }
    const result=fetch.call(this, input, next);
    if (!root) return result;
    return result.then(response=>{
      try { created(root,response.status,response.url,response.headers.get('X-Xshield-Request-Id')); } catch {}
      return response;
    });
  };

  // XHR follows redirects automatically. Only install this adapter on pages
  // whose existing CSP confines connections to the current origin.
  if (tag.dataset.xhr !== 'self') return;
  const proto = XMLHttpRequest.prototype;
  const { open, setRequestHeader, send } = proto;
  const requests = new WeakMap();
  proto.open = function(method, url, ...args) {
    requests.delete(this);
    const result = open.call(this, method, url, ...args);
    try {
      const slot=args.length <= 1 && target(method,url);
      if (slot) requests.set(this, { json: false,slot });
    } catch { requests.delete(this); }
    return result;
  };
  proto.setRequestHeader = function(name, value) {
    const result = setRequestHeader.call(this, name, value);
    const state = requests.get(this);
    if (state) {
      if (typeof name === 'string' && name.toLowerCase() === 'content-type' && !state.json &&
          typeof value === 'string' && json(value)) state.json = true;
      else if (typeof name !== 'string' || name.toLowerCase() !== 'accept') requests.delete(this);
    }
    return result;
  };
  proto.send = function(...args) {
    const state = requests.get(this);
    requests.delete(this);
    try {
      const value = state?.json && report(state.slot);
      if (value) {
        setRequestHeader.call(this, header, value);
        if (targets.some(item=>item[0]===state.slot && item[3])) {
          const ready=()=>{
            if (this.readyState!==4) return;
            this.removeEventListener('readystatechange',ready,true);
            try { created(state.slot,this.status,this.responseURL,this.getResponseHeader('X-Xshield-Request-Id')); } catch {}
          };
          this.addEventListener('readystatechange',ready,true);
        }
      }
    } catch { /* Preserve the application's send. */ }
    return send.apply(this, args);
  };
})();
