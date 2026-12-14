// Optional diagnostics for the recorded chat controls. Only the pending gesture
// and its monotonic timestamp survive the event that produced it.
(() => {
  'use strict';
  const tag = document.currentScript;
  const page = tag?.dataset.page;
  if (!/^req_[0-9a-f]{32}$/.test(page)) return;
  const header = 'X-Xshield-Action';
  let pending, sequence = 0;
  const onChat = () => /^#\/chatbot(?:\/conversation\/[^/?#]+)?(?:[?#]|$)/.test(location.hash);
  const current = () => pending && performance.now() - pending.at < 1000;
  const usable = el => el && !el.matches(':disabled, [aria-disabled="true"]') &&
    el.getClientRects().length && getComputedStyle(el).visibility === 'visible';
  function note(event, element, kind) {
    if (!event.isTrusted || !onChat() || !usable(element)) return;
    if (current()) {
      // A native submit can follow the same click or Enter.
      if (kind === 'submit' && pending.kind !== 'submit') return;
      kind = 'ambiguous';
    }
    pending = { kind, at: performance.now() };
  }
  addEventListener('click', e => note(e, e.target.closest?.('button.send-button'), 'click'), true);
  addEventListener('keydown', e => {
    if (e.key === 'Enter' && !e.isComposing && !e.repeat && !e.shiftKey &&
        e.target.matches?.('textarea.chat-textarea')) note(e, e.target, 'enter');
  }, true);
  addEventListener('submit', e => {
    if (e.target.querySelector?.('textarea.chat-textarea'))
      note(e, e.target.querySelector('button.send-button'), 'submit');
  }, true);
  addEventListener('hashchange', () => { if (!onChat()) pending = undefined; });
  addEventListener('pagehide', () => { pending = undefined; });

  function target(method, url) {
    return method === 'POST' && typeof url === 'string' &&
      new URL(url, document.baseURI).href === location.origin + '/rest/chat';
  }
  function report() {
    if (!current() || !onChat() || sequence >= 0xffffffff) return;
    const kind = pending.kind;
    pending = undefined;
    return `v1;${page};1;${kind};${++sequence}`;
  }
  const json = value => /^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(value);
  const fetch = window.fetch;
  window.fetch = function(input, init) {
    let next = init;
    try {
      if (current() && target(init?.method, input) && (!init.mode || ['cors', 'same-origin'].includes(init.mode))) {
        const headers = new Headers(init.headers);
        // Restrict to the recorded unsigned request. A new application header
        // may be part of a signature.
        if ([...headers.keys()].every(k => k === 'accept' || k === 'content-type') && json(headers.get('content-type'))) {
          const value = report();
          if (value) {
            headers.set(header, value);
            next = { ...init, headers, mode: 'same-origin' };
          }
        }
      }
    } catch { next = init; }
    return fetch.call(this, input, next);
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
      if (args.length <= 1 && target(method, url)) requests.set(this, { json: false });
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
      const value = state?.json && report();
      if (value) setRequestHeader.call(this, header, value);
    } catch { /* Preserve the application's send. */ }
    return send.apply(this, args);
  };
})();
