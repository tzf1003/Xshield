// Opt-in page observations. Only the gateway can associate a response and an
// object with the current login. The DOM supplies candidate controls, not grants.
(() => {
  'use strict';
  const tag = document.currentScript;
  const page = tag?.dataset.page;
  const requestId = /^req_(?!0{32}$)[0-9a-f]{32}$/;
  if (tag?.dataset.business !== '1' || !requestId.test(page) ||
      tag.src !== location.origin + '/_xshield/visitor-v1.js' || window.top !== window) return;

  const header = 'X-Xshield-Page';
  const localContext = tag.getAttribute('data-context') === '1';
  const maxBytes = 6144, maxItems = 32, maxControls = 256;
  const sourceWindow = 96; // Leave room in the edge's 128-request ring.
  const sources = new Map();
  const sensitive = /pass(?:word|wd)?|pwd|secret|token|session|cookie|credential|auth|csrf|otp|answer|cvv|api[-_]?key|e-?mail|phone|account|user[-_]?id|tenant[-_]?id|owner[-_]?id|^(?:user|owner|identity|tenant|profile|sid)$/i;
  const idKey = key => !sensitive.test(key) &&
    /^(?:id|uuid|key|pk|object|record|target|identifier|[a-z][a-z0-9_-]{0,24}(?:Id|ID|Key|[-_]id|[-_]key))$/.test(key);
  // Match business_number and kind_words on JSON keys only. A short serial
  // (No/Num) needs the same word boundary and exclusions as Number here.
  function numberKind(key) {
    if (!/(?:Number|No|Num|[-_](?:number|no|num))$/.test(key)) return;
    const words = key.replace(/([a-z])([A-Z])/g, '$1 $2').split(/[^a-zA-Z]+/);
    if (!/^(?:number|no|num)$/i.test(words.pop())) return;
    while (words.length) {
      const word = words.pop().toLowerCase().replace(/s+$/, '');
      if (word.length < 3 || /^(?:api|rest|data|value|service|get|set|save|query|list|update|delete|add|create|remove|find|search|fetch|load|put|post|submit)$/.test(word)) continue;
      if (/^(?:page|phone|telephone|mobile|fax|contact|line|row|sequence|street|house|card|account)$/.test(word)) return;
      return word;
    }
  }
  const identifier = value => {
    if (typeof value === 'number' && Number.isSafeInteger(value)) value = String(value);
    if (typeof value !== 'string' || value.length > 64 || sensitive.test(value)) return;
    // Ignore arbitrary text, long opaque tokens, contact details and unsafe numbers.
    if (/^(?:[0-9]{1,19}|[a-z][a-z0-9_-]{0,14}[-_]?[0-9]{1,16}|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})$/i.test(value)) return value;
  };
  let seq = 0, dirty = true, snapshot = new Map(), interaction;
  let scanCost = 0, interval = 0;
  const sent = new Map();

  // Structural hints stay in this document. Never put a URL, field or type
  // name on the wire. Unqualified controls need one unambiguous source.
  function collection(name) {
    if (typeof name !== 'string' || !/^[a-z][a-z_-]{0,47}$/i.test(name) || sensitive.test(name)) return;
    const kind = name.replace(/(?:Id|ID|Key|[-_](?:id|key))$/, '').toLowerCase().replace(/s$/, '');
    if (kind && !/^(?:id|uuid|pk|key|object|record|target|identifier|row|item|data|result|value|node|response|payload|list|api|rest|query|search|fetch|batch|page|all|byid)$/.test(kind)) return kind;
  }
  function routeKind(url) {
    const parts = url.pathname.split('/');
    for (let i = parts.length - 1; i > 0; i--) {
      const kind = collection(parts[i]);
      if (kind && !action(parts[i])) return kind;
    }
    return collection(url.searchParams.get('objectType')) || collection(url.searchParams.get('collection')) ||
      collection(url.searchParams.get('type'));
  }
  function bind(id, slot, hints, source, stamp) {
    const candidates = sources.get(id) || new Map();
    const previous = candidates.get(slot);
    if (previous?.seq >= stamp.seq || (stamp.prefetch && previous?.shown)) return;
    // Cached pages may return. On overflow keep an ambiguity marker so
    // dropping a candidate cannot make a different one appear unique.
    if (candidates.has(null)) return;
    if (candidates.size >= 4 && !previous) {
      candidates.clear();
      candidates.set(null, null);
    } else {
      // A save receipt may repeat the ID. Only an order list supplies a
      // fresh set of choices, with its own source and sequence window.
      if (source && previous?.source && previous.offer && !Object.hasOwn(hints, 'offer')) {
        hints.offer = previous.offer;
      }
      candidates.set(slot, {...hints, source, seq:stamp.seq, shown:false});
    }
    sources.delete(id);
    if (sources.size >= 512) sources.delete(sources.keys().next().value);
    sources.set(id, candidates);
    if (interaction?.item.object === id) interaction = undefined;
    dirty = true;
  }
  function resolve(id, kind) {
    const candidates = sources.get(id);
    if (!candidates) return {source:page};
    let match;
    for (const data of candidates.values()) {
      if (!data) return;
      const soleUntyped = candidates.size === 1 && !data.kind && !data.type;
      if (kind && !soleUntyped && data.kind !== kind && data.type !== kind) continue;
      if (match || !data.source || seq - data.seq >= sourceWindow) return;
      match = data;
    }
    return match;
  }

  // Keep only the closed set of references. Descriptions and permissions
  // belong to the gateway's origin evidence.
  function optionRefs(options) {
    if (!Array.isArray(options) || !options.length || options.length > 8) return;
    const refs = new Set();
    for (const option of options) {
      const op = option?.value;
      if (typeof op !== 'string' || !/^op_[0-9a-f]{16}$/.test(op) || refs.has(op)) return;
      refs.add(op);
    }
    return refs;
  }

  // Inspect only the structured JSON result already requested by the app.
  // The hook does not clone or consume streams. Sequence order beats arrival
  // order, and preloading cannot rebind a control already shown on this page.
  function remember(json, source, stamp, url) {
    if (seq - stamp.seq >= sourceWindow) return;
    const work = [[json, routeKind(url)]], seen = new Map();
    const orderList = localContext && Array.isArray(json.orders);
    const orders = orderList && json.orders.length <= maxControls ? new Set(json.orders) : undefined;
    // Distinct generic endpoints (e.g. /list and /query) are not refreshes
    // of each other. Skip dynamic paths and never retain query strings.
    const fallback = /^\/[a-z/_-]{0,96}$/i.test(url.pathname) && !sensitive.test(url.pathname) ?
      url.pathname : source;
    function index(id, primary, type, order) {
      const slot = (primary || fallback) + (type && type !== primary ? ':' + type : '');
      if (!seen.has(id)) seen.set(id, new Map());
      const rows = seen.get(id);
      const hints = {kind:primary, type};
      if (localContext && (rows.has(slot) || (orderList && !order && primary === 'order'))) hints.offer = null;
      else if (order) {
        const refs = optionRefs(order.options);
        hints.offer = refs ? {source, seq:stamp.seq, refs} : null;
      }
      rows.set(slot, hints);
    }
    let budget = 2048;
    for (let i = 0; i < work.length && budget > 0; i++) {
      const [row, parent, arrayKind] = work[i];
      if (!row || typeof row !== 'object') continue;
      const declared = collection(row.objectType);
      const kind = declared || parent;
      let primary, serial;
      for (const key in row) {
        if (--budget < 0) break;
        if (!Object.hasOwn(row, key) || key.length > 48 || sensitive.test(key)) continue;
        const value = row[key];
        if (value && typeof value === 'object') {
          if (work.length < 512) {
            const child = collection(key);
            const direct = Array.isArray(value) ? child : Array.isArray(row) ? arrayKind : undefined;
            work.push([value, child || kind, direct]);
          }
          continue;
        }
        if (typeof value !== 'string' && typeof value !== 'number') continue;
        // As in row_id, prefer a unique primary ID to a business serial.
        if (/^(?:id|uuid|guid|pk)$/i.test(key)) {
          primary = primary === undefined ? value : null;
          continue;
        }
        if (!idKey(key)) {
          const field = numberKind(key);
          if (!field) continue;
          serial = serial === undefined ? {field, key, value} : null;
          continue;
        }
        serial = null;
        const id = identifier(value);
        if (!id) continue;
        const field = collection(key);
        index(id, field || kind, field || declared ? undefined : collection(row.type),
          key === 'orderId' && orders?.has(row) ? row : undefined);
      }
      if (budget < 0) break;
      if (primary !== undefined) {
        // A generic "type" can distinguish rows on a shared endpoint, but
        // must not merge different collections that share a value like "pending".
        const id = identifier(primary);
        if (id) index(id, kind, declared ? undefined : collection(row.type));
      } else if (serial) {
        const id = identifier(serial.value);
        if (!id) continue;
        // Like resolve_row, qualify short serials by their direct named array.
        if (arrayKind && !declared && !collection(row.type) && !/number$/i.test(serial.key)) {
          index(id, arrayKind, serial.field);
        } else {
          index(id, serial.field);
        }
      }
    }
    // The wire can identify only (source, object). A mixed response remains
    // ambiguous even if a later request refreshes just one of its kinds.
    for (const [id, rows] of seen) {
      for (const [slot, hints] of rows) bind(id, slot, hints, rows.size === 1 ? source : undefined, stamp);
    }
  }

  const actions = [
    ['view', /^(?:view|read|show|open|details?|查看|详情|浏览)$/i],
    ['edit', /^(?:edit|save|update|modify|change|编辑|修改|保存|更新)$/i],
    ['delete', /^(?:delete|remove|删除|移除)$/i],
    ['approve', /^(?:approve|approval|审批|审核|通过|批准)$/i],
    ['export', /^(?:export|download|导出|下载)$/i],
    ['create', /^(?:create|add|new|创建|新增|新建)$/i],
  ];
  function action(text) {
    if (typeof text !== 'string' || text.length > 64) return;
    const word = text.trim().split(/[\s:_-]/, 1)[0];
    return actions.find(([,pattern]) => pattern.test(word))?.[0];
  }
  function link(el) {
    if (!el.matches('a[href]')) return;
    try {
      const url = new URL(el.getAttribute('href'), document.baseURI);
      if (url.origin !== location.origin || url.username || url.password || url.href.length > 2048 ||
          sensitive.test(url.pathname) || [...url.searchParams.keys()].some(key => sensitive.test(key))) return;
      const parts = url.pathname.split('/').filter(Boolean);
      const ids = new Set(parts.filter(p => !/^v\d+$/i.test(p)).map(identifier).filter(Boolean));
      let verb = parts.map(action).find(Boolean), kind = routeKind(url);
      for (const [key, value] of url.searchParams) {
        if (idKey(key) && identifier(value)) {
          const hint = collection(key);
          if (kind && hint && kind !== hint) return;
          kind ||= hint;
          ids.add(value);
        }
        if (['action','op','operation'].includes(key)) verb = action(value);
      }
      if (ids.size <= 1) return {id: ids.values().next().value, kind, verb};
    } catch { /* Unresolvable links are not observations. */ }
  }
  function controlAction(el, target) {
    if (el.matches('input:not([type=button],[type=submit]),textarea,select,[contenteditable=true],[role=textbox]')) {
      if (el.matches('input') && !['text','number','date','time','datetime-local','month','week'].includes(el.type)) return;
      if (sensitive.test([el.name, el.id, el.autocomplete].join(' '))) return;
      return 'edit';
    }
    for (const name of ['data-action','data-operation','aria-label','title','name']) {
      const verb = action(el.getAttribute(name));
      if (verb) return verb;
    }
    if (el.matches('input[type=button],input[type=submit]')) return action(el.getAttribute('value'));
    // Only a short label on a control can produce a canonical action. Never
    // include text, field values, HTML, URL or context in the wire record.
    const label = el.firstChild;
    const verb = action(label?.nodeType === Node.TEXT_NODE ? label.data : label?.firstChild?.data);
    return verb || target?.verb || (target?.id ? 'view' : undefined);
  }
  function objectIn(el) {
    for (let n = 0; el && n < 12; n++, el = el.parentElement) {
      let id, kind = collection(el.getAttribute('data-object-type'));
      for (let i = 0; i < Math.min(24, el.attributes.length); i++) {
        const attr = el.attributes[i];
        if (!attr.name.startsWith('data-') || !idKey(attr.name.slice(5))) continue;
        const value = identifier(attr.value);
        const hint = collection(attr.name.slice(5));
        if (!value || (id && value !== id) || (kind && hint && kind !== hint)) return null;
        id = value;
        kind ||= hint;
      }
      if (id) return {id, kind};
      if (el.matches('tr,[role=row],li,article')) {
        const rowId = /^(?:row|item|record|order)[-_](.+)$/i.exec(el.id);
        if (rowId && identifier(rowId[1])) return {id:rowId[1], kind};
        const cell = el.firstElementChild;
        if (cell?.matches('td,th,[role=cell],[role=gridcell]') && cell.childNodes.length === 1) {
          const number = cell.firstChild.data;
          if (typeof number === 'string' && number.length < 32 && sources.has(number.trim())) return {id:number.trim(), kind};
        }
        break;
      }
    }
  }
  function availability(el) {
    let disabled = el.matches(':disabled,[readonly],[aria-readonly=true]');
    let pending = false;
    const rect = el.getBoundingClientRect();
    if (!rect.width || !rect.height || document.visibilityState === 'hidden') return 'hidden';
    for (let i = 0; el; i++, el = el.parentElement) {
      if (i >= 32) return 'unknown';
      const style = getComputedStyle(el);
      if (el.matches('[hidden],[aria-hidden=true]') || style.visibility !== 'visible' ||
          style.display === 'none' || style.opacity === '0' || style.contentVisibility === 'hidden') return 'hidden';
      disabled ||= el.matches('[disabled],[inert],[aria-disabled=true]') || style.pointerEvents === 'none';
      pending ||= el.matches('[aria-busy=true]');
    }
    return pending ? 'unknown' : disabled ? 'disabled' : 'enabled';
  }

  const privatePhrase = /private|confidential|密码|口令|密钥|令牌|凭证|验证码|手机号|电话|邮箱|身份证|银行卡|账号|账户/i;
  function phrase(el, limit) {
    if (el.childNodes.length !== 1 || el.firstChild.nodeType !== Node.TEXT_NODE ||
        el.closest('[contenteditable],[role=textbox]') || el.isContentEditable) return;
    if (el.firstChild.length > limit) return;
    const text = el.firstChild.data.trim();
    if (!/[a-z\u3400-\u9fff]/i.test(text) || /[a-z]{25}|[^a-z\u3400-\u9fff ,.\-:;!?()，。、：；！？（）《》·]/i.test(text)) return;
    // A transfer verb in a sentence is not a field name. Keep the
    // sensitivity checks on the noun, and on every other occurrence.
    const letters = text.replace(/\bpass(?= (?:the|this|an?) [a-z]+ to )/gi, '')
      .replace(/[^a-z\u3400-\u9fff]/gi, '');
    if (!sensitive.test(letters) && !privatePhrase.test(letters)) return text;
  }

  function selectionFor(form, object, data) {
    if (form.elements.length > maxControls) return;
    const select = form.elements.namedItem('option');
    if (!(select instanceof HTMLSelectElement) || select.name !== 'option' || select.multiple ||
        select.closest('form') !== form || select.options.length > 8) return;
    const group = select.closest('fieldset');
    const legends = group?.querySelectorAll(':scope > legend');
    const buttons = [...form.elements].filter(el => el.type === 'submit');
    const button = buttons[0], option = select.options[select.selectedIndex];
    if (legends?.length !== 1 || group.closest('form') !== form || buttons.length !== 1 ||
        !(button instanceof HTMLButtonElement) || button.closest('fieldset') !== group || !option) return;
    const op = option.getAttribute('value');
    if (!data.offer.refs.has(op) || [...select.options].some(o => o !== option && o.getAttribute('value') === op)) return;
    for (const node of [form, group, legends[0], select, option, button]) {
      const ref = objectIn(node);
      if (ref?.id !== object || ref.kind !== 'order') return;
      for (const key of ['id','name','autocomplete']) {
        const attr = node.getAttribute(key);
        if (attr && (sensitive.test(attr) || privatePhrase.test(attr))) return;
      }
    }
    const label = phrase(button, 32), panel = phrase(legends[0], 48), hint = phrase(option, 96);
    if (!label || !panel || !hint || (option.hasAttribute('label') && option.label !== hint)) return;
    const states = [availability(select), availability(button)];
    if (option.matches(':disabled,[aria-disabled=true]')) states.push('disabled');
    if (option.matches('[hidden],[aria-hidden=true]')) states.push('hidden');
    const state = ['hidden','disabled','unknown','enabled'].find(s => states.includes(s));
    if (state === 'enabled' || state === 'disabled') data.shown = true;
    return {source:data.offer.source, object, action:'option', state, selection:{op, label, panel, hint}};
  }

  // selectedIndex can change silently between two requests, even in the
  // same task. Read live controls each time and keep choices out of sent.
  function selections() {
    const forms = new Map(), entries = [];
    if (!sources.size || document.forms.length > maxControls) return entries;
    const active = document.activeElement?.closest('form');
    for (const form of document.forms) {
      const object = identifier(form.getAttribute('data-order-id'));
      if (object) forms.set(object, forms.has(object) ? null : form);
    }
    for (const [object, form] of forms) {
      if (!form || (entries.length >= maxItems && form !== active)) continue;
      const data = resolve(object, 'order');
      if (!data?.offer || seq - data.offer.seq >= sourceWindow) continue;
      const item = selectionFor(form, object, data);
      if (!item) continue;
      const entry = [object + ':option', item];
      if (form === active) entries.unshift(entry);
      else entries.push(entry);
    }
    return entries;
  }

  const controls = 'button,a[href],input,textarea,select,[contenteditable=true],[role=button],[role=link],[role=menuitem],[role=textbox],[data-action],[data-operation]';
  function itemFor(el, menus) {
    if (localContext && el.matches('form[data-order-id] select[name=option]')) return;
    const target = link(el);
    if (el.matches('a[href]') && !target) return;
    const verb = controlAction(el, target);
    if (!verb) return;
    const row = objectIn(el);
    if (row === null) return;
    const menu = el.closest('[role=menu]');
    const ref = row || (menu ? menus.get(menu.id) : undefined);
    if (ref === null || (ref && target?.id && target.id !== ref.id)) return;
    if (ref?.kind && target?.id && target.kind && ref.kind !== target.kind) return;
    const object = ref?.id || target?.id;
    if (!object) return;
    const data = resolve(object, ref?.kind || (target?.id && target.kind));
    if (!data) return;
    const state = availability(el);
    if (state === 'enabled' || state === 'disabled') data.shown = true;
    return {source: data.source, object, action: verb, state};
  }

  const mark = () => { dirty = true; };
  const routeChanged = () => {
    sent.clear();
    interaction = undefined;
    mark();
  };
  const observer = new MutationObserver(mark);
  observer.observe(document, {subtree:true, childList:true, attributes:true, characterData:true});
  for (const name of ['hashchange','popstate','pageshow']) addEventListener(name, routeChanged, true);
  for (const method of ['pushState', 'replaceState']) {
    const original = history[method];
    history[method] = function(...args) {
      const result = original.apply(this, args);
      routeChanged();
      return result;
    };
  }
  for (const name of ['resize','visibilitychange','transitionend','animationend']) {
    addEventListener(name, mark, true);
  }
  for (const name of ['click','keydown','submit']) {
    addEventListener(name, event => {
      if (!event.isTrusted || (name === 'keydown' && !['Enter',' '].includes(event.key))) return;
      const el = event.composedPath().find(node => node instanceof Element && node.matches(controls));
      interaction = undefined;
      if (!el) return;
      // A menu may unmount before its handler starts the request. Capture
      // only the associated control while the original row is still present.
      try {
        const item = itemFor(el, el.closest('[role=menu]') ? scan() : new Map());
        if (item) interaction = {item, at:performance.now()};
      } catch {}
      mark();
    }, true);
  }
  function scan() {
    const found = new Map(), menus = new Map(), nodes = [];
    const walker = document.createTreeWalker(document, NodeFilter.SHOW_ELEMENT);
    for (let i = 0; i < 4096 && nodes.length < maxControls; i++) {
      const el = walker.nextNode();
      if (!el) break;
      scanCost++;
      if (el.matches('[aria-controls][aria-expanded=true]')) {
        const key = el.getAttribute('aria-controls');
        if (key.length < 64) menus.set(key, menus.has(key) ? null : objectIn(el));
      }
      if (el.matches(controls)) nodes.push(el);
    }
    for (const el of nodes) {
      scanCost += 16;
      const item = itemFor(el, menus);
      if (!item) continue;
      const key = item.object + ':' + item.action;
      const other = found.get(key);
      // The edge accepts one entry per (object, action). Only an explicitly
      // selected control can break a tie between distinct response IDs.
      if (other === null || (other && other.source !== item.source)) {
        found.set(key, null);
        continue;
      }
      if (other && other.state !== item.state) {
        if (item.state === 'hidden') continue;
        if (other.state !== 'hidden') item.state = 'unknown';
      }
      found.set(key, item);
    }
    for (const [key, item] of found) if (!item) found.delete(key);
    for (const key of sent.keys()) if (!found.has(key)) sent.delete(key);
    snapshot = found;
    dirty = false;
    return menus;
  }

  // Coalesce DOM changes until actual traffic. Metadata-only reports still
  // link fresh origin responses to this document. No separate reporting IO.
  function report(prefetch) {
    if (seq >= 0xffffffff) return;
    const now = performance.now();
    if (now - interval >= 250) { scanCost = 0; interval = now; }
    const current = interaction && now - interaction.at < 1000 && interaction.item;
    if (observer.takeRecords().length) dirty = true;
    if (dirty && (current || scanCost < 16384)) scan();
    interaction = undefined;
    const stamp = {v:1, page, seq:++seq, prefetch, items:[]};
    const encode = value => encodeURIComponent(JSON.stringify(value));
    let size = encode(stamp).length;
    const entries = dirty ? [] : [...snapshot];
    if (localContext) entries.unshift(...selections());
    const preferred = current && current.object + ':' + current.action;
    if (preferred) {
      const observed = snapshot.get(preferred);
      entries.unshift([preferred, observed?.source === current.source ? observed : current]);
    }
    for (const [key, item] of entries) {
      if (key === preferred && stamp.items.length) continue;
      const bindings = sources.get(item.object);
      if (item.source !== page && (!bindings || ![...bindings.values()].some(binding => {
        const ref = item.selection ? binding?.offer : binding;
        return ref?.source === item.source && seq - ref.seq < sourceWindow;
      }))) continue;
      const signature = item.source + ':' + item.state;
      if (!item.selection && sent.get(key) === signature && key !== preferred) continue;
      if (stamp.items.length >= maxItems) break;
      size += encode(item).length + (stamp.items.length ? 3 : 0); // %2C
      if (size > maxBytes) break;
      stamp.items.push(item);
      if (!item.selection && snapshot.has(key)) sent.set(key, signature);
    }
    return {encoded:encode(stamp), stamp:{seq, prefetch}};
  }

  function local(url) {
    if (!(typeof url === 'string' || url instanceof URL)) return;
    const parsed = new URL(url, document.baseURI);
    if (parsed.origin !== location.origin || !/^https?:$/.test(parsed.protocol) || parsed.username || parsed.password ||
        parsed.pathname.startsWith('/_xshield/') || parsed.href.length > 4096 ||
        [...parsed.searchParams.keys()].some(key => /sign(?:ature)?$|credential|access[-_]?key/i.test(key))) return;
    return parsed;
  }
  const skip = name => /signature|digest|^x-xshield-page$|^range$|^if-range$|^x-amz-|^x-goog-|^x-sign$/i.test(name);
  const background = (url, hint) => /(?:^|[ ,;])prefetch(?:$|[ ,;])/i.test(hint || '') ||
    /^(1|true)$/i.test(url.searchParams.get('prefetch')) || url.searchParams.get('purpose') === 'prefetch';
  const jsonType = type => /^application\/(?:[\w.+-]+\+)?json(?:\s*;|$)/i.test(type || '');
  function readJson(value, id, stamp, url) {
    // Some adapters ask for a JSON response as text. Inspect only bounded
    // application/json, synchronously discard the decoded tree after indexing.
    if (typeof value === 'string') {
      if (value.length > 262144) return;
      value = JSON.parse(value);
    }
    if (value && typeof value === 'object') remember(value, id, stamp, url);
  }
  function track(response, stamp) {
    const url = local(response.url);
    if (!response.ok || !url || !jsonType(response.headers.get('content-type'))) return;
    const source = response.headers.get('X-Xshield-Request-Id');
    if (!requestId.test(source)) return;
    for (const method of ['json','text']) {
      const parse = response[method];
      Object.defineProperty(response, method, {configurable:true, writable:true, value:function(...args) {
        const result = parse.apply(this, args);
        if (this !== response) return result;
        return result.then(value => {
          try {
            if (method === 'text' || typeof value === 'object') readJson(value, source, stamp, url);
          } catch {}
          return value;
        });
      }});
    }
  }
  const fetch = window.fetch;
  window.fetch = function(input, init) {
    let next = init, event;
    try {
      const request = input instanceof Request ? input : undefined;
      const url = local(request?.url ?? input);
      const mode = init?.mode ?? request?.mode;
      if (url && !init?.integrity && !request?.integrity && (!mode || ['cors','same-origin'].includes(mode))) {
        const headers = new Headers(init?.headers ?? request?.headers);
        if (![...headers.keys()].some(skip)) {
          event = report(background(url, headers.get('purpose') || headers.get('x-purpose')));
          if (event) {
            headers.set(header, event.encoded);
            next = {...init, headers, mode:'same-origin'};
          }
        }
      }
    } catch { event = undefined; next = init; }
    const result = fetch.call(this, input, next);
    if (!event) return result;
    return result.then(response => {
      try { track(response, event.stamp); } catch {}
      return response;
    });
  };

  // XHR automatically follows redirects. Require an existing same-origin
  // connect policy before adding any report to an XHR.
  if (tag.dataset.xhr !== 'self') return;
  const proto = XMLHttpRequest.prototype;
  const {open, setRequestHeader, send} = proto;
  const requests = new WeakMap();
  proto.open = function(method, url, ...args) {
    requests.delete(this);
    const result = open.call(this, method, url, ...args);
    try {
      const target = args.length <= 1 && local(url);
      if (target) requests.set(this, {url:target, prefetch:background(target)});
    } catch {}
    return result;
  };
  proto.setRequestHeader = function(name, value) {
    const result = setRequestHeader.call(this, name, value);
    const state = requests.get(this);
    if (state) {
      if (typeof name !== 'string' || skip(name)) requests.delete(this);
      else if (/^(?:x-)?purpose$/i.test(name)) state.prefetch ||= background(state.url, value);
    }
    return result;
  };
  proto.send = function(...args) {
    const state = requests.get(this);
    requests.delete(this);
    try {
      const event = state && report(state.prefetch);
      if (event) {
        setRequestHeader.call(this, header, event.encoded);
        const ready = () => {
          if (this.readyState !== 4 && this.readyState !== 1) return;
          this.removeEventListener('readystatechange', ready, true);
          try {
            const url = local(this.responseURL);
            if (this.readyState !== 4 || this.status < 200 || this.status >= 300 ||
                !['json','','text'].includes(this.responseType) || !url ||
                !jsonType(this.getResponseHeader('Content-Type'))) return;
            const id = this.getResponseHeader('X-Xshield-Request-Id');
            if (requestId.test(id) && (this.responseType !== 'json' || typeof this.response === 'object')) {
              readJson(this.response, id, event.stamp, url);
            }
          } catch {}
        };
        this.addEventListener('readystatechange', ready, true);
      }
    } catch { /* Preserve the application's send. */ }
    return send.apply(this, args);
  };
})();
