// Opt-in page observations. Only the gateway can associate a response and an
// object with the current login. The DOM supplies candidate controls, not grants.
(() => {
  'use strict';
  const tag = document.currentScript;
  const page = tag?.dataset.page;
  const requestId = /^req_(?!0{32}$)[0-9a-f]{32}$/;
  if (tag?.dataset.business !== '1' || !requestId.test(page) ||
      tag.src !== location.origin + '/_xshield/visitor-v1.js') return;
  // Observe frames of the site itself, never a page that another site embeds.
  try {
    for (let view = window; view !== window.top; view = view.parent) {
      if (view.parent.location.origin !== location.origin) return;
    }
  } catch { return; }

  const header = 'X-Xshield-Page';
  const cookieSet = Object.getOwnPropertyDescriptor(Document.prototype, 'cookie').set;
  // Front-end canary. Page code writes the DOM through the calls wrapped
  // below. A control that becomes usable through any other write was changed
  // from developer tools, the console or a userscript. This only observes:
  // nothing is blocked and the page behaves the same.
  const later = setTimeout.bind(window), micro = queueMicrotask.bind(window);
  const capture = () => {
    const limit = Error.stackTraceLimit;
    Error.stackTraceLimit = 100;
    const trace = new Error();
    Error.stackTraceLimit = limit;
    return trace;
  };
  // Old pages run strings through javascript: links and timers. Their stacks
  // look like the console's, so those are not judged.
  let linkRun = 0;
  // The outermost frame says who started the work: a console expression that
  // calls a page function still ends in the console. A stack with no script
  // frame at all is left unjudged.
  const fromPage = stack => {
    const frames = String(stack).split('\n').filter(line => /:\d+/.test(line) &&
      !line.includes(tag.src) && !/\((?:index \d+|native)\)|\(<anonymous>\)$/.test(line));
    if (!frames.length) return true;
    const first = frames[frames.length - 1];
    return /(?:https?|blob|webpack[\w-]*):/.test(first) ||
      (performance.now() < linkRun && !/-extension:/.test(first));
  };
  let writes = new Map(), due = false;
  // The page's writes are read as soon as its code is done. This is queued ahead
  // of what tells the observers, so an extension that answers the page at once
  // has not done so yet, and is not taken for the page when it does.
  function soon() {
    if (due) return;
    due = true;
    micro(() => {
      try { catchUp(); } catch {}
      writes = new Map();
      due = false;
    });
  }
  // `judged` asks for the caller's stack. Writes that cannot make a control
  // usable are only noted, because taking a stack costs time.
  function wrote(node, what, judged = true) {
    if (!node) return;
    // Nothing is observed on a detached node; attaching it is its own write.
    // One that was on the page before may come back.
    if (node.isConnected === false) {
      if (judged && (usable.has(node) || heard.has(node)) && !fromPage(capture().stack)) taint(node, 'script');
      return;
    }
    let seen = writes.get(node);
    if (!seen) writes.set(node, seen = new Map());
    if (!seen.get(what)) seen.set(what, judged ? capture() : null);
    soon();
  }
  // What was taken off the page so far, in the changes being read.
  const adrift = new Set();
  function* inOrder(records) {
    try {
      for (const record of records) {
        yield record;
        if (record.type !== 'childList') continue;
        for (const node of record.removedNodes) adrift.add(node);
        if (adrift.size) for (const node of record.addedNodes) adrift.delete(node);
      }
    } finally { adrift.clear(); }
  }
  function foreign(node, what) {
    // Who puts a node back, by itself or in a new box, answers for what was done
    // to it off the page.
    for (let el = adrift.size && node; el; el = el.parentNode) {
      if (!adrift.has(el)) continue;
      if (!el.isConnected) return;
      for (what = 'children', node = el.parentNode; node && !writes.get(node)?.has(what);) node = node.parentNode;
      break;
    }
    const seen = writes.get(node);
    if (!seen?.has(what)) return 'dom_edit';
    const write = seen.get(what);
    return !write || fromPage(write.stack) ? undefined : 'script';
  }
  const gates = ['disabled', 'hidden', 'readonly', 'aria-disabled', 'aria-hidden', 'aria-readonly', 'aria-busy',
    'inert', 'class', 'style'];
  // What a control is told to do, and the words it is known by.
  const told = ['onclick', 'name', 'value', 'type', 'formaction', 'href', 'title', 'aria-label', 'action', 'method'];
  // Attributes that say which records are picked and whether they can be acted on.
  const picks = ['class', 'aria-selected', 'aria-checked', 'checked', 'selected', 'value', 'disabled',
    'aria-disabled', 'hidden', 'readonly'];
  const rows = 'tr,[role=row],li,article', cells = 'td,th,[role=cell],[role=gridcell]';
  // Where a button finds what it acts on.
  const subjects = rows + ',button,a,input,select,textarea,[role=button],[role=menuitem],[role=switch],' +
    '[role=checkbox],[role=option]';
  // Set once something other than the page's code or the person has changed
  // what a button would act on. It holds until the page is loaded again.
  let touched = false;
  function attribute(node, name) {
    name = String(name).toLowerCase();
    if (gates.includes(name) || told.includes(name) || picks.includes(name) || name === 'id' ||
        name === 'contenteditable' || name.startsWith('data-')) wrote(node, name);
  }
  function method(type, name, note) {
    const original = type?.prototype[name];
    if (typeof original !== 'function') return;
    type.prototype[name] = function(...args) {
      soon();
      try { note(this, args); } catch {}
      return original.apply(this, args);
    };
  }
  function setter(type, property, note) {
    const descriptor = type && Object.getOwnPropertyDescriptor(type.prototype, property);
    if (!descriptor?.set) return;
    Object.defineProperty(type.prototype, property, {...descriptor, set(value) {
      soon();
      try { note(this); } catch {}
      descriptor.set.call(this, value);
    }});
  }
  // Followed or not, what the page writes first in its turn has to be noticed:
  // a title, a picture, a tab index.
  const noticed = () => {};
  for (const name of Object.getOwnPropertyNames(window)) {
    if (!/^(?:Document|HTML\w*(?:Element|Collection))$/.test(name)) continue;
    for (const property of Object.keys(window[name].prototype)) {
      if (!/^(?:on|cookie$)/.test(property)) setter(window[name], property, noticed);
    }
  }
  for (const [type, names] of [[window.HTMLDialogElement, ['show', 'showModal', 'close']],
    [window.HTMLSelectElement, ['add', 'remove']], [window.HTMLOptionsCollection, ['add', 'remove']],
    [window.NamedNodeMap, ['setNamedItem', 'removeNamedItem']]]) {
    for (const name of names) method(type, name, noticed);
  }
  for (const name of ['setAttribute', 'removeAttribute', 'toggleAttribute']) {
    method(Element, name, (el, args) => attribute(el, args[0]));
  }
  method(Element, 'setAttributeNS', (el, args) => attribute(el, args[1]));
  method(Element, 'setAttributeNode', (el, args) => attribute(el, args[0]?.name));
  method(Element, 'removeAttributeNode', (el, args) => attribute(el, args[0]?.name));
  for (const type of [window.HTMLButtonElement, window.HTMLInputElement, window.HTMLSelectElement,
    window.HTMLTextAreaElement, window.HTMLFieldSetElement, window.HTMLOptionElement, window.HTMLOptGroupElement]) {
    setter(type, 'disabled', el => wrote(el, 'disabled'));
  }
  setter(window.HTMLInputElement, 'readOnly', el => wrote(el, 'readonly'));
  setter(window.HTMLTextAreaElement, 'readOnly', el => wrote(el, 'readonly'));
  setter(HTMLElement, 'hidden', el => wrote(el, 'hidden'));
  setter(HTMLElement, 'inert', el => wrote(el, 'inert'));
  setter(HTMLElement, 'contentEditable', el => wrote(el, 'contenteditable'));
  setter(Element, 'ariaDisabled', el => wrote(el, 'aria-disabled'));
  setter(Element, 'ariaHidden', el => wrote(el, 'aria-hidden'));
  setter(Element, 'ariaReadOnly', el => wrote(el, 'aria-readonly'));
  setter(Element, 'ariaBusy', el => wrote(el, 'aria-busy'));
  setter(Element, 'ariaSelected', el => wrote(el, 'aria-selected'));
  setter(Element, 'ariaChecked', el => wrote(el, 'aria-checked'));
  setter(window.HTMLInputElement, 'defaultChecked', el => wrote(el, 'checked'));
  setter(window.HTMLInputElement, 'defaultValue', el => wrote(el, 'value'));
  setter(window.HTMLOptionElement, 'defaultSelected', el => wrote(el, 'selected'));
  setter(Element, 'className', el => wrote(el, 'class'));
  setter(Element, 'id', el => { if (el.matches(rows)) wrote(el, 'id'); });
  setter(HTMLElement, 'title', el => wrote(el, 'title'));
  setter(Element, 'ariaLabel', el => wrote(el, 'aria-label'));
  for (const [property, name] of [['name', 'name'], ['type', 'type'], ['formAction', 'formaction']]) {
    setter(window.HTMLButtonElement, property, el => wrote(el, name));
    setter(window.HTMLInputElement, property, el => wrote(el, name));
  }
  // Old pages renumber a dynamic form's rows by rewriting a shared
  // control's own name or value rather than recreating it.
  setter(window.HTMLSelectElement, 'name', el => wrote(el, 'name'));
  setter(window.HTMLTextAreaElement, 'name', el => wrote(el, 'name'));
  setter(window.HTMLOptionElement, 'value', el => wrote(el, 'value'));
  setter(window.HTMLLIElement, 'value', el => wrote(el, 'value'));
  // A shared form's own name, action or method, as old pages rewrite before
  // submitting a row's delete or edit through the one form on the page.
  setter(window.HTMLFormElement, 'name', el => wrote(el, 'name'));
  setter(window.HTMLFormElement, 'action', el => wrote(el, 'action'));
  setter(window.HTMLFormElement, 'method', el => wrote(el, 'method'));
  setter(window.HTMLButtonElement, 'value', el => wrote(el, 'value'));
  // Elsewhere an input's value is what it holds now, not an attribute.
  setter(window.HTMLInputElement, 'value', el => {
    if (/^(?:button|submit|reset|image|hidden|checkbox|radio)$/.test(el.type)) wrote(el, 'value');
  });
  for (const name of ['href', 'protocol', 'host', 'hostname', 'port', 'pathname', 'search', 'hash']) {
    setter(window.HTMLAnchorElement, name, el => wrote(el, 'href'));
  }
  const owners = new WeakMap();
  const classList = Object.getOwnPropertyDescriptor(Element.prototype, 'classList');
  if (classList?.get) {
    Object.defineProperty(Element.prototype, 'classList', {...classList, get() {
      const tokens = classList.get.call(this);
      owners.set(tokens, this);
      return tokens;
    }});
    for (const name of ['add', 'remove', 'toggle', 'replace']) {
      method(window.DOMTokenList, name, tokens => wrote(owners.get(tokens), 'class'));
    }
    setter(window.DOMTokenList, 'value', tokens => wrote(owners.get(tokens), 'class'));
  }
  // A style assignment reaches no prototype, so the properties that decide
  // whether a control shows are redefined on each style object as it is read.
  const usability = ['display', 'visibility', 'opacity', 'pointer-events', 'content-visibility', 'cursor'];
  const layout = ['width', 'height', 'max-width', 'max-height', 'transform'];
  const styled = new WeakMap();
  // Last read as out of sight, in any of the ways `read` keeps.
  const unseen = el => ['hidden', 'concealed', 'unmasked'].includes(usable.get(el));
  const noteStyle = (declaration, name) => {
    const el = styled.get(declaration);
    // Any property can give a hidden control a box, so those are all judged.
    if (el) wrote(el, 'style', name === undefined || usability.includes(String(name)) || unseen(el));
    else if (declaration.parentRule) restyle(declaration.parentRule.parentStyleSheet);
  };
  // `owner` is the element whose inline style this is, when it is one.
  function redefine(declaration, owner) {
    if (owner) styled.set(declaration, owner);
    for (const name of [...usability, ...layout]) {
      const camel = name.replace(/-(\w)/g, (_, letter) => letter.toUpperCase());
      for (const key of new Set([name, camel])) {
        try {
          Object.defineProperty(declaration, key, {configurable:true, enumerable:true,
            get: () => declaration.getPropertyValue(name),
            set: value => { declaration.setProperty(name, value === null ? '' : value); }});
        } catch {}
      }
    }
  }
  const style = Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'style');
  const cssText = Object.getOwnPropertyDescriptor(CSSStyleDeclaration.prototype, 'cssText');
  // An attribute taken apart: each class, each property of a style as the
  // browser reads it, or the whole value.
  let spare;
  function partsOf(name, text) {
    if (name === 'class') return new Map((text || '').split(/\s+/).filter(Boolean).map(word => [word, '']));
    if (name !== 'style') return new Map(text === null ? [] : [[name, text]]);
    spare ||= style.get.call(document.implementation.createHTMLDocument('').createElement('i'));
    cssText.set.call(spare, text || '');
    return new Map([...spare].map(part => [part, spare.getPropertyValue(part) + '!' + spare.getPropertyPriority(part)]));
  }
  const differ = (a, b) => [...new Set([...a.keys(), ...b.keys()])].filter(key => a.get(key) !== b.get(key));
  // The page's own word on what something else changed: an attribute as it was
  // before, with what the page itself changed of it since. What reads as the
  // page had it again counts as never changed: a tool that takes a picture of
  // the page, or opens a window of its own, hides the rest for a moment.
  const kept = new WeakMap();
  const altered = (el, name) => !!kept.get(el)?.has(name);
  function keep(el, name, oldValue, cause) {
    let word = kept.get(el)?.get(name);
    const was = partsOf(name, oldValue), now = partsOf(name, el.getAttribute(name));
    if (!cause && (name === 'class' || name === 'style')) {
      for (const key of differ(was, now)) if (now.has(key)) word.set(key, now.get(key)); else word.delete(key);
    } else if (!cause) word = now;
    word ||= was;
    const left = differ(word, now);
    if (left.length) kept.set(el, (kept.get(el) || new Map()).set(name, word));
    else kept.get(el)?.delete(name);
    return {word, now, left};
  }
  // Boxes that something else brought, say the bubble of a translator or the
  // panel of a script, and what it took from its place, which stays the page's.
  const guests = new WeakMap(), pulled = new WeakSet();
  let hosting = false;
  // The one that an element is in, unless it stands among what the page shows
  // of its records or in one of its buttons.
  function guestOf(el) {
    let found;
    for (; hosting && el && !pulled.has(el); el = el.parentElement) if (guests.has(el)) found = el;
    return found?.parentElement?.closest(subjects + ',table,select') ? undefined : found;
  }
  if (style?.get) {
    Object.defineProperty(HTMLElement.prototype, 'style', {...style, get() {
      const declaration = style.get.call(this);
      if (!styled.has(declaration)) redefine(declaration, this);
      // Reading the object is how a page script reaches the other properties.
      wrote(this, 'style', unseen(this));
      return declaration;
    }, set(value) {
      wrote(this, 'style');
      style.set?.call(this, value);
    }});
  }
  const dataset = Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'dataset');
  if (dataset?.get) {
    Object.defineProperty(HTMLElement.prototype, 'dataset', {...dataset, get() {
      wrote(this, 'dataset');
      return dataset.get.call(this);
    }});
  }
  const typed = new WeakMap();
  for (const type of [HTMLElement, window.SVGElement]) {
    const map = type && Object.getOwnPropertyDescriptor(type.prototype, 'attributeStyleMap');
    if (!map?.get) continue;
    Object.defineProperty(type.prototype, 'attributeStyleMap', {...map, get() {
      const value = map.get.call(this);
      typed.set(value, this);
      return value;
    }});
  }
  for (const name of ['set', 'append', 'delete', 'clear']) {
    method(window.StylePropertyMap, name, map => {
      const el = typed.get(map);
      if (el) wrote(el, 'style');
      // A rule's map does not say which sheet it belongs to.
      else restyle();
    });
  }
  method(window.Animation, 'commitStyles', motion => wrote(motion.effect.target, 'style'));
  // Motion that the page's own code set going.
  const motions = new WeakSet(), {animate} = Element.prototype;
  if (animate) {
    Element.prototype.animate = function(...args) {
      const motion = animate.apply(this, args);
      if (!foreignRun && fromPage(capture().stack)) motions.add(motion);
      return motion;
    };
  }
  method(window.CSSStyleDeclaration, 'setProperty', (declaration, args) => noteStyle(declaration, args[0]));
  method(window.CSSStyleDeclaration, 'removeProperty', (declaration, args) => noteStyle(declaration, args[0]));
  setter(window.CSSStyleDeclaration, 'cssText', declaration => noteStyle(declaration));
  // What is put somewhere leaves where it was.
  const moved = args => { for (const part of args) if (part?.parentNode) wrote(part.parentNode, 'children'); };
  const children = (node, args = []) => { wrote(node, 'children'); moved(args); };
  // These can also insert beside the element, into its parent.
  const around = (node, args) => { children(node, args); wrote(node.parentNode, 'children'); };
  const beside = (node, args) => children(node.parentNode, args);
  method(Document, 'adoptNode', (document, args) => moved(args));
  for (const name of ['appendChild', 'insertBefore', 'replaceChild', 'moveBefore']) method(Node, name, children);
  for (const name of ['append', 'prepend', 'replaceChildren', 'setHTMLUnsafe', 'moveBefore']) {
    method(Element, name, children);
  }
  for (const name of ['insertAdjacentHTML', 'insertAdjacentElement']) method(Element, name, around);
  method(Node, 'removeChild', children);
  method(Element, 'remove', beside);
  // A table builds its own rows and cells.
  const sections = table => {
    for (const part of [table, table.tHead, table.tFoot, ...table.tBodies]) if (part) wrote(part, 'children');
  };
  for (const name of ['insertRow', 'deleteRow']) {
    method(window.HTMLTableElement, name, sections);
    method(window.HTMLTableSectionElement, name, children);
  }
  for (const name of ['insertCell', 'deleteCell']) method(window.HTMLTableRowElement, name, children);
  for (const name of ['createCaption', 'createTHead', 'createTFoot', 'createTBody', 'deleteCaption', 'deleteTHead',
    'deleteTFoot']) method(window.HTMLTableElement, name, children);
  for (const name of ['caption', 'tHead', 'tFoot']) setter(window.HTMLTableElement, name, children);
  method(Element, 'insertAdjacentText', around);
  // Text of a style element, of a row or of a control changed in place.
  const styleText = node => {
    if (node.parentNode?.nodeName === 'STYLE') wrote(node.parentNode, 'text');
    else if (node.parentElement?.closest(subjects)) wrote(node, 'text');
  };
  for (const name of ['appendData', 'insertData', 'deleteData', 'replaceData']) {
    method(window.CharacterData, name, styleText);
  }
  setter(window.CharacterData, 'data', styleText);
  const rewritten = node => {
    if (node.nodeName === 'STYLE' || (node.nodeType === 1 && (node.firstElementChild || node.closest(subjects)))) {
      wrote(node, 'children');
    }
    else styleText(node);
  };
  setter(Node, 'textContent', rewritten);
  setter(Node, 'nodeValue', rewritten);
  setter(HTMLElement, 'innerText', rewritten);
  // Some frameworks insert beside a comment or text anchor.
  for (const type of [Element, window.CharacterData]) {
    for (const name of ['replaceWith', 'before', 'after']) method(type, name, beside);
  }
  for (const name of ['insertNode', 'surroundContents', 'deleteContents', 'extractContents']) {
    method(window.Range, name, (range, args) => {
      const start = range.startContainer;
      moved(args);
      wrote(start, 'children');
      wrote(start.parentNode, 'children');
    });
  }
  setter(Element, 'innerHTML', el => wrote(el, 'children'));
  setter(Element, 'outerHTML', beside);
  setter(HTMLElement, 'outerText', beside);
  method(Element, 'setHTML', children);
  setter(Document, 'body', document => wrote(document.documentElement, 'children'));
  setter(window.Attr, 'value', attr => { if (attr.ownerElement) attribute(attr.ownerElement, attr.name); });

  document.addEventListener('click', event => {
    // A link with no real code (bare, `#`, `void(0)`) runs nothing, and opens
    // no window; one that does is given just long enough to finish running.
    const link = event.isTrusted && event.target.closest?.('a[href^="javascript:" i]');
    if (link && !bare(link)) linkRun = performance.now() + 50;
  }, true);
  // A listener or timer that something outside the page set up, the console
  // say, is outside the page when it runs, and so is what its promises go on
  // to do: a library that sends from one leaves only the page's own frames.
  let foreignRun = 0;
  // Outlasts the promise chain, and ends before the page's next listener.
  const settle = ticks => { if (ticks) micro(() => settle(ticks - 1)); else foreignRun--; };
  const asForeign = run => function(...args) {
    foreignRun++;
    try { return run.apply(this, args); } finally { settle(32); }
  };
  const acts = ['click', 'dblclick', 'contextmenu', 'mousedown', 'mouseup', 'pointerdown', 'pointerup',
    'keydown', 'keyup', 'input', 'change', 'submit', 'drop', 'dragend'];
  const standIns = new WeakMap();
  // A template builds a press out of a word, a picture or a cell by listening
  // on it itself, with nothing on the element a selector could find; see spot().
  const heard = new WeakSet();
  const {addEventListener: listen, removeEventListener: unlisten} = EventTarget.prototype;
  EventTarget.prototype.addEventListener = function(type, listener, ...rest) {
    let used = listener;
    try {
      if (acts.includes(type) && (typeof listener === 'function' || typeof listener?.handleEvent === 'function')) {
        if (!fromPage(capture().stack)) {
          used = standIns.get(listener) || asForeign(typeof listener === 'function' ? listener :
            event => listener.handleEvent(event));
          standIns.set(listener, used);
        } else if (/^(?:dbl)?click$|^(?:mouse|pointer)(?:down|up)$/.test(type) && this instanceof Element) heard.add(this);
      }
    } catch {}
    return listen.call(this, type, used, ...rest);
  };
  EventTarget.prototype.removeEventListener = function(type, listener, ...rest) {
    const used = listener && standIns.get(listener);
    if (used) unlisten.call(this, type, used, ...rest);
    return unlisten.call(this, type, listener, ...rest);
  };
  // Which box is ticked or which option chosen leaves no attribute behind.
  const meddle = () => { if (!touched && (foreignRun || !fromPage(capture().stack))) touched = true; };
  for (const [type, names] of [[window.HTMLInputElement, ['checked', 'indeterminate']],
    [window.HTMLOptionElement, ['selected']], [window.HTMLSelectElement, ['value', 'selectedIndex']]]) {
    for (const name of names) setter(type, name, meddle);
  }
  method(window.HTMLElement, 'click', meddle);
  // The address names records too.
  window.navigation?.addEventListener('navigate', event => { if (!event.userInitiated) meddle(); });
  for (const name of ['setTimeout', 'setInterval']) {
    const original = window[name];
    window[name] = function(handler, ...rest) {
      if (typeof handler === 'function' && (foreignRun || !fromPage(capture().stack))) handler = asForeign(handler);
      // A page's string is evaluated from here, so its frames name this script
      // and that run alone is left unjudged.
      if (typeof handler === 'string' && fromPage(capture().stack)) {
        const code = handler;
        handler = () => { (0, eval)(code); };
      }
      return original.call(window, handler, ...rest);
    };
  }
  // Sheets the page changes in place. Replacing a style element's text makes a
  // new sheet; only the Styles panel changes a sheet without any of these.
  const sheetRules = new WeakMap(), written = new Set();
  let writtenAll = false, relearn = 0;
  // The page's rules about what is in sight, and the sheets they were read from.
  let sightRules, sightOf;
  // Sheets, and the elements that hold them, that something other than the
  // page put here or changed. What they say is not the page's word.
  const strange = new WeakSet();
  const rulesOf = sheet => {
    // Switching a sheet off, or to other media, shows what its rules hid.
    let text = sheet.disabled + ' ' + sheet.media?.mediaText;
    try { for (const rule of sheet.cssRules) text += rule.cssText; } catch { return; }
    return text;
  };
  const sheets = () => [...document.styleSheets, ...(document.adoptedStyleSheets || [])];
  // A sheet that no element holds and that the page never wrote.
  const elsewhere = sheet => !sheet.ownerNode && !writtenAll && !written.has(sheet) && !sheetRules.has(sheet);
  // Set when code outside the page wrote a stylesheet.
  let outside = false;
  // A media list does not say which sheet it belongs to.
  function restyle(sheet) {
    sightOf = sightSeen = undefined;
    for (const [holder, known] of words) if (!sheet || holder === (sheet.ownerNode || sheet)) known.like = [];
    if (writtenAll || (sheet && written.has(sheet))) return;
    if (!fromPage(capture().stack)) {
      outside = true;
      if (sheet) strange.add(sheet);
      return;
    }
    if (sheet) written.add(sheet);
    else writtenAll = true;
    relearn ||= later(() => {
      for (const changed of writtenAll ? sheets() : written) sheetRules.set(changed, rulesOf(changed));
      written.clear();
      writtenAll = false;
      relearn = 0;
    }, 200);
  }
  // Records every sheet as it reads now. Returns whether one seen before reads
  // differently without the page having written it, or a new one came from
  // elsewhere.
  function learnRules() {
    let found;
    for (const sheet of sheets()) {
      const text = rulesOf(sheet), before = sheetRules.get(sheet);
      const other = before !== undefined && before !== text && !writtenAll && !written.has(sheet) ? 'changed' :
        elsewhere(sheet) && 'added';
      if (other) strange.add(sheet);
      if (other && found !== 'changed') found = other;
      sheetRules.set(sheet, text);
    }
    return found;
  }
  for (const [type, names] of [[window.CSSStyleSheet, ['insertRule', 'deleteRule', 'addRule', 'removeRule', 'replace', 'replaceSync']],
    [window.CSSGroupingRule, ['insertRule', 'deleteRule']], [window.CSSKeyframesRule, ['appendRule', 'deleteRule']]]) {
    for (const name of names) method(type, name, target => restyle(target.parentStyleSheet || target));
  }
  setter(window.StyleSheet, 'disabled', sheet => restyle(sheet));
  setter(window.HTMLStyleElement, 'disabled', el => restyle(el.sheet));
  setter(window.HTMLStyleElement, 'media', el => restyle(el.sheet));
  setter(window.HTMLLinkElement, 'media', el => restyle(el.sheet));
  setter(window.HTMLLinkElement, 'href', el => wrote(el, 'href'));
  // Switching a link off removes its sheet, so the element's record decides.
  setter(window.HTMLLinkElement, 'disabled', el => wrote(el, 'disabled'));
  for (const name of ['appendMedium', 'deleteMedium']) method(window.MediaList, name, () => restyle());
  setter(window.MediaList, 'mediaText', () => restyle());
  setter(window.CSSStyleRule, 'selectorText', rule => restyle(rule.parentStyleSheet));
  // Whether a control is in sight is for the page to say: by an element's own
  // style and the rules of its sheets, read again once a sheet has come, gone
  // or changed. Where nobody can tell, the page is not doubted.
  const sight = {display: 'none', visibility: 'hidden', opacity: '0', 'content-visibility': 'hidden'};
  // And whether the pointer reaches it, or turns into a stop sign there.
  const decisive = {...sight, 'pointer-events': 'none', cursor: 'not-allowed'};
  const declared = /(?:^|;)\s*(display|visibility|opacity|content-visibility|pointer-events|cursor|animation(?:-name)?)\s*:([^;]*)/gi;
  const saying = (property, value, strong) => ({property, strong, hides: property === 'opacity' ?
    parseFloat(value) <= 0 : property === 'animation-name' ? value !== 'none' && value : value.toLowerCase() === decisive[property], vague: /^(?:inherit|unset|revert|revert-layer)$|var\(/i.test(value)});
  // Each of these that an element's own style sets. Read from the text: asking
  // the object would redefine a dozen properties on it.
  function inlineSight(style, property) {
    let last;
    for (const [, name, text] of (style || '').matchAll(declared)) {
      const strong = /!\s*important/i.test(text);
      if (name.toLowerCase().replace(/^animation$/, 'animation-name') === property && (strong || !last?.strong)) last = saying(property, text.replace(/!.*/, '').trim(), strong);
    }
    return last;
  }
  // The end of a string, a bracket or an escape that starts here.
  function past(text, i) {
    const open = text[i];
    if (open === '\\') return i + 2;
    if (open === '"' || open === "'") {
      for (i++; i < text.length && text[i] !== open; i++) if (text[i] === '\\') i++;
    } else if (open === '(' || open === '[') {
      for (i++; i < text.length && text[i] !== ')' && text[i] !== ']';) i = past(text, i);
    }
    return i + 1;
  }
  function split(text, at) {
    const parts = [];
    let from = 0;
    for (let i = 0; i < text.length; i = past(text, i)) if (at.test(text[i])) { parts.push(text.slice(from, i)); from = i + 1; }
    return [...parts, text.slice(from)].map(part => part.trim()).filter(Boolean);
  }
  // How much a selector weighs. `:is`, `:not` and `:has` weigh as much as the
  // heaviest they hold, and `:where` weighs nothing.
  const heaviest = text => Math.max(0, ...split(text, /,/).map(weight));
  function weight(text) {
    const word = /(?:\\[^]|[\w-]|[^\x00-\x7f])+/y;
    let sum = 0;
    for (let i = 0; i < text.length;) {
      const mark = text[i], twice = mark === ':' && text[i + 1] === ':';
      if (mark === '[') { sum += 1e3; i = past(text, i); continue; }
      word.lastIndex = i + (twice ? 2 : /[#.:]/.test(mark) ? 1 : 0);
      const name = word.exec(text)?.[0];
      if (!name) { i++; continue; }
      i = word.lastIndex;
      const end = text[i] === '(' ? past(text, i) : i, held = text.slice(i + 1, end - 1);
      i = end;
      if (mark === '#') sum += 1e6;
      else if (mark === '.') sum += 1e3;
      else if (mark !== ':' || twice) sum += 1;
      else if (/^(?:is|not|has)$/i.test(name)) sum += heaviest(held);
      else if (!/^where$/i.test(name)) sum += 1e3 + (/^nth-/i.test(name) ? heaviest(held.split(/\sof\s/i)[1] || '') : 0);
    }
    return sum;
  }
  // What an element needs to have for a selector to meet it.
  function keyOf(selector) {
    const last = (split(selector, /[\s>+~]/).pop() || '').replace(/[[(][^]*[\])]/, '');
    const [, mark = '', name] = /([#.])((?:[\w-]|[^\x00-\x7f])+)(?!\\)/.exec(last) || [];
    return last.includes('\\') ? '*' : name ? mark + name.toLowerCase() : /^[\w-]+/.exec(last)?.[0].toLowerCase() || '*';
  }
  const styleOf = window.CSSStyleRule && Object.getOwnPropertyDescriptor(CSSStyleRule.prototype, 'style')?.get;
  // Nobody works on paper: what a rule does to the print view is no word on
  // what the page shows.
  const printed = matchMedia('print');
  // There the two words trade places, so the rest of a query still counts.
  const applies = media => !media || matchMedia(!printed.matches ? media :
    media.replace(/\b(?:print|screen)\b/gi, word => /^p/i.test(word) ? 'screen' : 'print')).matches;
  const kindOf = (rule, name) => !!window[name] && rule instanceof window[name];
  // What one sheet says about that.
  let serial = 0;
  function wordsIn(sheet) {
    const found = [];
    const read = (rules, around, media, layer, doubt) => {
      for (const rule of rules) {
        const ruled = kindOf(rule, 'CSSStyleRule'), bare = kindOf(rule, 'CSSNestedDeclarations');
        const medium = rule.media?.mediaText, layered = kindOf(rule, 'CSSLayerBlockRule') ? rule.name : rule.layerName;
        const selector = ruled ? rule.selectorText.replaceAll('&', ':is(' + around + ')') : around, order = serial++;
        if (ruled || bare) {
          const style = ruled ? styleOf.call(rule) : rule.style;
          for (const property of [...Object.keys(decisive), 'animation-name']) {
            const value = style.getPropertyValue(property) || (property === 'animation-name' && style.getPropertyValue('animation'));
            for (const part of value ? split(selector, /,/) : []) {
              found.push({...saying(property, value, !!style.getPropertyPriority(property)), key: keyOf(part),
                selector: part, weight: weight(part), order, media, layer, doubt});
            }
          }
        } else if (kindOf(rule, 'CSSStartingStyleRule') || (kindOf(rule, 'CSSSupportsRule') && !CSS.supports(rule.conditionText))) continue;
        read(rule.styleSheet?.cssRules || rule.cssRules || [], selector, medium ? [...media, medium] : media,
          layered === undefined || layered === null ? layer : layer + '/' + (layered || order),
          doubt || kindOf(rule, 'CSSContainerRule') || kindOf(rule, 'CSSScopeRule'));
      }
    };
    read(sheet.cssRules, ':root', [sheet.media?.mediaText || ''], '', false);
    return found;
  }
  // By the element that holds the sheet. One that something other than the page
  // changed, switched off or took away still says what the page had in it, and
  // one that something else brought says nothing.
  let words = new Map();
  const brought = sheet => strange.has(sheet) || strange.has(sheet.ownerNode);
  // Whether the page's sheets can be read, as they are now. Looked at once in
  // a turn: nobody else's code runs in between.
  let sightSeen;
  function readSight() {
    if (sightSeen !== undefined) return sightSeen;
    queueMicrotask(() => { sightSeen = undefined; });
    try {
      const all = sheets();
      for (const sheet of all) if (elsewhere(sheet)) strange.add(sheet);
      const like = all.map(sheet => brought(sheet) ? [sheet] : [sheet, sheet.disabled, sheet.media?.mediaText, sheet.cssRules.length]);
      const now = like.flat(), same = (a, b) => a?.length === b.length && b.every((part, i) => part === a[i]);
      if (same(sightOf, now)) return sightSeen = true;
      const next = new Map();
      all.forEach((sheet, i) => {
        const holder = sheet.ownerNode || sheet;
        let known = words.get(holder);
        if (!brought(sheet) && !same(known?.like, like[i])) {
          if (known?.like[0] !== sheet || writtenAll || written.has(sheet) || !sheetRules.has(sheet) || sheetRules.get(sheet) === rulesOf(sheet)) {
            if (loaded && !sheetRules.has(sheet)) sheetRules.set(sheet, rulesOf(sheet));
            known = {like: like[i], rules: sheet.disabled ? [] : wordsIn(sheet)};
          } else strange.add(sheet);
        }
        if (known) next.set(holder, known);
      });
      // What was taken away keeps its place among the others.
      const held = [...next.keys()];
      let before;
      for (const [holder, known] of words) {
        if (!next.has(holder)) {
          if (!strange.has(holder)) continue;
          held.splice(held.indexOf(before) + 1, 0, holder);
          next.set(holder, known);
        }
        before = holder;
      }
      words = new Map(held.map(holder => [holder, next.get(holder)]));
      sightRules = new Map();
      held.forEach((holder, place) => {
        for (const rule of words.get(holder).rules) {
          rule.place = place;
          if (sightRules.has(rule.key)) sightRules.get(rule.key).push(rule); else sightRules.set(rule.key, [rule]);
        }
      });
      sightOf = now;
      return sightSeen = true;
    } catch { return sightSeen = false; }
  }
  // Which of the rules that meet an element decides, and what it says: that it
  // is hidden or shown, nothing, or nothing that can be told here.
  function decide(rules, own) {
    let top = rules.filter(rule => rule.strong);
    if (!top.length && own) top = [own];
    // A layer gives way to what is in none, unless it insists.
    else if (top.some(rule => rule.layer)) top = top.filter(rule => rule.layer);
    if (!top.length) top = rules.filter(rule => !rule.layer);
    if (!top.length) top = [...rules];
    if (!top.length) return '';
    const [first] = top.sort((a, b) => b.weight - a.weight || b.place - a.place || b.order - a.order);
    // Which of two layers comes later is not worked out.
    if (first.vague || top.some(rule => rule.layer !== first.layer && (rule.vague || rule.hides !== first.hides))) return 'unsure';
    return typeof first.hides === 'string' ? first.hides : first.hides ? 'hidden' : 'shown';
  }
  // What the page itself says about a box. `pointed`: once the pointer is on it.
  // `alone`: whatever something else has written into its style since.
  function said(box, property, pointed, alone) {
    const word = alone && kept.get(box)?.get('style');
    const own = !word ? inlineSight(box.getAttribute('style'), property) :
      word.has(property) ? saying(property, ...word.get(property).split('!')) : undefined;
    if (own?.strong) return decide([], own);
    if (!readSight()) return 'unsure';
    const met = [];
    // Old pages match their classes in any case. A form's field named `id`
    // stands in front of its `id` property.
    for (const key of ['*', box.localName, '#' + box.getAttribute('id'), ...[...box.classList].map(name => '.' + name)]) {
      for (const rule of sightRules.get(key.toLowerCase()) || []) {
        if (rule.property !== property || !rule.media.every(applies)) continue;
        try { if (box.matches(pointed ? rule.selector.replaceAll(':hover', ':is(*)') : rule.selector)) met.push(rule); } catch {}
      }
    }
    // What may not apply at all must not change the answer.
    const sure = decide(met.filter(rule => !rule.doubt), own);
    return met.every(rule => !rule.doubt || decide([rule]) === sure) ? sure : 'unsure';
  }
  // Whether the page itself keeps this out of sight.
  function putAway(el, alone) {
    if (el.closest('[hidden],dialog:not([open]),[popover],details:not([open])')) return true;
    for (let box = el; box; box = box.parentElement) {
      const now = getComputedStyle(box);
      for (const property in sight) {
        if (now.getPropertyValue(property) === sight[property] &&
            (['hidden', 'unsure'].includes(said(box, property, false, alone)) || moving(box, property, alone))) return true;
      }
    }
    return false;
  }
  // Whether the page itself moves this property of a box, which may end up
  // unlike what its rules say: by a short transition, by keyframes that it asks
  // for, or by what its code set going.
  const moving = (box, property, alone) => box.getAnimations().some(one => {
    if (one.transitionProperty) return one.transitionProperty === property && one.effect.getComputedTiming().endTime <= 5000;
    const name = property.replace(/-(\w)/g, (_, letter) => letter.toUpperCase());
    if (!one.effect.getKeyframes().some(frame => name in frame)) return false;
    return one.animationName ? ['unsure', one.animationName].some(word =>
      said(box, 'animation-name', false, alone).split(/[\s,]+/).includes(word)) : motions.has(one);
  });
  // What only waits for the pointer is not hidden from anybody: the page shows
  // it as soon as somebody points at its row.
  function waits(el) {
    let found = false, owed = false;
    for (let box = el; box; box = box.parentElement) {
      const now = getComputedStyle(box);
      for (const property in sight) {
        if (now.getPropertyValue(property) !== sight[property]) continue;
        const own = said(box, property);
        if (own === 'hidden' && ['shown', ''].includes(said(box, property, true))) {
          found = true;
          if (property === 'visibility') owed = false;
        } else if (own || property !== 'visibility') return false;
        // Only this one may come from a box further up.
        else owed = true;
      }
    }
    return found && !owed;
  }
  // Whether the page hides this and something from elsewhere shows it.
  const broughtOut = (box, now) => Object.keys(sight).some(property => now.getPropertyValue(property) !== sight[property] &&
    said(box, property) === 'hidden' && !moving(box, property));
  // Whether the page greys this for the pointer. The nearest box that it says
  // anything about decides, as it does for the browser, which gives these a
  // pointer of their own.
  const ownPointer = 'a,button,input,label,option,select,summary,textarea';
  const muted = el => ['pointer-events', 'cursor'].some(property => {
    for (let box = el; box; box = box.parentElement) {
      const own = said(box, property);
      if (own) return own === 'hidden' && !moving(box, property);
      if (property === 'cursor' && box.matches(ownPointer)) return false;
    }
    return false;
  });
  // The controls that were found so; the grey ones that are out of sight
  // though the page did not put them away; and those of which it is known what
  // got them out of the way, which the box beside them then tells.
  const unmasked = new WeakSet(), concealed = new WeakSet(), taken = new WeakSet();
  const redefined = new WeakSet();
  for (const property of ['style', 'styleMap']) {
    const descriptor = window.CSSStyleRule && Object.getOwnPropertyDescriptor(CSSStyleRule.prototype, property);
    if (!descriptor?.get) continue;
    Object.defineProperty(CSSStyleRule.prototype, property, {...descriptor, get() {
      const value = descriptor.get.call(this);
      restyle(this.parentStyleSheet);
      // A page may keep the object and assign to it much later.
      if (property === 'style' && !redefined.has(value)) {
        redefined.add(value);
        redefine(value);
      }
      return value;
    }});
  }

  const localContext = tag.getAttribute('data-context') === '1';
  const maxBytes = 6144, maxItems = 32, maxControls = 256;
  const sourceWindow = 96; // Leave room in the edge's 128-request ring.
  const sources = new Map();
  const sensitive = /pass(?:word|wd)?|pwd|secret|token|session|cookie|credential|auth(?!or(?!i[sz]))|csrf|otp|answer|cvv|api[-_]?key|e-?mail|phone|account|user[-_]?id|tenant[-_]?id|owner[-_]?id|^(?:user|owner|identity|tenant|profile|sid)$/i;
  // A user, account, owner or tenant number names a record of an admin page.
  const personKey = /^(?:user|account|owner|tenant)[-_]?id$/i;
  const personKind = /^(?:user|account|owner|tenant)s?$/i;
  const idKey = key => (personKey.test(key) || !sensitive.test(key)) &&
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
  let seq = 0, objSeq = 0, dirty = true, snapshot = new Map(), boxed = new Set(), spoken = new Map(), interaction, opened, picked;
  let scanCost = 0, interval = 0, downAt = 0, left;
  const sent = new Map();

  // Structural hints stay in this document. Never put a URL, field or type
  // name on the wire. Unqualified controls need one unambiguous source.
  function collection(name) {
    if (typeof name !== 'string' || !/^[a-z][a-z_-]{0,47}$/i.test(name) ||
        (sensitive.test(name) && !personKey.test(name) && !personKind.test(name))) return;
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
  function bind(id, slot, hints, source, stamp, touched) {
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
      candidates.set(slot, {...hints, source, seq:stamp.seq, touched, shown:false});
    }
    sources.delete(id);
    if (sources.size >= 4096) sources.delete(sources.keys().next().value);
    sources.set(id, candidates);
    dirty = true;
  }
  function resolve(id, kind, shownAs) {
    let candidates = sources.get(id);
    if (!candidates) return {source:page};
    // A table row names no type. Where one number is known for several, the
    // type the page's own address names is the one in its table.
    if (!kind && shownAs && candidates.size > 1) {
      const own = [...candidates].filter(([, data]) => data && (data.kind === shownAs || data.type === shownAs));
      if (own.length === 1) candidates = new Map(own);
    }
    let match;
    for (const data of candidates.values()) {
      if (!data) return;
      const soleUntyped = candidates.size === 1 && !data.kind && !data.type;
      if (kind && !soleUntyped && data.kind !== kind && data.type !== kind) continue;
      if (match || !data.source || objSeq - data.touched >= sourceWindow) return;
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
    // How stale a binding is counts only responses that could have replaced
    // it, not a list's own background refreshes in between (exp59); every
    // object this one response names shares a single value.
    const touched = ++objSeq;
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
    let budget = 131072;
    for (let i = 0; i < work.length && budget > 0; i++) {
      const [row, parent, arrayKind] = work[i];
      if (!row || typeof row !== 'object') continue;
      const declared = collection(row.objectType);
      const kind = declared || parent;
      let primary, serial;
      for (const key in row) {
        if (--budget < 0) break;
        if (!Object.hasOwn(row, key) || key.length > 48 ||
            (sensitive.test(key) && !personKey.test(key) && !personKind.test(key))) continue;
        const value = row[key];
        if (value && typeof value === 'object') {
          if (work.length < 8192) {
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
      for (const [slot, hints] of rows) bind(id, slot, hints, rows.size === 1 ? source : undefined, stamp, touched);
    }
  }

  // An English word stands alone. A Chinese label often names its object
  // after the verb (编辑患者, 重置密码), so there the verb may lead a short label.
  const actions = [
    ['view', /^(?:(?:view|read|show|open|details?)$|查看|详情|浏览)/i],
    ['edit', /^(?:(?:edit|save|update|modify|change)$|编辑|修改|保存|更新|重置|分配|授权|启用|停用|解锁)/i],
    ['delete', /^(?:(?:delete|remove)$|删除|移除|清空|强退)/i],
    ['approve', /^(?:(?:approve|approval)$|通过$|审批|审核|批准)/i],
    ['export', /^(?:(?:export|download)$|导出|下载)/i],
    ['create', /^(?:(?:create|add|new)$|创建|新增|新建|添加)/i],
  ];
  function action(text) {
    if (typeof text !== 'string' || text.length > 64) return;
    const word = text.trim().split(/[\s:_-]/, 1)[0];
    if (word.length > 8) return;
    return actions.find(([,pattern]) => pattern.test(word))?.[0];
  }
  // A component library wraps the words of a button, puts icons before them
  // and spaces two characters apart. The label is the text the user reads.
  const unspaced = text => text.trim().replace(/(?<=[\u3400-\u9fff])\s+(?=[\u3400-\u9fff])/g, '');
  function labelled(el) {
    const text = el?.textContent;
    if (text && text.length <= 64) return action(unspaced(text));
  }
  // An icon button is named by the tooltip that shows while it is pointed at.
  function tooltip(el) {
    const id = el.getAttribute('aria-describedby');
    const tip = id && id.length < 64 && document.getElementById(id);
    return tip && tip.getAttribute('role') === 'tooltip' ? labelled(tip) : undefined;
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
    if (el.matches('[role=switch]')) return 'edit';
    if (editor(el, true) || el.matches('input:not([type=button],[type=submit]),textarea,select,[role=textbox]')) {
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
    const verb = labelled(el) || tooltip(el);
    return verb || target?.verb || (target?.id ? 'view' : undefined);
  }
  // The row that names the columns of the list a row stands in. Libraries that
  // keep the names in sight draw them in a table of their own. A row that lays
  // out a search form or a toolbar has none.
  const tables = 'table,[role=table],[role=grid],[role=treegrid]', heads = new WeakMap();
  const heading = row => row.childElementCount > 1 && [...row.children].every(cell => cell.matches('th,[role=columnheader]'));
  function headOf(row) {
    const list = row.parentElement, table = row.closest(tables);
    if (!list || !table || !row.matches('tr,[role=row]')) return;
    let last = heads.get(list);
    if (!last || (last.top ? !last.top.isConnected : performance.now() - last.at > 1000)) {
      const names = top => {
        const its = top.closest(tables);
        return heading(top) && (its === table || (its?.rows && !table.contains(its) && [...its.rows].every(one => heading(one) || !one.textContent.trim())));
      };
      last = {at:performance.now()};
      for (let box = table, i = 0; !last.top && box && box !== document.body && i < 9; i++, box = box.parentElement) {
        last.top = [...box.querySelectorAll('th,[role=columnheader]')].slice(0, 64).map(cell => cell.parentElement).find(names);
      }
      heads.set(list, last);
    }
    const top = last.top;
    return top && top !== row && Math.abs(top.childElementCount - row.childElementCount) < 2 ? top : undefined;
  }
  // Whether a cell counts the lines of the table: that is no number of a record.
  function counts(row, i) {
    if (!/^(?:序号|行号|#|)$/.test(headOf(row)?.children[i]?.textContent.trim())) return false;
    const read = one => Number(one?.children[i]?.textContent || NaN), n = read(row);
    return n === 1 || read(row.previousElementSibling) === n - 1 || read(row.nextElementSibling) === n + 1;
  }
  // The first cell that holds words. A table may lead with checkboxes, and a
  // component library wraps the value in its own elements and comments.
  function leading(row, past) {
    let cell = row.firstElementChild;
    for (let i = 0; cell && i < 3; i++, cell = cell.nextElementSibling) {
      if (!cell.matches(cells)) return;
      if (!cell.textContent.trim() || (past && counts(row, i))) continue;
      let node = cell;
      for (let depth = 0; depth < 4; depth++) {
        const held = [...node.childNodes].filter(child => child.nodeType === Node.ELEMENT_NODE ||
          (child.nodeType === Node.TEXT_NODE && child.data.trim()));
        if (held.length !== 1) return;
        if (held[0].nodeType === Node.TEXT_NODE) return held[0].data.trim();
        node = held[0];
      }
      return;
    }
  }
  // Rows whose number was read, and those that something other than the
  // page's own code has given another one since.
  const named = new WeakMap(), renamed = new WeakMap(), shifted = new Set();
  function shift(el, cause) {
    touched = true;
    renamed.set(el, cause);
    if (shifted.size < maxControls) shifted.add(el);
  }
  // Attributes that something other than the page put on an element. Their
  // later values are that program's own business.
  const foreignOwn = new WeakMap();
  // A value the page gave a control, changed by something else: what it sends
  // or which operation it is may no longer be what the page put up.
  function reword({target, attributeName:name, oldValue}) {
    const value = target.getAttribute(name);
    if (oldValue === value) return;
    if (greyed.has(target) && (told.includes(name) || name.startsWith('data-')) && !foreign(target, name)) {
      relabel(target);
    }
    const data = name.startsWith('data-');
    if (!data && name !== 'class' && !told.includes(name)) return;
    if (oldValue === null) {
      let cause = foreign(target, name);
      if (cause && data && writes.get(target)?.has('dataset')) cause = foreign(target, 'dataset');
      if (!cause) return;
      foreignOwn.set(target, (foreignOwn.get(target) || new Set()).add(name));
      // Added from outside, these give an element something to do that the
      // page never gave it, and may make a plain word into a control.
      if (/^(?:onclick|data-action|data-operation)$/.test(name) && target.matches(controls)) taint(target, cause);
      return;
    }
    if (foreignOwn.get(target)?.has(name)) return;
    const control = target.closest(controls);
    if (name === 'class') {
      if (textual(target)) return;
      // Only a class that other controls carry can tell the page what to do.
      const before = oldValue.split(/\s+/);
      const gained = (value || '').split(/\s+/).filter(word => word && !before.includes(word));
      if (!control || !gained.length || ![...document.querySelectorAll(controls)].slice(0, maxControls)
        .some(other => other !== control && gained.some(word => other.classList.contains(word)))) return;
    } else if (name === 'title' || name === 'aria-label' ||
        (name === 'value' && target.matches('input[type=button],input[type=submit],input[type=reset]'))) {
      // A translator rewrites words. Only naming another operation counts.
      if (action(oldValue) === action(value ?? '')) return;
    }
    let cause = foreign(target, name);
    if (cause && data && writes.get(target)?.has('dataset')) cause = foreign(target, 'dataset');
    if (!cause) return;
    if (sheetNode(target)) strange.add(target);
    // A button outside the form still submits it through its own `form=`.
    const linked = (name === 'action' || name === 'method') ?
      [...document.querySelectorAll('[form]')].slice(0, maxControls).filter(other => other.form === target) : [];
    const held = control ? [control] : [...target.querySelectorAll(controls), ...linked].slice(0, maxControls);
    for (const el of held) taint(el, cause);
  }
  const identityName = name => name === 'id' || (name.startsWith('data-') && idKey(name.slice(5)));
  const identityOf = el => [...el.attributes].slice(0, 24).filter(attr => identityName(attr.name))
    .map(attr => attr.value).join(' ') || leading(el) || '';
  // Remembers what a row the page puts up says, before anyone asks.
  function noteRows(root) {
    if (root.nodeType !== 1) return;
    const found = root.matches(rows) ? [root] : [...root.querySelectorAll(rows)].slice(0, maxControls);
    for (const row of found) named.set(row, identityOf(row));
  }
  // What a person types or pastes into an editor of the page is theirs, not a
  // change of the page. A page that was made editable from elsewhere, as a whole
  // or a part of it, has no editor there. `self`: whether this is one, as
  // opposed to a part of one.
  const editors = '[contenteditable]:not([contenteditable=false i])', lent = new WeakSet();
  function editor(el, self) {
    if (self ? !el.matches('[contenteditable=true]') : !el?.isContentEditable || document.designMode === 'on') return false;
    const host = el.closest(editors);
    return !!host && !lent.has(host) && host !== document.body && host !== document.documentElement;
  }
  function borrow(records) {
    for (const {attributeName, target} of records) {
      if (attributeName !== 'contenteditable') continue;
      if (foreign(target, 'contenteditable')) lent.add(target); else lent.delete(target);
    }
  }
  // The elements with an attribute that is not as the page had it, and the
  // boxes from elsewhere. Those matter once they hold what the page could take
  // for a picked record: a line of a table, a number, or a part of a form.
  const differing = new Map(), visitors = new Set();
  function visit(node) {
    const guest = guestOf(node.nodeType === 1 ? node : node.parentElement);
    if (guest) trim(visitors);
    if (guest) visitors.add(guest);
    return !!guest;
  }
  const posing = el => el.matches('tr,[role=row]') || (el.form && el.name) || numbered(el) ||
    !!(typeof el.value === 'string' && identifier(el.value)) || (!el.childElementCount && sources.has(el.textContent.trim())) ||
    [...el.attributes].some(({name, value}) => name.startsWith('data-') && sources.has(value));
  const meddled = () => [...differing].some(([el, names]) => el.isConnected && [...names].some(name => altered(el, name))) ||
    [...visitors].some(box => box.isConnected && [box, ...box.querySelectorAll('*')].some(posing));
  // What left the page may come back with what it was in, so it is dropped only
  // where there is too much of it.
  function trim(all) {
    if (all.size > maxControls) for (const el of all.keys()) if (!el.isConnected) all.delete(el);
    return all.size <= maxControls;
  }
  // Whether one change alters what a button would act on.
  function weigh(record, weighed) {
    const node = record.target, el = node.nodeType === 1 ? node : node.parentElement;
    // What is no longer on the page is nothing that a button acts on.
    if (touched || !el?.isConnected || editor(el)) return;
    let cause;
    if (record.type === 'attributes') {
      const name = record.attributeName, data = name.startsWith('data-');
      if ((!data && !picks.includes(name)) || el === document.documentElement || el === document.body) return;
      // Of several changes in one go the first tells what it was before.
      const names = weighed.get(el) || new Set();
      if (names.has(name)) return;
      weighed.set(el, names.add(name));
      if (record.oldValue === el.getAttribute(name)) return;
      // Programs add data attributes of their own. These pick or number.
      if (data && !idKey(name.slice(5)) && !/select|check|current|active/.test(name) &&
          (record.oldValue === null || foreignOwn.get(el)?.has(name))) return;
      if (name === 'class' && textual(el)) return;
      cause = foreign(el, name);
      if (cause && data && writes.get(el)?.has('dataset')) cause = foreign(el, 'dataset');
      // These were compared before (inspect).
      if (!gates.includes(name) && (cause || altered(el, name))) keep(el, name, record.oldValue, cause);
      const unlike = differing.get(el) || new Set();
      if (altered(el, name)) differing.set(el, unlike.add(name));
      else if (unlike.delete(name) && !unlike.size) differing.delete(el);
      if (trim(differing)) return;
    } else if (record.type === 'characterData') {
      if (el.closest(subjects)) cause = foreign(node, 'text');
    } else if (!el.closest('select,datalist')) {
      // A node still on the page was moved, and counts where it arrived.
      const changed = [...record.addedNodes, ...[...record.removedNodes].filter(child => !child.isConnected)]
        .filter(child => !visit(child));
      if (changed.length && (el.closest(subjects) || changed.some(child => child.nodeType === 1 &&
          (child.matches(subjects) || child.querySelector(subjects))))) cause = foreign(node, 'children');
    }
    if (cause) touched = true;
  }
  function rename(records) {
    if (!loaded) return;
    const weighed = new Map();
    for (const record of inOrder(records)) {
      if (visit(record.target)) continue;
      weigh(record, weighed);
      const target = record.target, name = record.attributeName;
      if (record.type === 'attributes') {
        reword(record);
        // An element's own id numbers a record only on a row.
        if (!identityName(name) || record.oldValue === target.getAttribute(name) ||
            (name === 'id' && !target.matches(rows))) continue;
        let cause = foreign(target, name);
        if (cause && name.startsWith('data-') && writes.get(target)?.has('dataset')) cause = foreign(target, 'dataset');
        if (cause) shift(target, cause);
        continue;
      }
      const cause = foreign(target, record.type === 'characterData' ? 'text' : 'children');
      const row = (target.nodeType === 1 ? target : target.parentElement)?.closest(rows);
      if (row && named.has(row) && identityOf(row) !== named.get(row)) {
        if (cause) shift(row, cause);
        else named.set(row, identityOf(row));
      }
      if (!cause) for (const node of record.addedNodes || []) noteRows(node);
    }
  }
  function objectIn(el) {
    let moved;
    for (let n = 0; el && n < 12; n++, el = el.parentElement) {
      moved ||= renamed.get(el);
      let id, kind = collection(el.getAttribute('data-object-type'));
      for (let i = 0; i < Math.min(24, el.attributes.length); i++) {
        const attr = el.attributes[i];
        if (!attr.name.startsWith('data-') || !idKey(attr.name.slice(5))) continue;
        const value = identifier(attr.value);
        // A menu numbers its own entries (Ant Design), not the row below it;
        // a data- attribute with no digit in it names nothing to begin with.
        // Nor does the key of a row that is not a number (a name, a long random
        // one), which is then like one without any, or the key of a column.
        if (attr.name === 'data-menu-id' || (!value && (el.matches(rows + ',' + cells) || !/\d/.test(attr.value)))) continue;
        if (!value) return;
        const hint = collection(attr.name.slice(5));
        if ((id && value !== id) || (kind && hint && kind !== hint)) return null;
        id = value;
        kind ||= hint;
      }
      if (id) {
        const row = el.closest(rows);
        if (row) named.set(row, identityOf(row));
        return {id, kind, moved: moved || (row && renamed.get(row))};
      }
      if (el.matches(rows)) {
        if (entry(el) && el.parentElement?.closest(rows)) continue;
        named.set(el, identityOf(el));
        const rowId = /^(?:row|item|record|order)[-_](.+)$/i.exec(el.id);
        if (rowId && identifier(rowId[1])) return {id:rowId[1], kind, moved};
        const number = leading(el, true);
        if (number && number.length < 32 && sources.has(number)) return {id:number, kind, cell:true, moved};
        break;
      }
    }
  }
  // A class-only "disabled" look: no attribute of its own, just a word the
  // page's own stylesheet happens to grey out by (EasyUI, LayUI, home-grown).
  // On a box around the control (Bootstrap 3 greys the li around its link) the
  // word counts only while that box holds nothing else to press: a class like
  // scroll-disabled on the body says nothing about a button.
  function disabledClass(el) {
    for (let box = el, i = 0; box && box !== document.body && i < 3; i++, box = box.parentElement) {
      if (i && box.querySelectorAll(controls).length > 1) return false;
      for (const token of box.classList) if (/(?:^|[-_])disabled$/i.test(token)) return true;
    }
    return false;
  }
  // Whether only what lies around a record keeps its control from being used:
  // a dialog is open over the page, a form took the place of the list, or the
  // menu that holds it is closed. That says nothing about this record.
  const popups = '[role=menu],[role=listbox],[popover],menu,ul,details,[class*=dropdown],[class*=menu],[class*=popover]';
  const away = (node, now) => node.matches('[hidden],[inert]') || now.display === 'none' || now.opacity === '0' ||
    now.contentVisibility === 'hidden';
  function sidelined(el) {
    const box = recordOf(el), menu = el.parentElement?.closest(popups);
    let edge = box?.parentElement;
    if (!edge || el.matches(':disabled,[readonly],[aria-readonly=true]') || disabledClass(el)) return false;
    // A table that turns its pages or filters by itself leaves the row as it is.
    if (box.matches('tr,[role=row]') && away(box, getComputedStyle(box))) edge = box;
    if (menu && menu !== box && box.contains(menu) && (menu.matches('details:not([open])') ||
        menu.checkVisibility?.({opacityProperty:true, visibilityProperty:true}) === false) && opens(box, menu)) edge = menu;
    const own = getComputedStyle(el), outer = getComputedStyle(edge);
    for (let node = el; node !== edge; node = node.parentElement) {
      if (away(node, getComputedStyle(node)) || node.matches('[disabled],[aria-disabled=true]')) return false;
    }
    if ((own.pointerEvents === 'none' && outer.pointerEvents !== 'none') || own.cursor === 'not-allowed' ||
        (own.visibility !== 'visible' && outer.visibility === 'visible')) return false;
    if (outer.pointerEvents === 'none' || outer.visibility !== 'visible' || edge.matches('details:not([open])')) return true;
    for (let node = edge; node; node = node.parentElement) if (away(node, getComputedStyle(node))) return true;
    return false;
  }
  // A menu that nothing in the row can open is one the page keeps from the
  // person, not one that is closed.
  const opens = (box, menu) => [...box.querySelectorAll(controls), ...box.querySelectorAll('summary')].some(one =>
    (!menu.contains(one) || (one.localName === 'summary' && one.parentElement === menu)) && !fills(one) && !verbOf(one) &&
    standing(one) === 'enabled');
  // `dull`: last seen out of use for a reason of its own. The pointer and the
  // visibility are inherited, so once the page below is covered as well, the
  // control itself no longer tells.
  const covered = new WeakSet(), dull = new WeakSet();
  // `pressed`: a person just used this very control, so its own read-only
  // input (a combobox or a date picker draws one to hold the chosen text) is
  // no obstacle, and neither is an invisible box a library lays over a drawn
  // one. `opened`: the control has a list or a calendar up, where read-only
  // means only that it cannot be typed into, not that it cannot be used.
  function availability(el, pressed, opened) {
    const state = standing(el, pressed, opened), out = ['hidden', 'disabled'].includes(state);
    covered.delete(el);
    if (state === 'enabled') dull.delete(el);
    else if (out && !pressed) (!dull.has(el) && sidelined(el) ? covered : dull).add(el);
    return state;
  }
  function standing(el, pressed, opened) {
    let disabled = el.matches(':disabled') || (!opened && !(pressed && el.matches('[role=combobox],[aria-haspopup]')) &&
      el.matches('[readonly],[aria-readonly=true]'));
    let pending = false;
    // A library switch hides its input and draws the control around it.
    if (el.matches('input[role=switch]') && !el.getBoundingClientRect().width && el.parentElement) el = el.parentElement;
    const rect = el.getBoundingClientRect(), own = getComputedStyle(el), control = el;
    concealed.delete(control);
    unmasked.delete(control);
    // A greyed button that is out of sight, though the page did not put it
    // away, still says no.
    const gone = () => {
      if (document.visibilityState === 'hidden') return 'hidden';
      if (!(disabled || control.closest('[disabled],[inert],[aria-disabled=true]') || own.pointerEvents === 'none' || own.cursor === 'not-allowed' || disabledClass(control))) return waits(control) ? 'enabled' : 'hidden';
      if (fills(control) || taken.has(control) || putAway(control)) return 'hidden';
      concealed.add(control);
      return 'disabled';
    };
    // These three are inherited, so what the control ends up with already
    // counts every box around it. Asking the boxes themselves is wrong: a
    // dialog turns the pointer off for its frame and on again for its content
    // (Ant Design, Bootstrap).
    if (!rect.width || !rect.height || document.visibilityState === 'hidden' || own.visibility !== 'visible' ||
        el.checkVisibility?.() === false) return gone();
    if (!tampered.has(control) && own.pointerEvents !== 'none' && own.cursor !== 'not-allowed' && muted(el)) {
      unmasked.add(control);
      return 'disabled';
    }
    disabled ||= own.pointerEvents === 'none' || own.cursor === 'not-allowed' || disabledClass(el);
    for (let i = 0; el; i++, el = el.parentElement) {
      if (i >= 32) return 'unknown';
      const style = getComputedStyle(el);
      // aria-hidden is read-screen-only (Bootstrap 3's open modal and Font
      // Awesome's icons both carry it on what is plainly on screen); [hidden]
      // still counts, since the browser itself stops rendering it.
      if (el.matches('[hidden]') ||
          style.display === 'none' || (!pressed && style.opacity === '0') || style.contentVisibility === 'hidden') return gone();
      if (!tampered.has(control) && broughtOut(el, style)) {
        unmasked.add(control);
        return 'hidden';
      }
      disabled ||= el.matches('[disabled],[inert],[aria-disabled=true]');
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
    const cause = state === 'enabled' && [select, option, option.parentElement, button]
      .map(node => tampered.get(node)).find(Boolean);
    return {source:data.offer.source, object, action:'option', state, selection:{op, label, panel, hint},
      ...(cause && {tamper: cause})};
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

  // A link without an address is how several libraries draw a row's actions.
  // Old pages write the press straight into the tag instead of using one of
  // these elements, on a word, a picture or a cell.
  const typical = 'button,a,input,textarea,select,[role=button],[role=link],[role=menuitem],' +
    '[role=textbox],[role=switch],[data-action],[data-operation]';
  const drawn = ['span', 'img', 'i', 'em', 'b', 'strong', 'u', 'font', 'svg', 'td', 'div', 'p', 'area'].map(tag => tag + '[onclick]').join();
  const plain = typical + ',[contenteditable=true]', controls = plain + ',' + drawn;
  // Old pages put onclick on every cell of a table. Those must not push the
  // real buttons out of the bounded set that is measured.
  function listed(root) {
    const found = [...root.querySelectorAll(controls)];
    return [...found.filter(el => el.matches(plain)), ...found.filter(el => !el.matches(plain))].slice(0, maxControls);
  }
  // A box drawn around other controls is not a control of its own, and neither
  // is a part of the page that only something else made editable.
  const lone = el => !(el.matches('[onclick]:not(button,a,input)') && el.querySelector(controls)) &&
    (!el.matches('[contenteditable=true]') || editor(el, true) || el.matches(typical + ',' + drawn));
  // What a person picks a value with, as opposed to types one into.
  const choosing = 'select,input[type=checkbox],input[type=radio],input[type=file],input[type=range],input[type=color],' +
    '[role=combobox],[role=checkbox],[role=radio],[role=option],[role=tab],[role=slider]';
  // What a person types characters into; leaving one filled in counts the
  // same as typing.
  const textual = el => editor(el, true) || el.matches('textarea,input:not([type=checkbox],[type=radio],' +
    '[type=range],[type=file],[type=color],[type=button],[type=submit],[type=reset],[type=image])');
  // The rows in which a person has filled in a box. While such a box is there,
  // it stands for the button that the page put away meanwhile: a row that is
  // edited in place hides its 编辑 and shows 确定.
  const worked = new WeakSet();
  const filler = el => fills(el) && controlAction(el) === 'edit' && availability(el) === 'enabled';
  function boxUsed(el) {
    const row = filler(el) && recordOf(el);
    if (row) worked.add(row);
  }
  // A field, a choice or a switch: these only stand in for a record's own
  // named button, never outrank it, whatever is done with them.
  const fills = el => textual(el) || el.matches(choosing) || el.matches('[role=textbox],[role=switch]');
  // A link that goes nowhere is a button. Its address must not lend it the
  // number of the page it sits on.
  const bare = el => el.matches('a') &&
    /^\s*(?:#|javascript:\s*(?:void\s*\(?\s*0\s*\)?)?;?)?\s*$/i.test(el.getAttribute('href') || '');
  // An icon library draws a row's actions as a bare glyph with no label of
  // its own: only its class names the action.
  const iconLike = el => el.matches('i,em,span,svg,use') &&
    [...el.classList].some(token => /(?:^|[-_])icon(?:$|[-_])/i.test(token) || /^fa-/i.test(token));
  // What a person presses, as opposed to a field or a way to choose a value.
  // A switch reads like a pushbutton in the DOM; fills() above is what keeps
  // it from outranking a record's own named button.
  const pressable = el => bare(el) || iconLike(el) || el.matches('button,[role=button],[role=menuitem],' +
    'input[type=button],input[type=submit],[data-action],[data-operation],[role=switch],[onclick]:not(select,textarea,input)');
  // A word, a picture or a cell the page made pressable with no mark a
  // selector finds: its own onclick, a listener it registered itself (heard),
  // or, for the clicked node itself, a hand cursor the row it sits in does
  // not already carry (a row-wide hand does not make every cell in it one).
  function spot(node) {
    const row = node.closest(rows), handRow = row && getComputedStyle(row).cursor === 'pointer';
    for (let el = node, i = 0; el && el !== row && el !== document.body && i < 4; i++, el = el.parentElement) {
      if (el.querySelector(controls)) return;
      if (typeof el.onclick === 'function' || heard.has(el) || (!i && !handRow && getComputedStyle(el).cursor === 'pointer')) {
        // With no mark of its own it has no earlier look to compare with.
        return clean() && !freed() && !guestOf(el) ? el : undefined;
      }
    }
  }
  // A clicked control counts even when its words name no action. `forced`
  // is the row or dragged element a prior click or drag picked out, with no
  // control of its own, offered again for a key or a drop that followed it.
  function itemFor(el, menus, clicked, forced) {
    if (localContext && el.matches('form[data-order-id] select[name=option]')) return;
    const target = bare(el) ? undefined : link(el);
    if ((el.matches('a[href]') && !target && !bare(el)) || !lone(el)) return;
    const verb = greyed.get(el)?.verb || controlAction(el, target) ||
      (clicked && (pressable(el) || el.matches(choosing) || forced) ? 'unknown' : undefined);
    if (!verb) return;
    const row = objectIn(el);
    if (row === null) return;
    const menu = el.closest('[role=menu]');
    const ref = row || (menu ? menus.get(menu.id) : undefined);
    if (ref === null || (ref && target?.id && target.id !== ref.id)) return;
    if (ref?.kind && target?.id && target.kind && ref.kind !== target.kind) return;
    const object = ref?.id || target?.id;
    if (!object) return;
    const data = resolve(object, ref?.kind || (target?.id && target.kind), ref?.cell && routeKind(new URL(location.href)));
    if (!data) return;
    const state = availability(el, clicked);
    if (state === 'enabled' || state === 'disabled') data.shown = true;
    const own = state === 'enabled' && (ref?.moved || markOf(el));
    // A box stands in for the missing button, and a grey button that was got
    // out of the way is the missing one.
    const missing = !own && (state === 'enabled' ? fills(el) : greyed.has(el)) && veiledFor(el, verb);
    const cause = own || missing;
    const item = {source: data.source, object, action: verb, state, ...(cause && {tamper: cause})};
    if (missing) absent.add(item);
    if (covered.has(el)) coveredItems.add(item);
    return item;
  }
  // Items whose control is out of use for a reason that is not the record's.
  const coveredItems = new WeakSet();
  // Items whose mark is for a button that is missing, not for their own control.
  const absent = new WeakSet();
  // What is missing says nothing about another button that is there and usable.
  function lend(from, to, button) {
    if (!from.tamper || (button && to.state === 'enabled' && absent.has(from))) return;
    if (!to.tamper) {
      to.tamper = from.tamper;
      if (absent.has(from)) absent.add(to);
    } else if (!absent.has(from)) absent.delete(to);
  }

  // Which controls became usable through a change the page did not make.
  const tampered = new Map(), usable = new WeakMap(), home = new WeakMap();
  // Nor is what stands in a box from elsewhere a control of the page.
  const markOf = el => tampered.get(el) || guests.get(guestOf(el));
  // Since when each can be used, and since when it is in sight.
  const since = new WeakMap(), came = new WeakMap();
  // A record's own grey button says no to its boxes for as long as it is
  // there: what each grey button was read to name, and what a record lost
  // when something outside the page hid, removed or moved its button.
  const greyed = new WeakMap(), veiled = new WeakMap(), unplaced = new Map(), missing = new Map();
  // A list entry that is nothing but one control, as in a menu or a line of
  // actions, belongs to the row around the list.
  const numbered = el => [...el.attributes].slice(0, 24).some(attr => attr.name.startsWith('data-') && attr.name !== 'data-menu-id' &&
    idKey(attr.name.slice(5)) && identifier(attr.value)) || /^(?:row|item|record|order)[-_]\d/i.test(el.id);
  const entry = el => el.localName === 'li' && !numbered(el) && (el.matches(controls) || (el.childElementCount === 1 && el.firstElementChild.matches(controls) &&
    ![...el.childNodes].some(node => node.nodeType === 3 && node.data.trim())));
  function rowOf(el) {
    let row = el.closest(rows), up;
    while (row && entry(row) && (up = row.parentElement?.closest(rows))) row = up;
    return row;
  }
  const recordOf = el => rowOf(el) || holderOf(el);
  const verbOf = el => controlAction(el, bare(el) ? undefined : link(el));
  function read(el, now, cause) {
    const held = now === 'disabled' && !concealed.has(el) && missing.get(el);
    if (held && held.record === recordOf(el)) unveil(el);
    // Words rewritten from outside (a translator, an edit in place) do not
    // change which button a grey one is, so the first reading stands.
    if (now === 'disabled' && !greyed.has(el) && !fills(el)) {
      const verb = verbOf(el);
      // `alone`: it named no record, so it may be stood in for anywhere. Asked
      // now, while the page is as its own code left it.
      if (verb) greyed.set(el, {verb, alone: objectIn(el) === undefined});
    } else if (now !== 'disabled' && !cause) greyed.delete(el);
    const out = !usable.has(el) || unseen(el), at = performance.now();
    if (now === 'enabled' && usable.get(el) !== 'enabled') since.set(el, at);
    usable.set(el, unmasked.has(el) ? 'unmasked' : concealed.has(el) ? 'concealed' : now);
    if (out && !unseen(el)) came.set(el, at);
  }
  // The page itself gave a grey button other words.
  function relabel(el) {
    if (greyed.delete(el) && ['disabled', 'concealed'].includes(usable.get(el))) read(el, 'disabled');
  }
  // `near` is where the button was.
  function veil(button, near, cause) {
    const held = greyed.get(button);
    if (!held || guestOf(button)) return;
    const record = recordOf(near), place = location.pathname + ' ' + held.verb;
    dirty = true;
    missing.set(button, {record, verb: held.verb, place});
    taken.add(button);
    if (held.alone) unplaced.set(place, cause);
    if (record) veiled.set(record, (veiled.get(record) || new Map()).set(held.verb, cause));
  }
  // It shows again where it was, or the page itself did away with it.
  function unveil(button) {
    const held = missing.get(button);
    if (!held) return;
    missing.delete(button);
    taken.delete(button);
    veiled.get(held.record)?.delete(held.verb);
    unplaced.delete(held.place);
  }
  const veiledFor = (el, verb) => veiled.get(recordOf(el))?.get(verb);

  // The row or numbered box a control sits in.
  function holderOf(el) {
    for (let n = el, i = 0; n && i < 12; n = n.parentElement, i++) {
      if (n.matches(rows) || [...n.attributes].slice(0, 24).some(attr =>
        attr.name.startsWith('data-') && idKey(attr.name.slice(5)))) return n;
    }
  }
  const liftable = ['disabled', 'hidden', 'readonly', 'inert'];
  // Set when a mark found no room. It then holds for the whole page.
  let overflowed;
  function taint(el, cause) {
    touched = true;
    if (tampered.size >= maxControls && !tampered.has(el)) {
      for (const marked of tampered.keys()) if (!marked.isConnected) tampered.delete(marked);
      if (tampered.size >= maxControls) {
        overflowed ||= cause;
        return;
      }
    }
    tampered.set(el, cause);
    dirty = true;
  }
  // Styles that would let a control be used, as opposed to restyling it.
  const revealing = /(?:display|visibility|opacity|pointer-events|content-visibility)\s*:/i;
  const sheetNode = node => node.nodeName === 'STYLE' || (node.nodeName === 'LINK' && node.rel === 'stylesheet');
  // A choice has no box of its own to measure; lifting one is enough. Pages
  // add choices in too many ways for adding one to mean anything.
  const choice = node => node.nodeName === 'OPTION' || node.nodeName === 'OPTGROUP';
  // A style element that was given another text speaks for who wrote it last.
  function restated(el, what) {
    const cause = foreign(el, what);
    if (cause) strange.add(el);
    else strange.delete(el);
    return cause;
  }
  // Nothing can be measured in a hidden tab, so findings wait until it shows.
  const pending = new Map();
  let pendingStyles;
  // Styles changed from outside: whatever rose since it was last measured.
  function revealed(cause) {
    if (document.visibilityState === 'hidden') {
      pendingStyles ||= cause;
      return;
    }
    for (const el of listed(document)) {
      const before = usable.get(el);
      if (before === undefined || before === 'enabled') continue;
      const now = availability(el);
      if (unmasked.has(el) ? before !== 'unmasked' : now === 'enabled' && !vouched(el)) taint(el, cause);
      else if (before === 'disabled' && (now === 'hidden' || concealed.has(el))) veil(el, el, cause);
    }
  }
  // Whether the page's own words tell for sure that nothing keeps this from use.
  const vouched = el => {
    for (let box = el; box; box = box.parentElement) {
      for (const property in decisive) if (said(box, property) === 'unsure') return false;
    }
    return true;
  };
  // Whether a difference from the page's word decides what can be used: a class
  // or a mark that the page had set, a class that a rule of the page about that
  // asks for, or a word about it in the element's own style. What themes,
  // translators and password managers change is none of them. Hiding or moving
  // something counts where it may lie over something else.
  const placing = /^(?:top|right|bottom|left|inset|width|height|m(?:ax|in)-|margin|transform|translate|scale|clip|z-index)/;
  const answers = new WeakMap();
  function asks(word) {
    const known = answers.get(sightRules) || answers.set(sightRules, new Map()).get(sightRules);
    if (!known.has(word)) known.set(word, [...words.values()].some(({rules}) => rules.some(({selector}) => selector.toLowerCase().includes(word))));
    return known.get(word);
  }
  function matters(el, name, key, word, now) {
    if (textual(el)) return false;
    if (name === 'class') return word.has(key) || (readSight() && asks('.' + CSS.escape(key).toLowerCase()));
    const look = getComputedStyle(el), over = () => look.position !== 'static';
    if (name !== 'style') return word.has(key) || (['hidden', 'inert'].includes(key) && over());
    if (key === 'position') return word.has(key) || now.get(key).startsWith('static');
    if (!decisive[key]) return key.startsWith('--') ? !key.startsWith('--darkreader-') : placing.test(key) && over() &&
      look.resize === 'none';
    const [was, is] = [word, now].map(parts => parts.has(key) ? saying(key, ...parts.get(key).split('!')) : undefined);
    return JSON.stringify(was) !== JSON.stringify(is) && (!is?.hides || over());
  }
  // The elements that something else left so. What the page puts into one of
  // them afterwards, or below one, may be usable for no other reason.
  const loose = new Map();
  let retold, torn = false;
  // Takes in one change of an attribute. Whether it reads as the page had it.
  function reckon(el, {attributeName: name, oldValue}, cause) {
    if (guestOf(el)) return false;
    const {word, now, left} = keep(el, name, oldValue, cause), names = loose.get(el) || new Map();
    if (left.some(key => matters(el, name, key, word, now))) {
      if (cause) retold ||= cause;
      trim(loose);
      loose.set(el, names.set(name, cause || names.get(name) || 'dom_edit'));
    } else if (names.delete(name) && !names.size) loose.delete(el);
    return !left.length;
  }
  const freed = () => torn || [...loose.keys()].some(el => el.isConnected);
  function loosened(el) {
    for (let box = el; loose.size && box; box = box.parentElement) {
      for (let near = box; near; near = near.previousElementSibling) {
        const names = loose.get(near), cause = near === box ? names?.values().next().value : names?.get('class');
        if (cause) return cause;
      }
    }
  }
  function inspect(records) {
    // A sheet that came or went is read again even within the same turn.
    if (records.length) sightSeen = undefined;
    borrow(records);
    const causes = new Map(), again = new Map();
    let styles;
    // The write nearest to a control explains it, so an unrelated write on an
    // ancestor (a translator marking <html>) cannot override the page's own.
    function blame(root, cause, added, lifted) {
      if (root.nodeType !== 1) return;
      const found = root.matches(controls) ? [root, ...listed(root)] : listed(root);
      for (const el of found) {
        if (causes.size >= maxControls && !causes.has(el)) continue;
        let distance = 0;
        for (let node = el; node && node !== root; node = node.parentElement) distance++;
        const known = causes.get(el);
        if (!known || distance < known.distance || (distance === known.distance && !known.cause)) {
          causes.set(el, {distance, cause, added, lifted});
        }
      }
    }
    for (const record of inOrder(records)) {
      const target = record.target;
      if (record.type === 'characterData') {
        if (target.parentNode?.nodeName === 'STYLE') styles ||= restated(target.parentNode, 'text');
        const held = target.parentElement?.closest(controls);
        if (held && greyed.has(held) && !foreign(target, 'text')) relabel(held);
        continue;
      }
      if (record.type === 'attributes') {
        if (record.attributeName === 'contenteditable') continue;
        if (record.attributeName === 'disabled' && sheetNode(target)) {
          styles ||= foreign(target, 'disabled');
          continue;
        }
        const lifted = liftable.includes(record.attributeName) && record.oldValue !== null &&
          !target.hasAttribute(record.attributeName);
        const name = record.attributeName;
        let cause = foreign(target, name);
        // Of several changes in one go the first tells what it was before.
        let names = again.get(target);
        if (!names?.has(name) && (cause || altered(target, name))) {
          again.set(target, names = (names || new Map()).set(name, reckon(target, record, cause)));
        }
        if (names?.get(name)) cause = undefined;
        if (cause && lifted && choice(target)) taint(target, cause);
        blame(target, cause, false, lifted);
        continue;
      }
      if (!loaded) continue;
      const cause = editor(target) ? undefined :
        target.nodeName === 'STYLE' ? restated(target, 'children') : foreign(target, 'children');
      for (const node of record.addedNodes) {
        if (cause && node.nodeType === 1) {
          guests.set(node, cause);
          hosting = true;
          for (const sheet of [node, ...node.querySelectorAll('style,link')]) if (sheetNode(sheet)) strange.add(sheet);
          for (const host of [node, ...node.querySelectorAll(editors)]) if (host.matches(editors)) lent.add(host);
        }
        if (cause && node.nodeName === 'LINK' && node.rel === 'stylesheet') {
          node.addEventListener('load', () => revealed(cause), {once:true});
        }
        if (cause && (target.nodeName === 'STYLE' ||
            (node.nodeName === 'STYLE' && revealing.test(node.textContent)))) styles ||= cause;
        blame(node, cause, true, false);
      }
      for (const node of record.removedNodes) {
        if (sheetNode(node)) strange[cause ? 'add' : 'delete'](node);
        if (!cause) for (const button of missing.keys()) if (!node.isConnected && node.contains(button)) unveil(button);
        if (!cause) continue;
        if (sheetNode(node) || target.nodeName === 'STYLE') styles ||= cause;
        if (node.nodeType !== 1) continue;
        // It may have lain over something else, or kept it out of use. Nobody
        // can tell who refills a list of choices.
        if (!guests.has(node) && !guestOf(target) && !target.closest('select,datalist')) {
          if (!sheetNode(node) && !node.matches('script,meta,template,noscript')) { torn = true; retold ||= cause; }
          for (const el of [node, ...node.querySelectorAll('*')]) pulled.add(el);
          // Put somewhere else, it is free of what the box it was in says.
          let box = node.parentElement;
          while (guests.has(box)) box = box.parentElement;
          if (node.isConnected && box !== target) loose.set(node, new Map([['class', cause]]));
        }
        for (const el of [node, ...[...node.querySelectorAll(controls)].slice(0, maxControls)]) {
          // A button that left with its whole row leaves no box behind.
          const row = el.closest(rows);
          if (target.contains(el) || (row && node.contains(row))) continue;
          // A move is judged by who put it where it went.
          const by = el.isConnected ? foreign(el.parentNode, 'children') : cause;
          if (by) veil(el, target, by);
        }
      }
      const held = !cause && target.closest?.(controls);
      if (held && greyed.has(held)) relabel(held);
    }
    if (document.visibilityState === 'hidden') {
      for (const [el, found] of causes) {
        if (!found.cause) {
          // The page's own change: forget the old state, not blame it later.
          pending.delete(el);
          usable.delete(el);
          greyed.delete(el);
        } else if (pending.size < maxControls || pending.has(el)) pending.set(el, found);
        else overflowed ||= found.cause;
      }
      pendingStyles ||= styles;
      return;
    }
    for (const [el, found] of pending) if (!causes.has(el)) causes.set(el, found);
    pending.clear();
    styles ||= pendingStyles;
    pendingStyles = undefined;
    for (const [el, {cause, added, lifted}] of causes) {
      const before = usable.get(el), now = availability(el);
      if (cause && before === 'disabled' && (now === 'hidden' || concealed.has(el))) veil(el, el, cause);
      read(el, now, cause);
      if (added) {
        const holder = holderOf(el);
        // Moved by something else, it now speaks for another record.
        if (cause && home.has(el) && home.get(el) !== holder) taint(el, cause);
        home.set(el, holder);
      }
      // A control first seen already usable counts only if the change shows it was not.
      if (now === 'enabled' && before !== 'enabled' && (before !== undefined || added || lifted)) {
        const by = cause || loosened(el);
        if (by && !guestOf(el)) taint(el, by);
      }
    }
    // Loaded guards the parser, whose style elements are not changes. This runs
    // after the page's own changes are recorded, so they are not blamed here.
    if (styles && loaded) revealed(styles);
  }
  // Controls that became usable with no element change may have had their
  // style rules edited.
  function measure(check) {
    const risen = [], gone = [], lately = retold;
    retold = undefined;
    for (const el of listed(document)) {
      const before = usable.get(el), now = availability(el);
      if (!home.has(el)) home.set(el, holderOf(el));
      if (check && before !== undefined && before !== 'enabled' &&
          (now === 'enabled' || (unmasked.has(el) && before !== 'unmasked'))) risen.push(el);
      if (check && before === 'disabled' && (now === 'hidden' || concealed.has(el))) gone.push(el);
      else read(el, now);
    }
    if (check && !risen.length && !gone.length) return;
    const cause = outside ? 'script' : 'dom_edit';
    outside = false;
    // What a new sheet does is no news where the page's own word is known.
    const found = learnRules(), changed = found === 'changed';
    for (const el of risen) {
      if (lately) taint(el, lately);
      else if (found && ((changed && unmasked.has(el)) || !vouched(el))) taint(el, cause);
    }
    for (const el of gone) {
      const by = (changed || (found && !concealed.has(el))) && cause;
      if (by) veil(el, el, by);
      read(el, concealed.has(el) ? 'disabled' : 'hidden', by);
    }
  }
  let loaded = false;
  const canary = new MutationObserver(inspect);
  const watched = {subtree:true, childList:true, attributes:true, attributeFilter:[...gates, 'contenteditable'],
    attributeOldValue:true, characterData:true};
  let measured = 0, acted = false;
  function examine() {
    if (!loaded || document.visibilityState === 'hidden') return;
    inspect(canary.takeRecords());
    // Styles are read for every control, so polling pages are not charged each time.
    const now = performance.now();
    if (now - measured < 500 && !acted) return;
    measured = now;
    acted = false;
    measure(true);
  }
  // Parsing adds nodes and is not a change. Attributes are watched from the
  // start, because extensions can run before the document is complete.
  canary.observe(document.documentElement, watched);
  function watch() {
    inspect(canary.takeRecords());
    measure(false);
    loaded = true;
    noteRows(document.documentElement);
  }
  addEventListener('visibilitychange', () => inspect(canary.takeRecords()), true);
  if (document.readyState === 'loading') addEventListener('DOMContentLoaded', watch, {once:true});
  else watch();
  // Styles may still settle until the load event.
  addEventListener('load', () => { inspect(canary.takeRecords()); measure(false); }, {once:true});

  const mark = () => { dirty = true; };
  const routeChanged = () => {
    sent.clear();
    interaction = opened = undefined;
    // 编辑 may open an address of its own. Where something else was pressed
    // since, that is what leads there.
    if (asked?.next) asked = undefined;
    mark();
  };
  const observer = new MutationObserver(records => { rename(records); mark(); });
  // Reads every change so far.
  function catchUp() {
    inspect(canary.takeRecords());
    const records = observer.takeRecords();
    rename(records);
    if (records.length) mark();
  }
  observer.observe(document, {subtree:true, childList:true, attributes:true, characterData:true,
    attributeOldValue:true, characterDataOldValue:true});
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
  // A control that names no record: saving a profile, changing a password,
  // exporting a table or opening an empty form.
  // Nothing but the page's code and the person has changed what a button acts on.
  function intact() {
    examine();
    catchUp();
    return loaded && !touched && !missing.size && !meddled() && !overflowed;
  }
  const clean = () => intact() && document.visibilityState !== 'hidden';
  // What an operation is called, wherever in a label the word stands: 批量删除
  // does what 删除 does, and 停用 does not do what 编辑 does.
  const deeds = [/编辑|修改|更新|\b(?:edit|modify|update)\b/i, /删除|移除|\b(?:delete|remove)\b/i,
    /审批|审核|批准|\bapprove\b/i, /导出|下载|\b(?:export|download)\b/i, /停用|禁用/, /启用/, /重置/, /分配/, /授权/,
    /解锁/];
  const called = el => unspaced(el.textContent) || el.value || el.title || el.getAttribute('aria-label') || '';
  const deedOf = el => !fills(el) && called(el).length <= 64 ? deeds.find(deed => deed.test(called(el))) : undefined;
  // A row that only lays out the page, or a menu, holds no words beside its
  // controls.
  const ofData = row => ![...row.querySelectorAll(rows)].some(inner => !entry(inner) && inner.querySelector(controls)) &&
    [...row.childNodes].some(node => node.nodeType === 3 ? node.data.trim() :
      node.nodeType === 1 && node.textContent.trim() && !node.matches(controls) && !node.querySelector(controls));
  // Whether a row is one of a list: it stands below the names of the columns, or
  // beside another one that has a button of the same name.
  function inList(row) {
    const names = one => [...one.querySelectorAll(controls)].filter(el => !fills(el) && !el.matches(choosing) && rowOf(el) === one).map(called);
    if (headOf(row)) return true;
    const mine = names(row);
    return mine.length > 0 && [...row.parentElement.children].some(other => other !== row && other.matches(rows) &&
      names(other).some(name => mine.includes(name)));
  }
  // What the rows that a button works on have a control of their own for that
  // cannot be used: the row it stands in, or else those of the nearest list
  // that are selected, and the one pressed last there. Of two controls for one
  // action, the one that is called like the button decides. A control that is
  // reported speaks for itself as well.
  let asked, picking = 0;
  function refused(el) {
    const own = rowOf(el), deed = deedOf(el), found = new Set(), beside = new Map();
    const inside = own && [own, ...twins(own, beside)].some(ofData) && !heading(own) && inList(own);
    // The actions that a row has greyed, if it has controls for any.
    const ask = (row, loose) => {
      const seen = new Map(), all = [row, ...twins(row, beside)].flatMap(part => [...part.querySelectorAll(controls)].slice(0, 32));
      for (const one of all) {
        const verb = greyed.get(one)?.verb || (!fills(one) && verbOf(one));
        if (!verb || verb === 'view') continue;
        const state = availability(one), {any, same, mute} = seen.get(verb) || {};
        const fine = state === 'enabled' || covered.has(one) || (state === 'hidden' && verb === 'edit' && worked.has(row) && all.some(filler));
        seen.set(verb, {any: any || fine, same: deed && deedOf(one) === deed ? same || fine : same, mute: mute || (!fine && objectIn(one) === undefined)});
      }
      return seen.size ? [...seen].flatMap(([verb, {any, same, mute}]) => same === false || (same === undefined && loose && mute && !any) ? verb : []) :
        headOf(row) ? [] : undefined;
    };
    // A button that came up between the press of another one and the click after
    // that goes on with what that one was asked for: it stands in a box or on a
    // page of its own, or waits beside it (编辑, then 保存) while no other row is
    // picked.
    const verb = controlAction(el), name = called(el);
    const follows = one => [since, came].some(when => when.get(el) > one.at && !(when.get(el) > one.next)) &&
      (one.picking === picking || !one.near.contains(el));
    let before = inside ? undefined : asked;
    while (before && !follows(before)) before = before.before;
    // The same button again, for another row, starts over.
    for (let one = before; one; one = one.before) if (one.name === name && one.picking !== picking) before = undefined;
    const other = deed && deed !== before?.deed, afresh = before?.picking !== picking || (other && !before.inside);
    if (inside) ask(own, true)?.forEach(verb => found.add(verb));
    else if (afresh) {
      const all = selected(), told = new Map(), lists = new Set(), still = clean() && !freed();
      // A list that the page itself has put away meanwhile, on another tab, is
      // not what the button works on.
      const shut = new Map(), gone = ({parentElement:list}) => {
        if (!shut.has(list)) shut.set(list, still && list.checkVisibility?.({opacityProperty:true, visibilityProperty:true}) === false && putAway(list, true));
        return shut.get(list);
      };
      const tell = (row, said) => said && !gone(row) && told.set(row, said);
      for (const row of foremost(all, 256)) if (row !== own) tell(row, ask(row, true));
      for (const row of [...lately].reverse()) {
        const parts = row.isConnected ? [row, ...twins(row, beside)].map(one => one.parentElement) : [];
        if (row === own || !parts.length || parts.some(list => lists.has(list)) || !ofData(row)) continue;
        parts.forEach(list => lists.add(list));
        if (all.has(row)) continue;
        // Beside rows that are ticked, one that has a number was only looked at.
        const said = ask(row, false);
        tell(row, said && objectIn(row) !== undefined && [...all].some(one => parts.includes(one.parentElement)) ? [] : said);
      }
      let box = el;
      while (box.parentElement && ![...told.keys()].some(row => box.contains(row))) box = box.parentElement;
      for (const [row, said] of told) if (box.contains(row)) said.forEach(verb => found.add(verb));
      if (all.size >= maxRows) ['edit','delete','approve','export','create'].forEach(verb => found.add(verb));
    }
    // What was asked for goes by any name from then on. 查看 asks for nothing
    // yet, and a button that is called otherwise asks for something else.
    const passed = (before?.found || []).filter(one => !before.verb || before.verb === 'view' || one === before.verb || (other && one === verb));
    passed.forEach(one => found.add(one));
    if (!textual(el) && !el.matches(choosing)) {
      const clear = verb || deed || inside;
      // A menu of the page leads elsewhere, and a button that does not say what
      // it is for leaves it to the next one to ask.
      if (!(clear || before) || (el.closest('nav,[role=navigation],[role=menu],[role=menubar]') && !el.closest(overlays))) asked = undefined;
      else {
        let near = el;
        while (near.parentElement && near.querySelectorAll(controls).length < 2) near = near.parentElement;
        if (near.querySelector(rows)) near = el.parentElement || el;
        const depth = (before?.depth || 0) + 1;
        // Pressed twice, it may have opened its box the first time.
        const at = asked?.el === el && !asked.next ? asked.at : performance.now();
        asked = {el, at, inside, near, picking, name, verb, deed, depth, before, found: clear ? [...found] : passed};
        if (depth > 8) before.before = undefined;
      }
    }
    return found.size ? {greyed: [...found]} : {};
  }
  // `forced` is a row a prior click or drag picked out, with no button of its
  // own, offered again for a shortcut with no record of its own either.
  function buttonFor(el, forced) {
    if (!(forced || el.matches('button,[role=button],[role=menuitem],input[type=button],input[type=submit],[onclick]') ||
        el.matches(choosing) || bare(el)) || objectIn(el) !== undefined) return;
    const action = controlAction(el) || 'unknown';
    const state = availability(el, true), untouched = clean();
    const tamper = state === 'enabled' && markOf(el);
    return {action, state, ...(tamper && {tamper}), ...(untouched && !tamper && {untouched}), ...refused(el)};
  }
  // Dialogs, and the lists and panels they open elsewhere in the page.
  const overlays = 'dialog,[role=dialog],[role=alertdialog],[aria-modal=true],[role=listbox],[role=tooltip],.modal,.el-popper,.ant-select-dropdown,.ant-picker-dropdown,.ant-popover,.ant-dropdown';
  // The control itself, or the switch that a library draws around.
  const controlOf = node => node instanceof Element &&
    ((node.matches(controls) && lone(node) || node.matches(choosing)) ? node : node.querySelector(':scope > [role=switch]'));
  // A shortcut with no place of its own on the page: medical and office
  // systems bind these to toolbar actions. The browser answers some keys
  // itself (F12, Ctrl+C, ...), so those are never the page's to claim; F2 and
  // Delete keep acting on whatever a prior click or drag picked out, below.
  // Ctrl/Cmd+Enter is left to the ordinary Enter path below, so it still
  // answers for a dialog's own opener instead of becoming an object-less
  // press of its own. AltGr often reports as Ctrl and Alt together (or its
  // own AltGraph modifier) while a person is only typing a character, not a
  // shortcut.
  const shortcut = event => !(event.getModifierState?.('AltGraph') || (event.ctrlKey && event.altKey)) &&
    (event.ctrlKey || event.metaKey ? /^[bdegmqs]$/i :
      event.altKey ? /^[a-z0-9]$/i : /^F(?:[1346-9]|10)$/).test(event.key);
  // When the pointer last went down, and what a field answered for when a
  // click right afterward landed on nothing: leaving it by clicking
  // elsewhere on the page is the same act as the field's own evidence, not a
  // withdrawal of it.
  addEventListener('mousedown', event => { if (event.isTrusted) downAt = performance.now(); }, true);
  for (const name of ['click','change','keydown','submit','dragstart','drop']) {
    addEventListener(name, event => {
      if (!event.isTrusted) return;
      const held = name === 'click' && release();
      // A click that a key makes does not belong to an earlier press, and a
      // press that turns into a drag is not a press any more.
      if (name === 'keydown' || name === 'dragstart') press = undefined;
      handle(name, event);
      // A list that opens on the press covers what was pressed, and the click
      // lands on nothing.
      if (held && !interaction) ({interaction, opened} = held);
    }, true);
  }
  // A control may act before there is a click: a number box on the press, a
  // list that must not lose the focus, a slider on the release, and a touch
  // library that swallows the click and makes its own. What is pressed speaks
  // from the press on; the click starts from where things stood before it.
  let press;
  function release() {
    const held = press;
    press = undefined;
    if (!held) return;
    if (interaction === held.interaction) interaction = held.before.interaction;
    if (opened === held.opened) opened = held.before.opened;
    if (picked === held.picked) picked = held.before.picked;
    return held.interaction && held;
  }
  const again = held => { if (held === press && held.interaction) interaction = held.interaction; };
  addEventListener('pointerdown', event => {
    if (!event.isTrusted) return;
    press = undefined;
    // The browser never clicks a button that it keeps disabled itself.
    if (event.button || event.target.closest?.(':disabled')) return;
    // Only a box typed in since this press is still spoken for on a click that
    // lands on nothing; `mousedown` comes later, and not before every press.
    downAt = performance.now();
    const before = {interaction, opened, picked};
    handle('click', event);
    press = {before, interaction, opened, picked};
  }, true);
  // Let go after a while: what happens next is still what was pressed.
  addEventListener('pointerup', event => {
    if (!event.isTrusted || !press) return;
    again(press);
    if (!interaction || interaction !== press.interaction) return;
    interaction.at = performance.now();
    interaction.until = interaction.at + 2000;
  }, true);
  // A finger that scrolls presses nothing.
  addEventListener('pointercancel', event => { if (event.isTrusted) release(); }, true);
  // A box typed into and then left by the press speaks for what it saves on
  // being left. That may take a check first; a button that is held repeats only
  // later than this. A button that merely loses the focus does not.
  addEventListener('focusout', event => {
    const held = press, typed = held?.before.interaction;
    if (!event.isTrusted || !held) return;
    if (interaction === held.interaction && typed?.typed && typed.el === event.target &&
        performance.now() < typed.until) interaction = typed;
    if (interaction !== held.interaction) later(() => again(held), 300);
  }, true);
  // What comes up once a press is handled is its doing, and not that of the one
  // before it.
  function handle(name, event) {
    const was = asked;
    act(name, event);
    if (was && name === 'click') was.next ??= performance.now();
  }
  function act(name, event) {
    const target = event.target instanceof Element ? event.target : undefined;
    if (name === 'click') {
      lastBox = typing = undefined;
      pick(target);
    }
    else if (name === 'change' && target) boxUsed(target);
    // A form with no save button of its own, or one that saves when a box
    // is left, fires its own change handler here; record what it leaves
    // behind before anything clears it.
    if (name === 'change' && target && textual(target) && !target.closest(overlays)) {
      acted = true;
      filled(target);
      left = interaction && {interaction, at: performance.now()};
      mark();
      return;
    }
    // A toolbar shortcut has no control or record of its own to bind to,
    // unless it is typed while a dialog is open: then it still answers for
    // whatever opened that dialog, below.
    const shortcutPress = name === 'keydown' && shortcut(event);
    if (shortcutPress && !((interaction || opened) && target?.closest(overlays))) {
      const at = performance.now();
      acted = true;
      // Ctrl+S reads as the page's own save, no more usable than that is.
      const action = /^s$/i.test(event.key) && !event.altKey ? 'edit' : 'unknown';
      interaction = {button:{action, state:'enabled', ...(clean() && {untouched:true}), ...(target && refused(target))}, el:target, key:true, at, until:at + 2000};
      mark();
      return;
    }
    if (name === 'keydown' && !shortcutPress && !['Enter',' ','F2','Delete'].includes(event.key)) return;
    let el = event.submitter;
    for (const node of event.composedPath()) {
      if (el) break;
      el = controlOf(node);
    }
    // A shortcut that fell through to here, above, answers for the dialog
    // around it, so it needs a starting element of its own to climb from.
    if (!el && shortcutPress) el = target;
    // An icon library draws a row's whole control as a bare glyph: the
    // click lands on it directly, with no ancestor a selector would find.
    if (!el && event.target instanceof Element && iconLike(event.target)) el = event.target;
    const prior = interaction || opened;
    interaction = undefined;
    // Whatever the user just did may be what a forced-open control is for.
    acted = true;
    // A row dragged, or merely clicked with no control of its own, may be
    // what a key pressed afterward, or what is dropped, acts on: a desktop
    // list's way of picking a record before a shortcut or a move. A click
    // with nothing a selector finds may still land on a word, picture or
    // cell the page made pressable on its own (spot), or on an item of a
    // list a control already opened (floated), which answers for that
    // control rather than for anything of its own.
    let forced = false, floated = false;
    if (!el && name === 'click' && event.target instanceof Element) {
      floated = !!prior && !!event.target.closest(overlays);
      el = floated ? event.target : spot(event.target);
      forced = !!el;
    }
    if (el && !forced) {
      picked = undefined;
    } else if ((name === 'click' || name === 'dragstart') && event.target instanceof Element) {
      picked = {row: event.target, at: performance.now()};
    } else if ((name === 'keydown' || name === 'drop') && !el && picked && performance.now() - picked.at < 5000) {
      el = picked.row;
      forced = true;
      picked = undefined;
    }
    if (!el) {
      // A click landing on nothing, right after the mouse went down to
      // leave a field that had just answered for a record, is the person
      // clicking elsewhere on the page - not giving up that field's say.
      if (name === 'click' && left && left.at >= downAt) interaction = left.interaction;
      return;
    }
    // A menu may unmount before its handler starts the request. Capture
    // only the associated control while the original row is still present.
    try {
      const item = floated ? undefined : itemFor(el, el.closest('[role=menu]') ? scan() : new Map(), true, forced);
      const at = performance.now();
      const within = el.closest(overlays);
      if (item) {
        // What comes up next goes on from here.
        refused(el);
        interaction = done({item:{...item, clicked:true}}, el, 2000);
      }
      // The button of a confirmation or of a form in a dialog names no
      // record. It answers for the control that opened the dialog.
      else if (within && prior && at - prior.at < 600000) {
        const side = prior.item ? 'item' : 'button';
        const carried = {...prior[side]};
        if (pressable(el)) {
          // Its own words count when they name something. A word that only
          // confirms, or saves what is being created, keeps the opener's.
          const verb = controlAction(el);
          if (verb && !(verb === 'edit' && carried.action === 'create')) carried.action = verb;
          carried.state = unmasked.has(prior.el) ? 'hidden' : availability(el, true);
          if (side === 'button') {
            delete carried.greyed;
            Object.assign(carried, refused(el));
          }
          // The record's own greyed control for this action still says no.
          if (carried.action !== prior[side].action &&
              snapshot.get(carried.object + ':' + carried.action)?.state === 'disabled') carried.state = 'disabled';
        // A choice from the list the opener put up still speaks for the
        // opener, used though it was not typed into.
        } else if (floated && prior.el?.isConnected && prior.el.matches('input')) {
          carried.state = availability(prior.el, true, true);
        }
        const tamper = carried.tamper || markOf(el) || (floated && markOf(prior.el));
        delete carried.tamper;
        if (tamper && carried.state === 'enabled') carried.tamper = tamper;
        // What was picked may have changed since the dialog opened.
        if (carried.untouched && (tamper || !clean())) delete carried.untouched;
        interaction = {[side]: carried, el: prior.el, said: prior.said, at, until:at + 2000};
      } else {
        const button = buttonFor(el, forced);
        if (button) interaction = done({button}, el, 2000);
      }
      // Anything chosen outside a dialog ends the one before it.
      if (!within || interaction) opened = interaction;
    } catch {}
    mark();
  }
  // Typing is the person's next act, so what follows is not the click's. A box
  // left filled in is itself an edit, since some forms save a few seconds
  // after the last keystroke with no button of their own; one inside a dialog
  // still answers for whatever opened the dialog, not for itself.
  let lastBox, typing;
  function filled(el) {
    let act;
    boxUsed(el);
    // Typing on in one box is one act, so its later keys do not each have the
    // whole page looked at: `acted`, set below, does that once it is asked for.
    if (el === typing) acted = false;
    typing = el;
    if (!el.closest(overlays)) try {
      const item = itemFor(el, new Map(), true), state = availability(el, true);
      const tamper = markOf(el);
      if (item) act = {item:{...item, clicked:true}};
      else if (objectIn(el) === undefined && controlAction(el) === 'edit') {
        // Every keystroke comes here, and the rows stay the same until a click.
        if (lastBox?.el !== el) lastBox = {el, rows: refused(el)};
        act = {button:{action:'edit', state, ...(tamper ? {tamper} : clean() && {untouched:true}), ...lastBox.rows}};
      }
      if (act) act = {...done(act, el, 5000), typed:true};
    } catch { act = undefined; }
    interaction = act;
    // Measure before the next report: a button may have gone from beside it.
    acted = true;
  }
  addEventListener('input', event => {
    if (event.isTrusted && event.target instanceof Element && textual(event.target)) filled(event.target);
  }, true);
  // Libraries that hold a column in place draw it in a table of its own, which
  // lies over the rest or right beside it. Another list that happens to be of
  // the same length does not.
  function twins(row, known) {
    const table = row.closest('table'), body = row.parentElement;
    if (!table || !body?.rows) return [];
    if (!known.has(body)) {
      let others = [];
      for (let box = table.parentElement, i = 0; !others.length && box && box !== document.body && i < 5; i++, box = box.parentElement) {
        others = [...box.querySelectorAll('tbody')].filter(other => !other.contains(body) && !body.contains(other) &&
          other.rows.length === body.rows.length).slice(0, 4);
      }
      const first = [...body.rows].findIndex(one => one.offsetHeight);
      const place = part => {
        const own = part.closest('table'), {left, right} = own.getBoundingClientRect(), seen = own.parentElement.getBoundingClientRect();
        return {part, top: part.rows[first].getBoundingClientRect().top, left: Math.max(left, seen.left) - 1, right: Math.min(right, seen.right) + 1};
      };
      const parts = others.length && first >= 0 ? [place(body)] : [], rest = parts.length ? others.map(place) : [];
      for (const one of parts) parts.push(...rest.filter(other => !parts.includes(other) &&
        Math.abs(one.top - other.top) < 3 && one.left < other.right && other.left < one.right));
      known.set(body, parts.slice(1).map(({part}) => part));
    }
    return known.get(body).map(other => other.rows[row.sectionRowIndex]).filter(Boolean);
  }
  // The rows that a toolbar acts on, however far down a long list they stand:
  // the one pressed last, and those that are ticked. A greyed button of one of
  // them refuses for all, so such rows come first.
  const lately = new Set();
  function pick(target) {
    const row = target instanceof Element && rowOf(target);
    if (!row) return;
    // A line of a form picks out nothing.
    if (inList(row) && row !== [...lately].pop()) picking++;
    lately.delete(row);
    if (lately.add(row).size > maxItems) lately.delete(lately.values().next().value);
  }
  // The right button picks the row that its menu is for.
  addEventListener('contextmenu', event => { if (event.isTrusted) pick(event.target); }, true);
  function chosen() {
    const pressed = [...lately].filter(row => row.isConnected || !lately.delete(row)).reverse();
    const order = foremost(new Set([...selected(), ...pressed]), maxItems);
    return [...new Set([...pressed.slice(0, 1), ...order])].slice(0, maxItems);
  }
  // The rows that are ticked, or that the table marks as selected.
  const ticked = 'input[type=checkbox]:checked,input[type=radio]:checked,[aria-selected=true],[aria-checked=true]';
  function selected() {
    const found = new Set();
    for (const el of document.querySelectorAll(ticked + ',[class*=selected],[class*=checked]')) {
      const row = el.closest(rows);
      if (row && !found.has(row) && (el.matches(ticked) ||
          ([...el.classList].some(token => /(?:^|[-_])(?:selected|checked)$/i.test(token)) && ofData(row)))) found.add(row);
      if (found.size >= maxRows) break;
    }
    return found;
  }
  // Where not all of them can be looked at, those with a greyed or a hidden
  // control go first.
  const maxRows = 1024;
  function foremost(found, most) {
    if (found.size <= most) return [...found];
    const rank = row => row.querySelector(':disabled,[aria-disabled=true],[class*=disabled]') ? 0 :
      [...row.querySelectorAll(controls)].slice(0, 32).some(one => one.checkVisibility?.({opacityProperty:true, visibilityProperty:true}) === false) ? 1 : 2;
    return [...found].map(row => [rank(row), row]).sort(([a], [b]) => a - b).slice(0, most).map(([, row]) => row);
  }
  // The row of the last act a scan was made for, and when a scan last ran.
  let pinned, scannedAt = 0, outOfSight = false;
  // A scan made out of sight, where every button reads as hidden, is no good
  // once the page can be seen again.
  const stale = () => outOfSight && document.visibilityState !== 'hidden';
  // `focus` is the control just used. The controls of its row are read even on
  // a page too large to read whole: its own grey button must be heard.
  function scan(focus) {
    const found = new Map(), menus = new Map();
    pinned = focus instanceof Element ? focus.closest(rows) : null;
    const nodes = [], near = new Set(), beside = new Map();
    for (const row of [...(pinned ? [pinned] : []), ...chosen()]) {
      if (nodes.length >= maxControls / 2) break;
      for (const one of [row, ...twins(row, beside)]) {
        if (near.has(one)) continue;
        near.add(one);
        nodes.push(...[...one.querySelectorAll(controls)].slice(0, 32));
      }
    }
    const first = new Set(nodes), marked = [];
    const walker = document.createTreeWalker(document, NodeFilter.SHOW_ELEMENT);
    let whole = false;
    for (let i = 0; i < 4096 && nodes.length < maxControls; i++) {
      const el = walker.nextNode();
      if (!el) { whole = true; break; }
      scanCost++;
      if (el.matches('[aria-controls][aria-expanded=true]')) {
        const key = el.getAttribute('aria-controls');
        if (key.length < 64) menus.set(key, menus.has(key) ? null : objectIn(el));
      }
      if (first.has(el) || !el.matches(controls)) continue;
      if (el.matches(plain)) nodes.push(el);
      else if (marked.length < maxControls) marked.push(el);
    }
    nodes.push(...marked.slice(0, Math.max(0, maxControls - nodes.length)));
    // A key whose only entries so far are fillable fields, switches or other
    // choices, not pushbuttons (a date picker's input beside a row's "edit"):
    // a box speaks for the record only until a real, visible button for the
    // same (object, action) turns up, and an enabled box among several then
    // still beats a disabled or hidden one.
    const boxes = boxed = new Set(), sure = new Set(), stands = new Set();
    spoken = new Map();
    for (const el of nodes) {
      scanCost += 16;
      const item = itemFor(el, menus);
      if (item && first.has(el)) sure.add(item.object + ':' + item.action);
      // A grey button stays one, whatever has since been written on it.
      const field = fills(el) && !greyed.has(el);
      if (!item) {
        // A toolbar or a form's own "save" names no record of its own; what
        // it currently says is still worth keeping, by its verb, for the
        // object-less button evidence a click on it (or on a field beside it)
        // produces later.
        const verb = !field && (pressable(el) || greyed.has(el)) && objectIn(el) === undefined &&
          (greyed.get(el)?.verb || controlAction(el));
        if (verb && spoken.get(verb) !== 'enabled') spoken.set(verb, availability(el));
        continue;
      }
      const key = item.object + ':' + item.action;
      const other = found.get(key), box = field;
      if (box && item.state === 'enabled' && worked.has(recordOf(el))) stands.add(key);
      // The edge accepts one entry per (object, action). Only an explicitly
      // selected control can break a tie between distinct response IDs.
      if (other === null || (other && other.source !== item.source)) {
        found.set(key, null);
        continue;
      }
      // A box never overrides a button already found, and never overrides
      // another box unless this one is enabled.
      if (other && box && !(boxes.has(key) && item.state === 'enabled')) {
        lend(item, other, !boxes.has(key));
        continue;
      }
      if (other) lend(other, item, !box);
      // The first button for this key always replaces whatever box held it.
      if (!box && boxes.delete(key)) {
        found.set(key, item);
        continue;
      }
      if (box) boxes.add(key);
      else if (other && coveredItems.has(other) !== coveredItems.has(item)) {
        if (coveredItems.has(item)) continue;
      } else if (other && other.state !== item.state) {
        if (item.state === 'hidden') continue;
        if (other.state !== 'hidden') item.state = 'unknown';
      }
      found.set(key, item);
    }
    // A look at the page that was cut short may have missed the button that
    // is in sight, in a table of its own.
    for (const [key, item] of found) {
      if (!item || (!whole && item.state === 'hidden' && !sure.has(key) && document.visibilityState !== 'hidden')) found.delete(key);
      else if (coveredItems.has(item)) item.state = 'unknown';
      else if (item.state === 'hidden' && stands.has(key)) item.state = 'enabled';
    }
    for (const key of sent.keys()) if (!found.has(key)) sent.delete(key);
    snapshot = found;
    dirty = false;
    outOfSight = document.visibilityState === 'hidden';
    scannedAt = performance.now();
    return menus;
  }
  // What a record's own button for this, or a page-level one with no record,
  // currently says - run after a fresh scan, so it is never a stale answer.
  // A box's own verb stands for 'edit' here, the same as its fallback below.
  function buttonSays(act) {
    // Out of sight, every button reads as hidden: what it said when used stands.
    if (act.said && act.said !== 'enabled' && document.visibilityState === 'hidden') return act.said;
    if (act.button) return spoken.get(act.button.action === 'unknown' && fills(act.el) ? 'edit' : act.button.action);
    const key = act.item.object + ':' + act.item.action;
    return boxed.has(key) ? undefined : snapshot.get(key)?.state;
  }
  // A box, a choice or a switch only stands in for a record's own button, so
  // a script - or a shortcut, which names no control of its own either - must
  // never use one to claim more than that button currently allows; a press
  // answers for itself unless its own button has since gone grey. A switch a
  // real click just used is the one exception: flipping it off is often the
  // only way to reach its row's own edit, so only a script or a shortcut may
  // still be turned down by the button it shares an action with.
  function overruled(act, scripted) {
    if (!(act.el instanceof Element)) return false; // a click borrowed from another frame
    const says = act.said === 'enabled' && !scripted ? undefined : buttonSays(act);
    if (says === 'disabled') return scripted || act.key || (fills(act.el) && !act.el.matches('[role=switch]'));
    return scripted && (says === 'unknown' || (says === 'hidden' && document.visibilityState === 'hidden'));
  }
  // Scans ahead of building a record of an act, so `buttonSays` above never
  // answers from a scan older than the act it judges; `said` keeps that
  // answer for `overruled` to compare against what a later report asks for.
  function done(part, el, lasts) {
    // A person acts a few times a second at most, so this is not held to the
    // budget of passive scans. Typing in one box scans once a second.
    const row = el.closest(rows);
    if (stale() || ((dirty || (row && row !== pinned)) && !(interaction?.el === el && performance.now() - scannedAt < 1000))) scan(el);
    const act = {...part, el, at: performance.now()};
    return {...act, said: buttonSays(act), until: act.at + lasts};
  }
  // The act a request opened now would answer for, while it is still fresh.
  function live() {
    if (!interaction || performance.now() >= interaction.until) return;
    const {typed, button} = interaction;
    if (typed && button?.untouched && !intact()) delete button.untouched;
    return interaction;
  }

  // Coalesce DOM changes until actual traffic. Metadata-only reports still
  // link fresh origin responses to this document. No separate reporting IO.
  // Whether the code asking for a request now comes from outside the page.
  // Called from the wrapped fetch and XHR, so the caller is on the stack.
  const fromOutside = () => foreignRun > 0 || !fromPage(capture().stack);
  // `aside`: the report does not travel, so what it names is not told yet.
  function report(prefetch, outside, aside, act = live(), room = maxBytes) {
    if (seq >= 0xffffffff) return;
    const scripted = outside || fromOutside();
    examine();
    const now = performance.now();
    if (now - interval >= 250) { scanCost = 0; interval = now; }
    // Every request made while the click is being answered. One the page did
    // not start says so beside it, for the gateway to weigh.
    const clicked = act && now < act.until ? act : undefined;
    const current = clicked?.item;
    catchUp();
    if ((dirty || stale()) && ((clicked && now - clicked.at < 1000) || scanCost < 16384)) scan(clicked?.el);
    // A box or a shortcut stands in for a button. One that something outside
    // the page got out of the way, perhaps since the act, is still missed.
    let lost;
    if (clicked?.el instanceof Element && (clicked.key || fills(clicked.el))) {
      lost = clicked.item ? veiledFor(clicked.el, clicked.item.action) : veiledFor(clicked.el, clicked.button.action) ||
        unplaced.get(location.pathname + ' ' + clicked.button.action);
    }
    const stamp = {v:1, page, seq:++seq, prefetch, items:[]};
    if (scripted) stamp.scripted = true;
    // The state at the click, as for a record's control - unless its record's
    // own button has since said otherwise, and this act may no longer use it.
    if (clicked?.button) {
      stamp.button = {...clicked.button, ...(overruled(clicked, scripted) && {state: buttonSays(clicked)})};
      if (lost && stamp.button.state === 'enabled') {
        stamp.button.tamper ||= lost;
        delete stamp.button.untouched;
      }
    }
    if (overflowed) stamp.tamper = overflowed;
    // A toolbar acts on rows that carry no control of their own.
    for (const row of shifted) {
      if (!row.isConnected) shifted.delete(row);
      else stamp.tamper ||= renamed.get(row);
    }
    // A changed control the report cannot tie to an object is noted for the page.
    for (const [el, cause] of tampered) {
      if (!el.isConnected) tampered.delete(el);
      else if (!itemFor(el, new Map())) stamp.tamper ||= cause;
    }
    const encode = value => encodeURIComponent(JSON.stringify(value));
    let size = encode(stamp).length;
    const entries = dirty ? [] : [...snapshot];
    if (localContext) entries.unshift(...selections());
    const preferred = current && current.object + ':' + current.action;
    // The clicked record's other controls, greyed ones above all, travel with it.
    const beside = item => item.object === current?.object;
    if (current) entries.sort(([, a], [, b]) => beside(b) - beside(a));
    if (preferred) {
      // The state at the click counts, not a passive scan's: a menu closes
      // and a button locks itself before the request leaves, and a background
      // scan reads a combobox or date picker without knowing it was just
      // pressed (see availability()'s pressed argument), so it alone must
      // never downgrade a click's own reading to unknown.
      const known = snapshot.get(preferred);
      // A box or a shortcut hears of a missing button through `lost`.
      const tamper = (known && !absent.has(known) && known.tamper) || current.tamper || lost;
      // A later answer may have listed the record again.
      const bound = sources.get(current.object), newest = known || (bound?.size === 1 && bound.values().next().value);
      entries.unshift([preferred, {...current, ...(newest?.source && {source:newest.source}),
        ...(overruled(clicked, scripted) && {state: buttonSays(clicked)}), ...(tamper && {tamper})}]);
    }
    for (const [key, item] of entries) {
      if (key === preferred && stamp.items.length) continue;
      const bindings = sources.get(item.object);
      // The clicked control was bound when it was clicked. The form a dialog
      // loaded may have mixed the number since; the gateway checks the source.
      if (key !== preferred && item.source !== page && (!bindings || ![...bindings.values()].some(binding => {
        if (item.selection) return binding?.offer?.source === item.source && seq - binding.offer.seq < sourceWindow;
        return binding?.source === item.source && objSeq - binding.touched < sourceWindow;
      }))) continue;
      const signature = item.source + ':' + item.state + ':' + (item.tamper || '');
      if (!item.selection && sent.get(key) === signature && !beside(item)) continue;
      if (stamp.items.length >= maxItems) break;
      size += encode(item).length + (stamp.items.length ? 3 : 0); // %2C
      if (size > room) break;
      stamp.items.push(item);
      if (!aside && !item.selection && snapshot.has(key)) sent.set(key, signature);
    }
    return {encoded:encode(stamp), stamp:{seq, prefetch}, click:clicked};
  }

  // A same-origin sibling frame of this tab, asking for this document's most
  // recent click. Only reachable through the frame tree, never across tabs.
  try { window.__xshieldClick = () => {
    const act = live();
    if (!act) return;
    // Both frames keep the click alive by the clock of the one that has it.
    act.clock ||= () => performance.now();
    return report(false);
  }; } catch {}
  // The report of a request. Without a click of its own, the nearest click of
  // another frame of this tab travels instead; what the answer shows is still
  // this document's.
  function reported(prefetch, outside, act = live()) {
    const lent = act ? undefined : borrowedClick();
    const event = report(prefetch, outside, !!lent, act);
    return event && lent ? {...event, encoded:lent.encoded, click:lent.click} : event;
  }
  function borrowedClick() {
    const seen = new Set(), queue = [window.top];
    for (let i = 0; i < 24 && queue.length; i++) {
      const view = queue.shift();
      if (!view || seen.has(view)) continue;
      seen.add(view);
      try {
        const lent = view !== window && view.__xshieldClick?.();
        if (lent) return {encoded: lent.encoded, click: lent.click};
      } catch {}
      try { for (let j = 0; j < view.frames.length && j < 8; j++) queue.push(view.frames[j]); } catch {}
    }
  }
  // A click lasts while what it set off is still being answered.
  function answered(click) {
    const now = click && (click.clock?.() ?? performance.now());
    if (click) click.until = Math.min(click.at + 10000, Math.max(click.until, now + 1000));
  }

  // Carried only on a top-level navigation the page script cannot otherwise
  // report: a script-built address, a submitted form, a new tab or window.
  function navCookie(outside, to) {
    try {
      const address = to && to.length <= 2048 && encodeURIComponent(to);
      // A browser drops a cookie that is longer than 4 KB, name and all.
      const room = address && 4000 - address.length;
      const event = room > 0 && report(false, outside, true, undefined, room);
      if (!event || event.encoded.length > room) return;
      const secure = location.protocol === 'https:' ? ';Secure' : '';
      cookieSet.call(document, '_pgc=' + event.encoded + ':' + address +
        ';Path=/;Max-Age=10;SameSite=Strict' + secure);
    } catch {}
  }
  function destination(url) {
    try {
      const parsed = new URL(url, document.baseURI);
      if (parsed.origin === location.origin) return parsed.pathname + parsed.search;
    } catch {}
  }
  // A target naming a frame of this tab, not a window or this document itself.
  function targetsFrame(target) {
    if (!target || /^_(?:self|blank|parent|top)$/i.test(target)) return false;
    try { return !!window.frames[target]; } catch { return false; }
  }
  if (window.navigation) {
    navigation.addEventListener('navigate', ev => {
      if (ev.hashChange || ev.destination?.sameDocument || ev.navigationType === 'reload' || !ev.canIntercept) return;
      const to = destination(ev.destination?.url);
      if (!to) return;
      // A submission leaves no useful stack; the wrapped `submit` judged it already.
      const outside = ev.formData ? formForeign : !fromPage(capture().stack);
      navCookie(outside, to);
    });
  }
  const originalSubmit = window.HTMLFormElement.prototype.submit;
  let formForeign = false;
  window.HTMLFormElement.prototype.submit = function(...args) {
    formForeign = foreignRun > 0 || !fromPage(capture().stack);
    try { return originalSubmit.apply(this, args); } finally { formForeign = false; }
  };
  const originalOpen = window.open;
  window.open = function(url, ...rest) {
    navCookie(foreignRun > 0 || !fromPage(capture().stack), destination(url));
    return originalOpen.call(this, url, ...rest);
  };
  // A form aimed at a frame of this tab navigates that frame, not this
  // document; its own `navigate` event never reaches us.
  addEventListener('submit', event => {
    const form = event.target;
    if (form instanceof HTMLFormElement && targetsFrame(form.target)) {
      navCookie(foreignRun > 0 || !fromPage(capture().stack), destination(form.action));
    }
  }, true);
  // Loading a frame by address is a navigation of its own.
  {
    const descriptor = Object.getOwnPropertyDescriptor(window.HTMLIFrameElement.prototype, 'src');
    if (descriptor?.set) {
      Object.defineProperty(window.HTMLIFrameElement.prototype, 'src', {...descriptor, set(value) {
        navCookie(foreignRun > 0 || !fromPage(capture().stack), destination(value));
        descriptor.set.call(this, value);
      }});
    }
  }
  method(window.HTMLIFrameElement, 'setAttribute', (el, args) => {
    if (String(args[0]).toLowerCase() === 'src') {
      navCookie(foreignRun > 0 || !fromPage(capture().stack), destination(args[1]));
    }
  });

  function local(url) {
    if (!(typeof url === 'string' || url instanceof URL)) return;
    const parsed = new URL(url, document.baseURI);
    if (parsed.origin !== location.origin || !/^https?:$/.test(parsed.protocol) || parsed.username || parsed.password ||
        parsed.pathname.startsWith('/_xshield/') || parsed.href.length > 4096 ||
        [...parsed.searchParams.keys()].some(key => /credential|access[-_]?key/i.test(key))) return;
    return parsed;
  }
  // A request the application signs is reported too: it signs before we add
  // the header, and the gateway takes the header off before the origin.
  const skip = name => /^x-xshield-page$|^range$|^if-range$|^x-amz-|^x-goog-/i.test(name);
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
          event = reported(background(url, headers.get('purpose') || headers.get('x-purpose')));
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
      if (event.click) answered(event.click);
      try { track(response, event.stamp); } catch {}
      return response;
    });
  };

  // XHR follows redirects by itself and keeps added headers. Applications
  // add their own headers to same-origin requests in the same way.
  // The gateway omits this once it has seen the site redirect a reported
  // request to another host.
  if (!tag.dataset.xhr) return;
  const proto = XMLHttpRequest.prototype;
  const {open, setRequestHeader, send} = proto;
  const requests = new WeakMap();
  proto.open = function(method, url, ...args) {
    requests.delete(this);
    const result = open.call(this, method, url, ...args);
    try {
      const target = args.length <= 1 && local(url);
      // A library may send from a later task; the call that opened it is
      // still the caller's, and the act it was opened under is the one it
      // still answers for, not whatever is live by the time it finally sends.
      if (target) requests.set(this, {url:target, prefetch:background(target), outside:fromOutside(), act:live()});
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
      const event = state && reported(state.prefetch, state.outside, state.act);
      if (event) {
        setRequestHeader.call(this, header, event.encoded);
        const ready = () => {
          if (this.readyState !== 4 && this.readyState !== 1) return;
          this.removeEventListener('readystatechange', ready, true);
          if (this.readyState === 4 && event.click) answered(event.click);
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
