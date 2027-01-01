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
  // Front-end canary. Page code writes the DOM through the calls wrapped
  // below. A control that becomes usable through any other write was changed
  // from developer tools, the console or a userscript. This only observes:
  // nothing is blocked and the page behaves the same.
  const later = setTimeout.bind(window);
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
  let writes = new Map(), forget = 0;
  // `judged` asks for the caller's stack. Writes that cannot make a control
  // usable are only noted, because taking a stack costs time.
  function wrote(node, what, judged = true) {
    // Nothing is observed on a detached node; attaching it is its own write.
    if (!node || node.isConnected === false) return;
    let seen = writes.get(node);
    if (!seen) writes.set(node, seen = new Map());
    if (!seen.get(what)) seen.set(what, judged ? capture() : null);
    // Observer records are delivered before this task ends.
    forget ||= later(() => { writes = new Map(); forget = 0; });
  }
  function foreign(node, what) {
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
  const rows = 'tr,[role=row],li,article';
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
      try { note(this, args); } catch {}
      return original.apply(this, args);
    };
  }
  function setter(type, property, note) {
    const descriptor = type && Object.getOwnPropertyDescriptor(type.prototype, property);
    if (!descriptor?.set) return;
    Object.defineProperty(type.prototype, property, {...descriptor, set(value) {
      try { note(this); } catch {}
      descriptor.set.call(this, value);
    }});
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
  method(window.CSSStyleDeclaration, 'setProperty', (declaration, args) => noteStyle(declaration, args[0]));
  method(window.CSSStyleDeclaration, 'removeProperty', (declaration, args) => noteStyle(declaration, args[0]));
  setter(window.CSSStyleDeclaration, 'cssText', declaration => noteStyle(declaration));
  const children = (node, args) => wrote(node, 'children');
  // These can also insert beside the element, into its parent.
  const around = node => { wrote(node, 'children'); wrote(node.parentNode, 'children'); };
  const beside = node => wrote(node.parentNode, 'children');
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
    method(window.Range, name, range => {
      const start = range.startContainer;
      wrote(start, 'children');
      wrote(start.parentNode, 'children');
    });
  }
  setter(Element, 'innerHTML', el => wrote(el, 'children'));
  setter(Element, 'outerHTML', beside);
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
  const micro = queueMicrotask.bind(window);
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
  // Set when code outside the page wrote a stylesheet.
  let outside = false;
  // A media list does not say which sheet it belongs to.
  function restyle(sheet) {
    sightOf = sightSeen = undefined;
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
  // differently without the page having written it.
  function learnRules() {
    let changed = false;
    for (const sheet of sheets()) {
      const text = rulesOf(sheet), before = sheetRules.get(sheet);
      if (before !== undefined && before !== text && !writtenAll && !written.has(sheet)) {
        changed = true;
        strange.add(sheet);
      }
      sheetRules.set(sheet, text);
    }
    return changed;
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
  const declared = /(?:^|;)\s*(display|visibility|opacity|content-visibility)\s*:([^;]*)/gi;
  const saying = (property, value, strong) => ({property, strong, hides: property === 'opacity' ?
    parseFloat(value) <= 0 : value.toLowerCase() === sight[property], vague: /^(?:inherit|revert|revert-layer)$|var\(/i.test(value)});
  // Each of these that an element's own style sets. Read from the text: asking
  // the object would redefine a dozen properties on it.
  function inlineSight(box, property) {
    let last;
    for (const [, name, text] of (box.getAttribute('style') || '').matchAll(declared)) {
      const strong = /!\s*important/i.test(text);
      if (name.toLowerCase() === property && (strong || !last?.strong)) last = saying(property, text.replace(/!.*/, '').trim(), strong);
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
  // Whether the page's sheets can be read, as they are now. Looked at once in
  // a turn: nobody else's code runs in between.
  let sightSeen;
  function readSight() {
    if (sightSeen !== undefined) return sightSeen;
    queueMicrotask(() => { sightSeen = undefined; });
    try {
      const own = sheets().filter(sheet => !sheet.disabled && !strange.has(sheet) && !strange.has(sheet.ownerNode));
      const now = own.flatMap(sheet => [sheet, sheet.media?.mediaText, sheet.cssRules.length]);
      if (now.length === sightOf?.length && now.every((part, i) => part === sightOf[i])) return sightSeen = true;
      const found = new Map();
      let order = 0;
      const read = (rules, around, media, layer, doubt) => {
        for (const rule of rules) {
          const ruled = kindOf(rule, 'CSSStyleRule'), bare = kindOf(rule, 'CSSNestedDeclarations');
          const medium = rule.media?.mediaText, layered = kindOf(rule, 'CSSLayerBlockRule') ? rule.name : rule.layerName;
          const selector = ruled ? rule.selectorText.replaceAll('&', ':is(' + around + ')') : around;
          if (ruled || bare) {
            const style = ruled ? styleOf.call(rule) : rule.style;
            for (const property in sight) {
              const value = style.getPropertyValue(property);
              for (const part of value ? split(selector, /,/) : []) {
                const key = keyOf(part), said = {...saying(property, value, !!style.getPropertyPriority(property)),
                  selector: part, weight: weight(part), order: order++, media, layer, doubt};
                if (found.has(key)) found.get(key).push(said); else found.set(key, [said]);
              }
            }
          } else if (kindOf(rule, 'CSSStartingStyleRule') || (kindOf(rule, 'CSSSupportsRule') && !CSS.supports(rule.conditionText))) continue;
          read(rule.styleSheet?.cssRules || rule.cssRules || [], selector, medium ? [...media, medium] : media,
            layered === undefined || layered === null ? layer : layer + '/' + (layered || order),
            doubt || kindOf(rule, 'CSSContainerRule') || kindOf(rule, 'CSSScopeRule'));
        }
      };
      for (const sheet of own) read(sheet.cssRules, ':root', [sheet.media?.mediaText || ''], '', false);
      [sightRules, sightOf] = [found, now];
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
    const [first] = top.sort((a, b) => b.weight - a.weight || b.order - a.order);
    // Which of two layers comes later is not worked out.
    if (first.vague || top.some(rule => rule.layer !== first.layer && (rule.vague || rule.hides !== first.hides))) return 'unsure';
    return first.hides ? 'hidden' : 'shown';
  }
  // What the page itself says about a box. `pointed`: once the pointer is on it.
  function said(box, property, pointed) {
    const own = inlineSight(box, property);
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
  function putAway(el) {
    if (el.closest('[hidden],dialog:not([open]),[popover],details:not([open])')) return true;
    for (let box = el; box; box = box.parentElement) {
      const now = getComputedStyle(box);
      for (const property in sight) {
        if (now.getPropertyValue(property) === sight[property] &&
            (['hidden', 'unsure'].includes(said(box, property)) || box.getAnimations().length)) return true;
      }
    }
    return false;
  }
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
    said(box, property) === 'hidden' && !box.getAnimations().length);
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
  function labelled(el) {
    const text = el?.textContent;
    if (text && text.length <= 64) return action(text.trim().replace(/(?<=[\u3400-\u9fff])\s+(?=[\u3400-\u9fff])/g, ''));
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
  // The first cell that holds words. A table may lead with checkboxes, and a
  // component library wraps the value in its own elements and comments.
  function leading(row) {
    let cell = row.firstElementChild;
    for (let i = 0; cell && i < 3; i++, cell = cell.nextElementSibling) {
      if (!cell.matches('td,th,[role=cell],[role=gridcell]')) return;
      if (!cell.textContent.trim()) continue;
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
  // Whether one change alters what a button would act on.
  function weigh(record) {
    const node = record.target, el = node.nodeType === 1 ? node : node.parentElement;
    if (touched || !el || editor(el)) return;
    let cause;
    if (record.type === 'attributes') {
      const name = record.attributeName, data = name.startsWith('data-');
      if ((!data && !picks.includes(name)) || el === document.documentElement || el === document.body ||
          record.oldValue === el.getAttribute(name)) return;
      // Programs add data attributes of their own. These pick or number.
      if (data && !idKey(name.slice(5)) && !/select|check|current|active/.test(name) &&
          (record.oldValue === null || foreignOwn.get(el)?.has(name))) return;
      cause = foreign(el, name);
      if (cause && data && writes.get(el)?.has('dataset')) cause = foreign(el, 'dataset');
    } else if (record.type === 'characterData') {
      if (el.closest(subjects)) cause = foreign(node, 'text');
    } else if (!el.closest('select,datalist')) {
      // A node still on the page was moved, and counts where it arrived.
      const changed = [...record.addedNodes, ...[...record.removedNodes].filter(child => !child.isConnected)];
      if (changed.length && (el.closest(subjects) || changed.some(child => child.nodeType === 1 &&
          (child.matches(subjects) || child.querySelector(subjects))))) cause = foreign(node, 'children');
    }
    if (cause) touched = true;
  }
  function rename(records) {
    if (!loaded) return;
    for (const record of records) {
      weigh(record);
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
        if (attr.name === 'data-menu-id' || (!value && !/\d/.test(attr.value))) continue;
        const hint = collection(attr.name.slice(5));
        if (!value || (id && value !== id) || (kind && hint && kind !== hint)) return null;
        id = value;
        kind ||= hint;
      }
      if (id) {
        const row = el.closest(rows);
        if (row) named.set(row, identityOf(row));
        return {id, kind, moved: moved || (row && renamed.get(row))};
      }
      if (el.matches(rows)) {
        named.set(el, identityOf(el));
        const rowId = /^(?:row|item|record|order)[-_](.+)$/i.exec(el.id);
        if (rowId && identifier(rowId[1])) return {id:rowId[1], kind, moved};
        const number = leading(el);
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
  // `pressed`: a person just used this very control, so its own read-only
  // input (a combobox or a date picker draws one to hold the chosen text) is
  // no obstacle, and neither is an invisible box a library lays over a drawn
  // one. `opened`: the control has a list or a calendar up, where read-only
  // means only that it cannot be typed into, not that it cannot be used.
  function availability(el, pressed, opened) {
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
  // Set once something other than the page has restyled an element: a spot
  // with no mark of its own (below) then has no earlier look left to compare
  // a click against, so it stops counting until the page loads again.
  let restyled = false;
  // A word, a picture or a cell the page made pressable with no mark a
  // selector finds: its own onclick, a listener it registered itself (heard),
  // or, for the clicked node itself, a hand cursor the row it sits in does
  // not already carry (a row-wide hand does not make every cell in it one).
  function spot(node) {
    const row = node.closest(rows), handRow = row && getComputedStyle(row).cursor === 'pointer';
    for (let el = node, i = 0; el && el !== row && el !== document.body && i < 4; i++, el = el.parentElement) {
      if (el.querySelector(controls)) return;
      if (typeof el.onclick === 'function' || heard.has(el) || (!i && !handRow && getComputedStyle(el).cursor === 'pointer')) {
        return clean() && !restyled ? el : undefined;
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
    const own = state === 'enabled' && (ref?.moved || tampered.get(el));
    // A box stands in for the missing button, and a grey button that was got
    // out of the way is the missing one.
    const missing = !own && (state === 'enabled' ? fills(el) : greyed.has(el)) && veiledFor(el, verb);
    const cause = own || missing;
    const item = {source: data.source, object, action: verb, state, ...(cause && {tamper: cause})};
    if (missing) absent.add(item);
    return item;
  }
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
  // A record's own grey button says no to its boxes for as long as it is
  // there: what each grey button was read to name, and what a record lost
  // when something outside the page hid, removed or moved its button.
  const greyed = new WeakMap(), veiled = new WeakMap(), unplaced = new Map();
  const recordOf = el => el.closest(rows) || holderOf(el);
  const verbOf = el => controlAction(el, bare(el) ? undefined : link(el));
  function read(el, now, cause) {
    // Words rewritten from outside (a translator, an edit in place) do not
    // change which button a grey one is, so the first reading stands.
    if (now === 'disabled' && !greyed.has(el) && !fills(el)) {
      const verb = verbOf(el);
      // `alone`: it named no record, so it may be stood in for anywhere. Asked
      // now, while the page is as its own code left it.
      if (verb) greyed.set(el, {verb, alone: objectIn(el) === undefined});
    } else if (now !== 'disabled' && !cause) greyed.delete(el);
    usable.set(el, unmasked.has(el) ? 'unmasked' : concealed.has(el) ? 'concealed' : now);
  }
  // The page itself gave a grey button other words.
  function relabel(el) {
    if (greyed.delete(el) && ['disabled', 'concealed'].includes(usable.get(el))) read(el, 'disabled');
  }
  // `near` is where the button was.
  function veil(button, near, cause) {
    const held = greyed.get(button);
    if (!held) return;
    touched = dirty = true;
    taken.add(button);
    if (held.alone) unplaced.set(location.pathname + ' ' + held.verb, cause);
    const record = recordOf(near);
    if (record) veiled.set(record, (veiled.get(record) || new Map()).set(held.verb, cause));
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
      if (now === 'enabled' || (unmasked.has(el) && before !== 'unmasked')) taint(el, cause);
      else if (before === 'disabled' && (now === 'hidden' || concealed.has(el))) veil(el, el, cause);
    }
  }
  function inspect(records) {
    // A sheet that came or went is read again even within the same turn.
    if (records.length) sightSeen = undefined;
    borrow(records);
    const causes = new Map();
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
    for (const record of records) {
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
        const cause = foreign(target, record.attributeName);
        // <html> and <body> carry a translator's or a theme switcher's own
        // marks; a spot's lack of an earlier look to compare against is a
        // page-wide concern, not one those two trigger by themselves.
        if (cause && target !== document.documentElement && target !== document.body) restyled = true;
        if (cause && lifted && choice(target)) taint(target, cause);
        blame(target, cause, false, lifted);
        continue;
      }
      const cause = editor(target) ? undefined :
        target.nodeName === 'STYLE' ? restated(target, 'children') : foreign(target, 'children');
      for (const node of record.addedNodes) {
        if (cause && node.nodeType === 1) {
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
        if (!cause) continue;
        if (sheetNode(node) || target.nodeName === 'STYLE') styles ||= cause;
        if (node.nodeType !== 1) continue;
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
      if (cause && now === 'enabled' && before !== 'enabled' && (before !== undefined || added || lifted)) {
        taint(el, cause);
      }
    }
    // Loaded guards the parser, whose style elements are not changes. This runs
    // after the page's own changes are recorded, so they are not blamed here.
    if (styles && loaded) { revealed(styles); restyled = true; }
  }
  // Controls that became usable with no element change may have had their
  // style rules edited.
  function measure(check) {
    const risen = [], gone = [];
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
    const rewritten = learnRules() && check;
    if (rewritten) for (const el of risen) taint(el, cause);
    for (const el of gone) {
      if (rewritten) veil(el, el, cause);
      read(el, concealed.has(el) ? 'disabled' : 'hidden', rewritten && cause);
    }
  }
  let loaded = false;
  const canary = new MutationObserver(inspect);
  const watched = {subtree:true, attributes:true, attributeFilter:[...gates, 'contenteditable'], attributeOldValue:true, characterData:true};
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
    canary.observe(document.documentElement, {...watched, childList:true});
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
    mark();
  };
  const observer = new MutationObserver(records => { rename(records); mark(); });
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
  function clean() {
    examine();
    rename(observer.takeRecords());
    return loaded && !touched && !overflowed && document.visibilityState !== 'hidden';
  }
  // `forced` is a row a prior click or drag picked out, with no button of its
  // own, offered again for a shortcut with no record of its own either.
  function buttonFor(el, forced) {
    if (!(forced || el.matches('button,[role=button],[role=menuitem],input[type=button],input[type=submit],[onclick]') ||
        el.matches(choosing) || bare(el)) || objectIn(el) !== undefined) return;
    const action = controlAction(el) || 'unknown';
    const state = availability(el, true), untouched = clean();
    const tamper = state === 'enabled' && tampered.get(el);
    return {action, state, ...(tamper && {tamper}), ...(untouched && !tamper && {untouched})};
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
      act(name, event);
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
    act('click', event);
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
  function act(name, event) {
    const target = event.target instanceof Element ? event.target : undefined;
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
      interaction = {button:{action, state:'enabled', ...(clean() && {untouched:true})}, el:target, key:true, at, until:at + 2000};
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
      if (item) interaction = done({item:{...item, clicked:true}}, el, 2000);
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
          // The record's own greyed control for this action still says no.
          if (carried.action !== prior[side].action &&
              snapshot.get(carried.object + ':' + carried.action)?.state === 'disabled') carried.state = 'disabled';
        // A choice from the list the opener put up still speaks for the
        // opener, used though it was not typed into.
        } else if (floated && prior.el?.isConnected && prior.el.matches('input')) {
          carried.state = availability(prior.el, true, true);
        }
        const tamper = carried.tamper || tampered.get(el) || (floated && tampered.get(prior.el));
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
  function filled(el) {
    let act;
    if (!el.closest(overlays)) try {
      const item = itemFor(el, new Map(), true), state = availability(el, true);
      const tamper = tampered.get(el);
      if (item) act = {item:{...item, clicked:true}};
      else if (objectIn(el) === undefined && controlAction(el) === 'edit') {
        act = {button:{action:'edit', state, ...(tamper ? {tamper} : clean() && {untouched:true})}};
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
  // The row of the last act a scan was made for, and when a scan last ran.
  let pinned, scannedAt = 0;
  // `focus` is the control just used. The controls of its row are read even on
  // a page too large to read whole: its own grey button must be heard.
  function scan(focus) {
    const found = new Map(), menus = new Map();
    pinned = focus instanceof Element ? focus.closest(rows) : null;
    const nodes = pinned ? [...pinned.querySelectorAll(controls)].slice(0, 32) : [];
    const first = new Set(nodes), marked = [];
    const walker = document.createTreeWalker(document, NodeFilter.SHOW_ELEMENT);
    for (let i = 0; i < 4096 && nodes.length < maxControls; i++) {
      const el = walker.nextNode();
      if (!el) break;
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
    const boxes = boxed = new Set();
    spoken = new Map();
    for (const el of nodes) {
      scanCost += 16;
      const item = itemFor(el, menus);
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
      else if (other && other.state !== item.state) {
        if (item.state === 'hidden') continue;
        if (other.state !== 'hidden') item.state = 'unknown';
      }
      found.set(key, item);
    }
    for (const [key, item] of found) if (!item) found.delete(key);
    for (const key of sent.keys()) if (!found.has(key)) sent.delete(key);
    snapshot = found;
    dirty = false;
    scannedAt = performance.now();
    return menus;
  }
  // What a record's own button for this, or a page-level one with no record,
  // currently says - run after a fresh scan, so it is never a stale answer.
  // A box's own verb stands for 'edit' here, the same as its fallback below.
  function buttonSays(act) {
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
    const says = act.said === 'enabled' ? undefined : buttonSays(act);
    if (says === 'disabled') return scripted || act.key || (fills(act.el) && !act.el.matches('[role=switch]'));
    return scripted && says === 'unknown';
  }
  // Scans ahead of building a record of an act, so `buttonSays` above never
  // answers from a scan older than the act it judges; `said` keeps that
  // answer for `overruled` to compare against what a later report asks for.
  function done(part, el, lasts) {
    // A person acts a few times a second at most, so this is not held to the
    // budget of passive scans. Typing in one box scans once a second.
    const row = el.closest(rows);
    if ((dirty || (row && row !== pinned)) && !(interaction?.el === el && performance.now() - scannedAt < 1000)) scan(el);
    const act = {...part, el, at: performance.now()};
    return {...act, said: buttonSays(act), until: act.at + lasts};
  }
  // The act a request opened now would answer for, while it is still fresh.
  const live = () => interaction && performance.now() < interaction.until ? interaction : undefined;

  // Coalesce DOM changes until actual traffic. Metadata-only reports still
  // link fresh origin responses to this document. No separate reporting IO.
  // Whether the code asking for a request now comes from outside the page.
  // Called from the wrapped fetch and XHR, so the caller is on the stack.
  const fromOutside = () => foreignRun > 0 || !fromPage(capture().stack);
  function report(prefetch, outside, act = live()) {
    if (seq >= 0xffffffff) return;
    const scripted = outside || fromOutside();
    examine();
    const now = performance.now();
    if (now - interval >= 250) { scanCost = 0; interval = now; }
    // Every request made while the click is being answered. One the page did
    // not start says so beside it, for the gateway to weigh. A frame with
    // none of its own borrows only the click, keeping its own items and
    // bindings: a list an opened frame fetches on its own still gets bound.
    const clicked = (act && now < act.until ? act : undefined) || borrowedClick();
    const current = clicked?.item;
    const unseen = observer.takeRecords();
    rename(unseen);
    if (unseen.length) dirty = true;
    if (dirty && ((clicked && now - clicked.at < 1000) || scanCost < 16384)) scan(clicked?.el);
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
      entries.unshift([preferred, {...current, ...(known && {source:known.source}),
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
      if (size > maxBytes) break;
      stamp.items.push(item);
      if (!item.selection && snapshot.has(key)) sent.set(key, signature);
    }
    return {encoded:encode(stamp), stamp:{seq, prefetch}, click:clicked};
  }

  // A same-origin sibling frame of this tab, asking for this document's most
  // recent click itself, not a whole report: the asking frame keeps its own
  // items and bindings. Only reachable through the frame tree, never across tabs.
  try { window.__xshieldClick = () => {
    if (!interaction || performance.now() >= interaction.until) return;
    interaction.clock ||= () => performance.now();
    return interaction;
  }; } catch {}
  // The nearest click held by a sibling frame, when this document has none.
  // The top frame is its own starting point everywhere but here: queued as
  // itself it would only match the seen set and end the search at once,
  // finding none of its own iframes.
  function borrowedClick() {
    const top = window.top;
    const seen = new Set([window]);
    const queue = [];
    if (window === top) { for (let j = 0; j < top.frames.length && j < 8; j++) queue.push(top.frames[j]); }
    else queue.push(top);
    for (let i = 0; i < 24 && queue.length; i++) {
      const view = queue.shift();
      if (!view || seen.has(view)) continue;
      seen.add(view);
      try {
        const lent = view.__xshieldClick?.();
        if (lent) return lent;
      } catch {}
      try { for (let j = 0; j < view.frames.length && j < 8; j++) queue.push(view.frames[j]); } catch {}
    }
  }
  // A click lasts while what it set off is still being answered.
  function answered(click) {
    const now = click && (click.clock?.() ?? performance.now());
    if (click) click.until = Math.min(click.at + 10000, Math.max(click.until, now + 1000));
  }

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
      if (event.click) answered(event.click);
      if (event.stamp) try { track(response, event.stamp); } catch {}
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
      const event = state && report(state.prefetch, state.outside, state.act);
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
