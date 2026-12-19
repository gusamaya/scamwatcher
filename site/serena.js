/* ScamWatcher website: Ask Serena chat, and privacy-friendly visit counting.
   Nothing is stored in the browser: no cookies, no local storage. The chat
   conversation lives only in this page and is gone when it's closed. */
(function () {
  'use strict';
  var API = 'https://scamwatcher.onrender.com';

  /* ---------- Visit counting (no cookies, no personal details) ---------- */
  function send(data) {
    try {
      var body = JSON.stringify(data);
      if (navigator.sendBeacon) {
        navigator.sendBeacon(API + '/api/hit', new Blob([body], { type: 'text/plain' }));
      } else {
        fetch(API + '/api/hit', { method: 'POST', body: body, mode: 'no-cors', keepalive: true });
      }
    } catch (e) { /* counting must never break the page */ }
  }
  var ref = '';
  try { ref = document.referrer ? new URL(document.referrer).origin + '/' : ''; } catch (e) {}
  var utm = '';
  try { utm = new URLSearchParams(location.search).get('utm_source') || ''; } catch (e) {}
  send({ p: location.pathname, r: ref, s: utm });
  document.addEventListener('click', function (e) {
    var t = e.target.closest && e.target.closest('.copy-btn');
    if (t) send({ event: 'copy_email' });
  });

  /* ---------------------------- Ask Serena ---------------------------- */
  var GREETING = "Hi, I'm Serena, ScamWatcher's digital assistant. Ask me anything about scams or staying safe online. I can't see your messages, so for a proper check, send it to us.";
  var CHIPS = [
    "I have an email or text I'm unsure about",
    'How do I know if something is a scam?',
    "I've already clicked a link or paid. What now?",
    'What is ScamWatcher?'
  ];
  var history = [];
  var busy = false;
  var root, panel, log, input, sendBtn, launcher, chips;

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text) n.textContent = text;
    return n;
  }

  function addMessage(role, text) {
    var m = el('div', 'sw-msg sw-msg-' + (role === 'user' ? 'user' : 'bot'));
    var who = el('span', 'sw-visually-hidden', role === 'user' ? 'You said: ' : 'Serena said: ');
    m.appendChild(who);
    // Plain text only (never HTML), keeping line breaks.
    text.split('\n').forEach(function (line, i) {
      if (i) m.appendChild(document.createElement('br'));
      m.appendChild(document.createTextNode(line));
    });
    log.appendChild(m);
    log.scrollTop = log.scrollHeight;
    return m;
  }

  function setBusy(on) {
    busy = on;
    sendBtn.disabled = on;
    var t = log.querySelector('.sw-typing');
    if (on && !t) {
      t = el('div', 'sw-msg sw-msg-bot sw-typing');
      t.setAttribute('aria-label', 'Serena is typing');
      t.appendChild(el('span')); t.appendChild(el('span')); t.appendChild(el('span'));
      log.appendChild(t);
      log.scrollTop = log.scrollHeight;
    } else if (!on && t) {
      t.remove();
    }
  }

  function ask(text) {
    text = (text || '').trim();
    if (!text || busy) return;
    if (chips) { chips.remove(); chips = null; }
    addMessage('user', text);
    history.push({ role: 'user', content: text.slice(0, 1500) });
    input.value = '';
    setBusy(true);
    fetch(API + '/api/chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ messages: history.slice(-16) })
    }).then(function (r) { return r.json().catch(function () { return {}; }); })
      .then(function (data) {
        var reply = (data && (data.reply || data.error)) ||
          "Sorry, I couldn't answer just now. You can still send the message to us for a free check.";
        setBusy(false);
        addMessage('bot', reply);
        if (data && data.reply) history.push({ role: 'assistant', content: reply });
      })
      .catch(function () {
        setBusy(false);
        addMessage('bot', "Sorry, I couldn't connect just now. Please try again, or send the message to us for a free check.");
      })
      .then(function () { input.focus(); });
  }

  function open() {
    if (!panel) build();
    root.classList.add('is-open');
    launcher.setAttribute('aria-expanded', 'true');
    panel.hidden = false;
    input.focus();
  }

  function close() {
    root.classList.remove('is-open');
    launcher.setAttribute('aria-expanded', 'false');
    panel.hidden = true;
    launcher.focus();
  }

  function build() {
    panel = el('section', 'sw-panel');
    panel.id = 'sw-chat-panel';
    panel.setAttribute('role', 'dialog');
    panel.setAttribute('aria-label', 'Ask Serena, ScamWatcher digital assistant');
    panel.hidden = true;

    var head = el('div', 'sw-head');
    var avatar = el('span', 'sw-avatar', 'S');
    avatar.setAttribute('aria-hidden', 'true');
    var title = el('div', 'sw-title');
    title.appendChild(el('strong', '', 'Serena'));
    title.appendChild(el('span', '', 'ScamWatcher digital assistant'));
    var x = el('button', 'sw-close', '×');
    x.type = 'button';
    x.setAttribute('aria-label', 'Close chat');
    x.addEventListener('click', close);
    head.appendChild(avatar); head.appendChild(title); head.appendChild(x);

    log = el('div', 'sw-log');
    log.setAttribute('role', 'log');
    log.setAttribute('aria-live', 'polite');
    addMessage('bot', GREETING);

    chips = el('div', 'sw-chips');
    CHIPS.forEach(function (c) {
      var b = el('button', 'sw-chip', c);
      b.type = 'button';
      b.addEventListener('click', function () { ask(c); });
      chips.appendChild(b);
    });
    log.appendChild(chips);

    var form = el('form', 'sw-form');
    var label = el('label', 'sw-visually-hidden', 'Your question');
    label.setAttribute('for', 'sw-input');
    input = el('textarea', 'sw-input');
    input.id = 'sw-input';
    input.rows = 2;
    input.maxLength = 1500;
    input.placeholder = 'Type your question…';
    input.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); ask(input.value); }
    });
    sendBtn = el('button', 'sw-send', 'Send');
    sendBtn.type = 'submit';
    form.appendChild(label); form.appendChild(input); form.appendChild(sendBtn);
    form.addEventListener('submit', function (e) { e.preventDefault(); ask(input.value); });

    var foot = el('p', 'sw-foot');
    foot.appendChild(document.createTextNode("Serena is an AI assistant and can make mistakes. Don't share passwords, codes or card numbers. Need a full check? "));
    var a = el('a', '', 'Send it to us');
    a.href = '/check/';
    foot.appendChild(a);
    foot.appendChild(document.createTextNode('.'));

    panel.appendChild(head); panel.appendChild(log); panel.appendChild(form); panel.appendChild(foot);
    root.appendChild(panel);
    panel.addEventListener('keydown', function (e) { if (e.key === 'Escape') close(); });
  }

  function init() {
    root = el('div', 'sw-chat');
    launcher = el('button', 'sw-launcher');
    launcher.type = 'button';
    launcher.setAttribute('aria-expanded', 'false');
    launcher.setAttribute('aria-controls', 'sw-chat-panel');
    var icon = el('span', 'sw-launcher-icon', '💬');
    icon.setAttribute('aria-hidden', 'true');
    launcher.appendChild(icon);
    launcher.appendChild(el('span', '', 'Ask Serena'));
    launcher.addEventListener('click', function () {
      if (root.classList.contains('is-open')) close(); else open();
    });
    root.appendChild(launcher);
    document.body.appendChild(root);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
