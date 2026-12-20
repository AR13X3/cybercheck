/* Triage screen (/review): keyboard-driven review of the queue. Progressive enhancement only: without this file
   the queue links open /domain/<id> and the decision buttons are plain POST forms to /domain/<id>/status.

   With it: clicking a queue row (or j / k) loads that domain's evidence into the right pane from
   GET /review/evidence/<id> (server-rendered, autoescaped markup; parsed with DOMParser and sanitised again here,
   never innerHTML). c / f / b decide (c asks first, through app.js's data-confirm dialog), the decision is posted
   to the same form action with the same field names, the next domain loads, and a message offers Undo (which posts
   status=open). Uses window.CC from app.js (docs/UI.md). */
(function () {
  'use strict';

  var CC = window.CC;
  if (!CC || !window.fetch || !window.DOMParser) { return; }
  var doc = document;

  // short, because the message stands in the foot of the queue
  var DONE = { confirmed: 'Confirmed phishing: ', false_positive: 'False positive: ', benign: 'Benign or parked: ', open: 'Back in the queue: ' };
  var UNDO_MS = 12000;

  // ---- requests -----------------------------------------------------------------------------------------

  // POST a decision without following the 303 (the redirect target is a full page we do not need).
  // The browser sends Origin and Sec-Fetch-Site: same-origin, which same_origin() checks.
  function send(path, data) {
    if (!CC.isLocalPath(path)) { return Promise.reject(new Error('not a dashboard path')); }
    var body = new URLSearchParams();
    Object.keys(data).forEach(function (k) { body.append(k, data[k]); });
    return fetch(path, {
      method: 'POST', body: body, credentials: 'same-origin', redirect: 'manual', cache: 'no-store',
      headers: { 'Accept': 'application/json' }
    }).then(function (r) {
      if (r.type === 'opaqueredirect' || (r.status >= 200 && r.status < 400)) { return r; }
      return r.text().then(function (t) {
        var detail = '';
        try { var j = JSON.parse(t); if (j && typeof j.detail === 'string') { detail = j.detail; } } catch (e) { /* not JSON */ }
        var err = new Error(detail || ('HTTP ' + r.status));
        err.status = r.status; err.detail = detail;
        throw err;
      });
    });
  }

  // Our own markup, but it carries attacker text: keep only what the pane needs (no scripts, no handlers,
  // only same-origin links). Belt and braces: Jinja escapes everything and the CSP blocks inline script.
  var DROP = 'script,style,iframe,frame,object,embed,link,meta,base,template,svg foreignObject';
  var URL_ATTRS = ['href', 'src', 'action', 'formaction', 'xlink:href', 'srcset', 'poster'];
  function sanitize(root) {
    CC.$$(DROP, root).forEach(function (n) { n.remove(); });
    [root].concat(CC.$$('*', root)).forEach(function (el) {
      Array.prototype.slice.call(el.attributes).forEach(function (a) {
        var name = a.name.toLowerCase();
        if (name.indexOf('on') === 0 || name === 'style') { el.removeAttribute(a.name); return; }
        if (URL_ATTRS.indexOf(name) >= 0 && !CC.isLocalPath(a.value)) { el.removeAttribute(a.name); }
      });
    });
    return root;
  }

  function fetchPane(id) {
    return fetch('/review/evidence/' + encodeURIComponent(id), {
      credentials: 'same-origin', cache: 'no-store', headers: { 'Accept': 'text/html' }
    }).then(function (r) {
      if (!r.ok) { var e = new Error('HTTP ' + r.status); e.status = r.status; throw e; }
      return r.text();
    }).then(function (html) {
      var parsed = new DOMParser().parseFromString(html, 'text/html');
      var pane = parsed.getElementById('evidence');
      if (!pane) { throw new Error('no evidence pane in the answer'); }
      return withPictures(doc.importNode(sanitize(pane), true));
    });
  }

  // The picture decides how wide its frame is, so wait for it (half a second at most) and the pane does not jump.
  function withPictures(pane) {
    var ready = CC.$$('img', pane).map(function (img) {
      img.loading = 'eager';
      return img.decode ? img.decode().catch(function () { /* a broken picture shows its text */ }) : null;
    });
    return Promise.race([Promise.all(ready), new Promise(function (done) { setTimeout(done, 500); })])
      .then(function () { return pane; });
  }

  // CSS gives a picture the height the window has left, so how wide it comes out is known only once it is laid out.
  // Hand that width to the grid, and the facts stand one gap beside it whatever its shape and however many lines the
  // words above it and the address take. Without this they keep a place that suits the usual 16:9 capture.
  function fitPictures(p) {
    var body = CC.$('.case-body--shot', p), imgs = body ? CC.$$('img.shot', body) : [];
    if (!body || !imgs.every(function (img) { return img.naturalWidth > 0; })) { return; }
    var bar = CC.$('.case-bar', body), frames = CC.$$('.case-pic', body);
    imgs.forEach(function (img, i) { body.style.setProperty('--r' + (i + 1), (img.naturalWidth / img.naturalHeight).toFixed(4)); });
    body.style.setProperty('--pic-w', 'var(--pic)');
    // from the lowest bar up: a higher one leaves a smaller picture, over which a long address takes more lines again
    for (var high = 51, was = 0; high > was; high = bar.offsetHeight) {
      was = high;
      body.style.setProperty('--bar', high + 'px');
    }
    var width = frames[frames.length - 1].getBoundingClientRect().right - frames[0].getBoundingClientRect().left;
    body.style.setProperty('--pic-w', Math.ceil(width) + 'px');
  }

  // ---- the review screen --------------------------------------------------------------------------------

  function initReview() {
    var root = CC.$('[data-triage]');
    var paneBox = CC.$('[data-pane]');
    if (!root || !paneBox) { return; }
    var narrow = window.matchMedia ? window.matchMedia('(max-width: 899.98px)') : { matches: false };
    var total = parseInt(root.getAttribute('data-total'), 10) || 0;
    var current = null;
    var loadSeq = 0, loadTimer = null, pollTimer = null;
    var undos = [], undoUntil = 0, said = null;        // the decisions u takes back, oldest first; until when; the message about them
    var openFold = null;                               // the line of the evidence the reader opened (data-fold)
    var drafts = {}, noteFor = null;                   // notes not saved yet, by domain; whose note is in the field

    function queue() { return CC.$('[data-queue]', root); }
    function rows() { var q = queue(); return q ? CC.$$('tr[data-id]', q) : []; }
    function rowFor(id) { return rows().filter(function (tr) { return tr.getAttribute('data-id') === String(id); })[0] || null; }
    function linkOf(tr) { return tr ? CC.$('a.q-link', tr) : null; }
    function pane() { return CC.$('#evidence', paneBox); }
    function noteField() { return CC.$('[data-note]', paneBox); }

    // The note field goes with the marked domain, not with the evidence over it: what is typed while the next domain is
    // still loading is about that one. What was not saved waits here until its domain is marked again.
    function noteTo(id) {
      var field = noteField();
      if (id === noteFor) { return; }
      if (field) {
        if (noteFor) { drafts[noteFor] = field.value; }
        field.value = drafts[id] || '';
      }
      noteFor = id;
    }

    function select(id) {
      current = String(id);
      noteTo(current);
      markSelected(current);
      var filters = CC.$('[data-filters]');
      if (filters) { filters.open = false; }           // it would cover the next domain's facts
    }

    function markSelected(id) {
      rows().forEach(function (tr) {
        var a = linkOf(tr);
        if (!a) { return; }
        if (tr.getAttribute('data-id') === String(id)) { a.setAttribute('aria-current', 'true'); }
        else { a.removeAttribute('aria-current'); }
      });
    }

    function updateUrl(id) {
      if (!history.replaceState) { return; }
      var a = linkOf(rowFor(id));
      var target = a && a.getAttribute('data-select');
      if (!target) {
        var params = new URLSearchParams(location.search);
        params.set('id', String(id));
        target = '?' + params.toString();
      }
      if (CC.isLocalPath(target)) { history.replaceState(null, '', target); }
    }

    // the header's three quick filters, in their order on the page; a queue link's data-flags names the ones its
    // domain counts in
    var STAT_KEYS = ['high', 'live', 'ai'];
    function headCount(key) {
      var box = CC.$('[data-head-stats]');
      return box ? (parseInt(box.getAttribute('data-' + key), 10) || 0) : 0;
    }
    function updateStats(link, delta) {
      var box = CC.$('[data-head-stats]');
      if (!box) { return; }
      var flags = ((link && link.getAttribute('data-flags')) || '').split(' ');
      var vals = CC.$$('.stat-val', box);
      STAT_KEYS.forEach(function (key, i) {
        if (flags.indexOf(key) < 0) { return; }
        var n = Math.max(0, headCount(key) + delta);
        box.setAttribute('data-' + key, String(n));
        if (vals[i]) { vals[i].textContent = CC.compact(n); }
      });
    }

    // link: the queue link of the domain that left (delta -1) or came back (+1)
    function updateCount(delta, link) {
      total = Math.max(0, total + delta);
      updateStats(link, delta);
      root.setAttribute('data-total', String(total));
      var el = CC.$('[data-queue-count]');
      var shown = rows().length;
      if (el) {
        el.textContent = total === 0 ? '' : (total > shown
          ? 'first ' + shown + ' of ' + CC.fmtInt(total)
          : CC.fmtInt(total) + (total === 1 ? ' domain' : ' domains'));
      }
      // the count chip after the page title follows the queue, and its tone the server's rule: red while high-tier
      // domains wait, amber while others do, muted when the queue is empty
      var chip = CC.$('.page-head .page-count');
      if (chip) {
        chip.textContent = CC.fmtInt(total);
        chip.className = 'page-count page-count--' + (total === 0 ? 'muted' : (headCount('high') > 0 ? 'red' : 'amber'));
      }
      updateBadge(delta);
    }

    // The number beside Review queue in the sidebar. The server counts at most every 15 seconds, so asking it now could
    // bring the old number back: count here, and ask once its count is new.
    function updateBadge(delta) {
      var badge = CC.$('[data-status-badge="queue"]');
      var n = badge ? parseInt(badge.title, 10) : NaN;
      if (n >= 0) {
        n = Math.max(0, n + delta);
        badge.textContent = n ? CC.compact(n) : '';
        badge.title = n + ' waiting for review';
        badge.hidden = !n;
      }
      if (CC.statusPoll) { clearTimeout(pollTimer); pollTimer = setTimeout(function () { CC.statusPoll.now(); }, 16000); }
    }

    function enhancePane(p) {
      CC.relTime(p);
      fitPictures(p);
      CC.$$('img.shot', p).forEach(function (img) { img.addEventListener('load', function () { fitPictures(p); }); });
      CC.$$('.js-only[hidden]', p).forEach(function (el) { el.hidden = false; });
      CC.$$('form[data-decision]', p).forEach(function (f) { f.addEventListener('submit', onSubmit); });
      // the line the reader opened stays open from one domain to the next
      CC.$$('details[data-fold]', p).forEach(function (d) {
        var key = d.getAttribute('data-fold');
        d.open = key === openFold;
        d.addEventListener('toggle', function () {
          if (d.open) { openFold = key; } else if (openFold === key) { openFold = null; }
        });
      });
    }

    function showPane(fresh, opts) {
      var old = pane(), field = noteField();
      var typing = field && doc.activeElement === field ? [field.selectionStart, field.selectionEnd] : null;
      var note = field ? field.value : drafts[current] || '';
      if (old) { old.replaceWith(fresh); } else { paneBox.appendChild(fresh); }
      enhancePane(fresh);
      fresh.classList.add('is-in');
      setTimeout(function () { fresh.classList.remove('is-in'); }, 300);
      field = noteField();
      if (field) { field.value = note; }
      if (typing && field) {
        // in one step, so no letter of the note falls between the two fields and is taken for a shortcut
        field.focus({ preventScroll: true });
        field.setSelectionRange(typing[0], typing[1]);
      } else if (opts && opts.focus) {
        if (narrow.matches) { fresh.scrollIntoView({ block: 'start' }); }
        fresh.focus({ preventScroll: !narrow.matches });
      }
      // wide screens: when the reader had scrolled down the last domain's evidence, the next one starts at its
      // name, not halfway down (the head, the queue and the decision are sticky and do not move)
      if (!narrow.matches && window.scrollY > 0) { window.scrollTo(0, 0); }
    }

    function load(id, opts) {
      var seq = ++loadSeq;
      var p = pane();
      select(id);
      if (p) { p.classList.add('is-loading'); p.setAttribute('aria-busy', 'true'); }
      return fetchPane(id).then(function (fresh) {
        if (seq !== loadSeq) { return; }               // a newer selection won
        updateUrl(current);
        showPane(fresh, opts);
      }, function (err) {
        if (seq !== loadSeq) { return; }
        if (p) { p.classList.remove('is-loading'); p.removeAttribute('aria-busy'); }
        if (err.status === 404) {
          CC.toast('That domain no longer exists. Pick another one from the queue.', 'warn');
        } else {
          CC.toast('Could not load the evidence (' + (err.status ? 'HTTP ' + err.status : 'network error') +
                   '). Pick it in the queue to try again.', 'error');
        }
      });
    }

    // The marked row and the evidence on screen are two domains while the evidence loads (or could not): a decision
    // then would be about the one the reader has already left.
    function behind(p) {
      if (!p || !current || p.getAttribute('data-domain-id') === current) { return false; }
      CC.toast('The evidence of the marked domain is not on screen yet. Nothing was decided.', 'warn');
      return true;
    }

    function loadSoon(id) {
      clearTimeout(loadTimer);
      loadTimer = setTimeout(function () { load(id); }, 140);
    }

    // The list is empty, but it is only hidden: an undo puts its rows back. The page loads the first few hundred domains,
    // so the rest of them may still wait.
    function showQueue(on) {
      var q = CC.$('.triage-queue', root);
      if (q) { q.hidden = !on; }
      root.classList.toggle('triage--alone', !on);
    }
    function showEmpty() {
      current = noteFor = null;
      showQueue(false);
      var view = new URLSearchParams(location.search);
      view.delete('id');
      var here = '/review' + (view.toString() ? '?' + view : '');
      view.delete('sort');
      var next = total ? ['These are done.', CC.fmtInt(total) + (total === 1 ? ' more domain waits' : ' more domains wait') + ' in this view.', here, 'Load the next ones']
        : view.toString() ? ['Queue cleared.', 'Every domain in this view has a decision.', '/review', 'Show the whole queue']
        : ['Queue cleared.', 'Every domain in the queue has a decision.', '/domains?status=open', 'Browse open domains'];
      var box = CC.el('section', { class: 'evidence evidence--empty', id: 'evidence', tabindex: '-1', 'aria-label': 'Evidence' },
        CC.el('div', { class: 'empty' },
          CC.el('p', { class: 'empty-title' }, CC.el('span', { class: 'empty-glyph', 'aria-hidden': 'true', text: '○' }), ' ' + next[0]),
          CC.el('p', { class: 'empty-text', text: next[1] }),
          CC.el('p', {}, CC.el('a', { class: 'btn ' + (total ? 'btn--primary' : 'btn--quiet'), href: next[2], text: next[3] }))));
      var old = pane();
      if (old) { old.replaceWith(box); } else { paneBox.appendChild(box); }
      box.focus();
    }

    // the queue row after the one being removed (or before it, at the end)
    function neighbour(id) {
      var list = rows();
      var i = list.indexOf(rowFor(id));
      if (i < 0) { return list[0] ? list[0].getAttribute('data-id') : null; }
      var n = list[i + 1] || list[i - 1];
      return n ? n.getAttribute('data-id') : null;
    }

    // a decision that was not saved: the reason stands in the decision bar, over the buttons, until the next try
    function flash(p, text) {
      var box = p && CC.$('[data-ev-flash]', p);
      if (!box) { return; }
      box.textContent = '';
      if (text) {
        box.appendChild(CC.el('div', { class: 'flash flash--error', role: 'alert' },
          CC.el('span', { class: 'flash-glyph', 'aria-hidden': 'true', text: '▲' }), CC.el('span', { class: 'flash-text', text: text })));
      }
      fitPictures(p);                                  // the bar is taller with it, so the picture is smaller
    }

    // One message about decisions at a time, the newest, so a quick run of them does not cover the page. Its button and u
    // take them back one by one for as long as it would stand; after that a domain is reopened from its own page.
    function say(text) {
      if (said) { said.remove(); }
      said = CC.toast(text, 'ok', UNDO_MS);
      undoUntil = Date.now() + UNDO_MS;
      var last = undos[undos.length - 1];
      if (!said || !last) { return; }
      said.insertBefore(CC.el('button', { type: 'button', class: 'btn btn--sm', title: 'Take back: ' + last.text, 'aria-keyshortcuts': 'u', on: { click: undoLast } },
        'Undo', CC.el('kbd', { class: 'btn-kbd', 'aria-hidden': 'true', text: 'u' })), said.lastChild);
    }

    function undoLast() {
      if (Date.now() > undoUntil) { undos = []; }
      var last = undos.pop();
      if (!last) { CC.toast('Nothing to undo.', 'warn'); return; }
      undo(last);
    }

    function decide(form, sub) {
      var p = form.closest('#evidence');
      var id = p ? p.getAttribute('data-domain-id') : null;
      var domain = form.getAttribute('data-domain') || 'this domain';
      var status = sub.value;
      if (!id || form._ccSending || behind(p)) { return; }
      form._ccSending = true;
      CC.busy(sub, true);
      flash(p, '');
      // the note leaves with the decision: what is typed from now on is for the domain that comes next
      var field = noteField();
      var note = field ? field.value : '';
      if (field) { field.value = ''; }
      noteTo(status === 'open' ? id : neighbour(id) || id);
      send(form.getAttribute('action'), { status: status, note: note }).then(function () {
        delete drafts[id];
        if (status === 'open') {
          say(DONE.open + domain);
          if (current === id) { load(id, { focus: true }); }
          return;
        }
        var tr = rowFor(id), next = neighbour(id);
        if (tr) {
          tr.remove();
          updateCount(-1, linkOf(tr));
        }
        undos.push({ id: id, domain: domain, row: tr, text: DONE[status] + domain });
        say(DONE[status] + domain);
        // the reader may have moved on while it was saved: then the pane already shows the domain they went to
        if (!next) { showEmpty(); } else if (current === id) { load(next, { focus: true }); }
      }, function (err) {
        form._ccSending = false;
        CC.busy(sub, false);
        drafts[id] = note;
        if (current === id) { noteFor = noteFor === id ? null : noteFor; noteTo(id); }
        // 400: e.g. an official brand domain, which the server refuses to call phishing
        var why = err.status === 400 && err.detail ? 'Not saved: ' + err.detail
          : err.status === 403 ? 'Not saved: the dashboard refused the request (' + (err.detail || 'cross-site check') + '). Reload the page and try again.'
          : 'Could not save the decision' + (err.status ? ' (HTTP ' + err.status + ')' : ' (network error)') + '. Nothing changed. Try again.';
        if (current === id) { flash(p, why); } else { CC.toast(domain + ': ' + why, 'error'); }      // the reader has moved on
      });
    }

    function undo(last) {
      var id = last.id;
      noteTo(id);
      send('/domain/' + encodeURIComponent(id) + '/status', { status: 'open', note: '' }).then(function () {
        var q = queue();
        if (last.row && q && !rowFor(id)) {
          // before the first row or heading that came after it, so under its own tier in whatever order decisions are undone
          var after = Array.prototype.filter.call(q.children, function (tr) { return tr._ccPos > last.row._ccPos; })[0];
          q.insertBefore(last.row, after || null);
          updateCount(1, linkOf(last.row));
        }
        say(DONE.open + last.domain);
        if (q) { showQueue(true); load(id, { focus: true }); return; }
        var view = new URLSearchParams(location.search);
        view.set('id', id);
        location.href = '/review?' + view;
      }, function (err) {
        undos.push(last);
        undoUntil = Date.now() + UNDO_MS;
        noteTo(current);
        CC.toast('Could not undo (' + (err.detail || (err.status ? 'HTTP ' + err.status : 'network error')) + '): ' + last.domain +
                 '. Try again, or reopen it from its domain page.', 'error');
      });
    }

    function onSubmit(e) {
      var sub = e.submitter;
      if (!sub || sub.name !== 'status') { return; }     // not a decision button: leave it to the browser
      e.preventDefault();
      decide(e.currentTarget, sub);
    }

    // ---- selection: click, j / k, Enter ---------------------------------------------------------------

    root.addEventListener('click', function (e) {
      var a = e.target.closest && e.target.closest('a.q-link');
      if (!a || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) { return; }
      var tr = a.closest('tr[data-id]');
      if (!tr) { return; }
      e.preventDefault();
      clearTimeout(loadTimer);
      load(tr.getAttribute('data-id'), { focus: true });
    });

    function move(step) {
      var list = rows();
      if (!list.length) { return; }
      var i = list.indexOf(rowFor(current));
      i = i < 0 ? 0 : Math.max(0, Math.min(list.length - 1, i + step));
      var tr = list[i];
      var id = tr.getAttribute('data-id'), moved = id !== current;
      select(id);
      var a = linkOf(tr);
      if (a) { a.focus({ preventScroll: true }); }
      if (i === 0 && !narrow.matches) { CC.$('.queue-wrap', root).scrollTop = 0; }     // with the heading above it
      else { tr.scrollIntoView({ block: 'nearest' }); }
      // ++loadSeq: the answer for a row already left must not take the selection back to it
      if (moved) { ++loadSeq; loadSoon(id); }
    }

    function press(status, e) {
      var p = pane();
      if (e.repeat || (p && CC.$('form[data-decision]', p) || {})._ccSending) { return; }      // a key held down, or pressed again while it is saved
      var b = p && CC.$('button[name="status"][value="' + status + '"]', p);
      if (!b) { CC.toast('Select a domain in the queue first.', 'warn'); return; }
      if (behind(p)) { return; }
      if (b.disabled || b.getAttribute('aria-disabled') === 'true') {
        var why = status === 'confirmed' && CC.$('.decision-official', p)
          ? 'This is an official brand domain, so it cannot be confirmed as phishing.'
          : 'That is already the decision for this domain.';
        CC.toast(why, 'warn');
        return;
      }
      b.click();
    }

    var G = 'Review queue';
    CC.shortcut('j', 'Next domain in the queue', function () { move(1); }, { group: G });
    CC.shortcut('k', 'Previous domain in the queue', function () { move(-1); }, { group: G });
    CC.shortcut(']', 'Next domain in the queue', function () { move(1); }, { group: G });
    CC.shortcut('[', 'Previous domain in the queue', function () { move(-1); }, { group: G });
    CC.shortcut('c', 'Confirm phishing (asks first)', function (e) { press('confirmed', e); }, { group: G });
    CC.shortcut('f', 'Mark false positive', function (e) { press('false_positive', e); }, { group: G });
    CC.shortcut('b', 'Mark benign / parked', function (e) { press('benign', e); }, { group: G });
    CC.shortcut('n', 'Write a note for the decision', function () {
      var field = noteField();
      if (field) { field.focus(); } else { CC.toast('Select a domain in the queue first.', 'warn'); }
    }, { group: G });
    CC.shortcut('o', 'Open the domain page', function () {
      if (current) { location.href = '/domain/' + encodeURIComponent(current); }
    }, { group: G });
    CC.shortcut('u', 'Undo the last decision', undoLast, { group: G });

    // the server's order, headings included, for putting a row back after an undo
    if (queue()) { Array.prototype.forEach.call(queue().children, function (tr, i) { tr._ccPos = i; }); }

    // start: the server already rendered the selected domain's evidence
    var first = pane();
    if (first) {
      current = noteFor = first.getAttribute('data-domain-id');
      enhancePane(first);
      // a domain picked further down the queue (?id=): bring its row into the queue's own scroll box
      var sel = rowFor(current), wrap = CC.$('.queue-wrap', root);
      if (sel && wrap && !narrow.matches) {
        var top = sel.getBoundingClientRect().top - wrap.getBoundingClientRect().top;
        if (top < 0 || top > wrap.clientHeight - 40) { wrap.scrollTop += top - wrap.clientHeight / 3; }
      }
    }

    // the room for the picture changes with the window (app.js sends a resize for the sidebar too), its bar with the font
    function refit() { if (pane()) { fitPictures(pane()); } }
    window.addEventListener('resize', refit);
    if (doc.fonts) { doc.fonts.ready.then(refit); }

    // Escape closes the line that is open over the case, as it does a dialog (app.js has the fields and the menu)
    doc.addEventListener('keydown', function (e) {
      if (e.key !== 'Escape' || !openFold || doc.querySelector('dialog[open]') || e.target === noteField()) { return; }
      var d = CC.$('details[data-fold][open]', paneBox);
      if (d) { d.open = false; }
    });
  }

  // The Filters sheet is a <details>: it opens and closes by itself. Escape closes it too, and so does leaving it: the
  // first click elsewhere does only that, so it cannot open a picture or decide what the sheet still covers.
  function initFilters() {
    var box = CC.$('[data-filters]');
    if (!box) { return; }
    var leaving = false;
    doc.addEventListener('pointerdown', function (e) {
      leaving = box.open && !box.contains(e.target);
      if (leaving) { box.open = false; }
    }, true);
    doc.addEventListener('click', function (e) {
      if (leaving && e.detail) { e.preventDefault(); e.stopPropagation(); }      // detail: a pointer's click, not a key's
      leaving = false;
    }, true);
    box.addEventListener('focusout', function (e) { if (e.relatedTarget && !box.contains(e.relatedTarget)) { box.open = false; } });
    box.addEventListener('keydown', function (e) {
      if (e.key !== 'Escape' || !box.open) { return; }
      e.stopPropagation();
      box.open = false;
      CC.$('summary', box).focus();
    });
  }

  CC.ready(function () {
    if (doc.body.getAttribute('data-page') === 'review') { initFilters(); initReview(); }
  });
})();
