/* /reports and /reports/<id>. Conveniences only: every action is a plain form POST that works without this.
   - Arriving on #r<id> (after an action) or following an in-page link (the setup notice's "Open setup") opens
     the right tab and item.
   - Email drafts track unsaved edits: the mail-client link uses the saved text, so it asks you to save first,
     and leaving the page with unsaved edits asks first.
   - "Copy all fields" on manual web-form items; readonly fields select their text on focus (phones).
   - The filter narrows the rows the page already lists (domain, recipient, channel); it asks the server nothing.
   Uses window.CC from app.js. No innerHTML; text only. */
(function () {
  'use strict';
  var CC = window.CC;
  if (!CC || !CC.ready) { return; }
  var doc = document;

  var clearFilter = null;      // set by initFilter

  // ---- reveal an element: switch to its tab, open its <details>, scroll and flash it -------------------
  function reveal(id, opts) {
    var el = id && doc.getElementById(id);
    if (!el || !CC.$('main').contains(el)) { return false; }
    if (clearFilter && el.closest('.is-filtered')) { clearFilter(); }     // a row the filter hides is shown again
    var panel = el.closest('[role="tabpanel"]');
    var tab = panel && CC.$('a[role="tab"][aria-controls="' + panel.id + '"]');
    if (tab && panel.hidden) { tab.click(); }
    for (var d = el.closest('details'); d; d = d.parentElement ? d.parentElement.closest('details') : null) {
      d.open = true;
    }
    if (history.replaceState) { history.replaceState(null, '', '#' + id); }
    el.classList.add('rq-flash');
    setTimeout(function () { el.classList.remove('rq-flash'); }, 2600);
    el.scrollIntoView({ block: 'start' });
    if (opts && opts.focus) {
      var f = el === panel ? tab : (el.matches('details') ? CC.$('summary', el) : (el.matches('tr') ? CC.$('a[href], button', el) : el));
      if (f && f.focus) { f.focus({ preventScroll: true }); }
    }
    return true;
  }

  function isTabHash(id) {
    return CC.$$('a[role="tab"]').some(function (a) { return a.getAttribute('href') === '#' + id; });
  }

  function initReveal() {
    // a malformed hash (bad %-escape) must not stop the in-page links below from working
    var hash = '';
    try { hash = location.hash ? decodeURIComponent(location.hash.slice(1)) : ''; } catch (err) { hash = ''; }
    if (hash && !isTabHash(hash)) { reveal(hash); }
    doc.addEventListener('click', function (e) {
      var a = e.target.closest && e.target.closest('main a[href^="#"]');
      if (!a || a.getAttribute('role') === 'tab' || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey) { return; }
      var id = a.getAttribute('href').slice(1);
      if (id && reveal(id, { focus: true })) { e.preventDefault(); }
    });
  }

  // ---- email drafts: unsaved edits ----------------------------------------------------------------------
  function snapshot(form) {
    return ['to', 'subject', 'body'].map(function (n) {
      var f = form.elements[n];
      return f ? f.value : '';
    }).join('\u0000');
  }

  function initDrafts() {
    var forms = CC.$$('form[data-rq-draft]');
    forms.forEach(function (form) {
      var saved = snapshot(form);
      var note = CC.$('[data-rq-dirty-note]', form);
      form.addEventListener('input', function () {
        form._rqDirty = snapshot(form) !== saved;
        if (note) { note.hidden = !form._rqDirty; }
        CC.$$('a[data-rq-mailto="' + form.id + '"]').forEach(function (a) {
          a.classList.toggle('is-stale', !!form._rqDirty);
          a.setAttribute('title', form._rqDirty ? 'Save the draft first: this link still has the saved text' : '');
        });
      });
      // a real submit (after any confirm dialog) leaves the page on purpose
      form.addEventListener('submit', function (e) {
        if (!e.defaultPrevented) { form._rqDirty = false; }
      });
    });
    doc.addEventListener('click', function (e) {
      var a = e.target.closest && e.target.closest('a[data-rq-mailto]');
      if (!a) { return; }
      var form = doc.getElementById(a.getAttribute('data-rq-mailto'));
      if (form && form._rqDirty) {
        e.preventDefault();
        CC.toast('Save the draft first: the mail-client link still has the saved text.', 'warn');
        var save = CC.$('button[type="submit"]:not([formaction]):not([disabled])', form) ||
          CC.$('button[type="submit"][form="' + form.id + '"]:not([formaction]):not([disabled])');
        if (save) { save.focus(); }
      }
    });
    if (forms.length) {
      window.addEventListener('beforeunload', function (e) {
        if (forms.some(function (f) { return f._rqDirty; })) { e.preventDefault(); e.returnValue = ''; }
      });
    }
  }

  // ---- manual web forms ------------------------------------------------------------------------------------
  function initManual() {
    CC.$$('[data-rq-copy-all]').forEach(function (b) {
      var root = doc.getElementById(b.getAttribute('data-rq-copy-all'));
      if (!root) { return; }
      b.hidden = false;
      b.addEventListener('click', function () {
        var parts = CC.$$('.rq-field', root).map(function (li) {
          var label = CC.$('label', li);
          var name = label ? label.textContent.trim() : '';
          var field = CC.$('textarea', li);
          return name + '\n' + (field ? field.value : '');
        });
        CC.copy(parts.join('\n\n'));
      });
    });
    // readonly prefilled fields: one tap selects the whole value, for copying by hand
    doc.addEventListener('focusin', function (e) {
      var t = e.target;
      if (t && t.matches && t.matches('textarea[data-rq-field][readonly]')) {
        setTimeout(function () { try { t.select(); } catch (err) { /* ignore */ } }, 0);
      }
    });
  }

  // ---- the filter over the lists ------------------------------------------------------------------------------
  function initFilter() {
    var input = CC.$('[data-rq-filter]');
    if (!input) { return; }
    var count = CC.$('[data-rq-filter-count]');
    var lists = CC.$$('[data-rq-list]').map(function (section) {
      return {
        section: section, none: CC.$('[data-rq-nomatch]', section), more: CC.$('[data-rq-more]', section), folds: CC.$$('[data-rq-fold]', section),
        heads: CC.$$('.rq-cols, thead', section),
        rows: CC.$$('[data-rq-row], tbody > tr:not(.empty-row)', section).map(function (el) {
          // a strip is searched by what its closed lines say, not by the text of the draft inside it
          var parts = el.matches('details') ? CC.$$('summary.rq-sum', el) : [el];
          return { el: el, text: parts.map(function (x) { return x.textContent; }).join(' ').replace(/\s+/g, ' ').toLowerCase() };
        })
      };
    });
    function apply() {
      var words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
      var on = words.length > 0, shown = 0;
      lists.forEach(function (l) {
        var hits = 0;
        l.rows.forEach(function (r) {
          var hit = words.every(function (w) { return r.text.indexOf(w) >= 0; });
          r.el.classList.toggle('is-filtered', !hit);
          if (hit) { hits += 1; }
        });
        // the folded rest of a list opens while the filter is on, so a match in it is seen
        l.folds.forEach(function (f) {
          if (on && !f.open) { f.open = true; f._rqByFilter = true; }
          if (!on && f._rqByFilter) { f.open = false; f._rqByFilter = false; }
          f.classList.toggle('is-filtering', on);
        });
        l.heads.forEach(function (h) { h.hidden = on && !hits; });
        l.none.hidden = !on || hits > 0 || !l.rows.length;
        // a list that stops at its limit points to the search over all domains, with the same words
        if (l.more) { l.more.setAttribute('href', '/domains?q=' + encodeURIComponent(input.value.trim())); }
        if (!l.section.closest('[hidden]')) { shown += hits; }
      });
      count.textContent = on ? shown + (shown === 1 ? ' match' : ' matches') : '';
    }
    clearFilter = function () { input.value = ''; apply(); };
    input.addEventListener('input', apply);
    input.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && input.value) { e.stopPropagation(); clearFilter(); }
    });
    // another tab counts its own rows (app.js has switched the panels by the time this runs)
    CC.$$('.rq-tabs a').forEach(function (a) {
      ['click', 'keydown'].forEach(function (type) { a.addEventListener(type, function () { setTimeout(apply, 0); }); });
    });
    if (input.value) { apply(); }       // the browser may bring the text back after Back
  }

  CC.ready(function () {
    initDrafts();
    initManual();
    initFilter();
    initReveal();
  });
})();
