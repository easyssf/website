// The framework switch of the getting started section: a tablist per level, the platform and,
// for Java, the framework. The panels are the elements the tabs point to with aria-controls; a
// tablist inside a panel belongs to that panel. The choice is kept in localStorage and a panel
// can be linked to directly (receiver.html#start-quarkus), as can a heading inside one
// (receiver.html#quarkus-example-applications): the link selects the tab, and the tabs around it.
// A link icon after the platform tabs points to the panel shown and copies that link; it is built
// here, as it is of no use without this script. A fragment in the address bar that names a panel
// follows the tabs, so that it never names a panel other than the one shown.
(function () {
  var lists = Array.prototype.slice.call(document.querySelectorAll('.switch[role="tablist"]'));
  if (lists.length === 0) { return; }
  var key = 'easyssf.framework';

  function tabsOf(list) { return Array.prototype.slice.call(list.querySelectorAll('[role="tab"]')); }
  function panelOf(tab) { return document.getElementById(tab.getAttribute('aria-controls')); }
  function selectedTab(list) { return list.querySelector('[role="tab"][aria-selected="true"]'); }

  var tabs = lists.reduce(function (all, list) { return all.concat(tabsOf(list)); }, []);
  function byPanelId(id) {
    return tabs.filter(function (tab) { return tab.getAttribute('aria-controls') === id; })[0];
  }

  // the tab of the panel a tablist sits in, if any
  function parentTab(list) {
    var panel = list.closest('[role="tabpanel"]');
    return panel ? byPanelId(panel.id) : null;
  }

  function selectInList(tab) {
    tabsOf(tab.closest('[role="tablist"]')).forEach(function (other) {
      var selected = other === tab;
      other.setAttribute('aria-selected', selected ? 'true' : 'false');
      other.tabIndex = selected ? 0 : -1;
      var panel = panelOf(other);
      if (panel) { panel.hidden = !selected; }
    });
  }

  // the innermost panel shown: the panel of the tab, then of the selected tab of any tablist in it
  function deepestPanel(tab) {
    var panel = panelOf(tab);
    for (;;) {
      var inner = panel && panel.querySelector('.switch[role="tablist"]');
      var innerTab = inner && selectedTab(inner);
      if (!innerTab) { return panel; }
      panel = panelOf(innerTab);
    }
  }

  // selects the tab, and the tabs of the tablists it is nested in
  function select(tab, focus) {
    for (var t = tab; t; t = parentTab(t.closest('[role="tablist"]'))) { selectInList(t); }
    if (focus) { tab.focus(); }
    try { localStorage.setItem(key, deepestPanel(tab).id); } catch (e) { /* storage unavailable */ }
    pointLink();
  }

  // The link icon: its href is the panel shown, so it can be copied from the context menu as
  // well; a click copies it and says so. Without a clipboard the click follows the link, which
  // puts it into the address bar.
  var link = document.createElement('a');
  link.className = 'switch-link';
  link.title = 'Copy the link to this guide';
  link.setAttribute('aria-label', link.title);
  link.innerHTML = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
    + 'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 13a5 5 0 0 0 7.07 0l3-3a5 5 0 0 0-7.07-7.07l-1.5 1.5"/>'
    + '<path d="M14 11a5 5 0 0 0-7.07 0l-3 3a5 5 0 0 0 7.07 7.07l1.5-1.5"/></svg><span class="said" aria-live="polite"></span>';
  var note = link.querySelector('.said');
  lists[0].parentNode.appendChild(link);
  function pointLink() {
    var shown = selectedTab(lists[0]);
    if (shown) { link.setAttribute('href', '#' + deepestPanel(shown).id); }
  }
  link.addEventListener('click', function (event) {
    if (!(navigator.clipboard && navigator.clipboard.writeText)) { return; }
    event.preventDefault();
    var hash = link.getAttribute('href');
    navigator.clipboard.writeText(link.href).then(function () {
      link.setAttribute('data-copied', '');
      note.textContent = 'Link copied';
      setTimeout(function () { link.removeAttribute('data-copied'); note.textContent = ''; }, 1800);
    }, function () { location.hash = hash; });
  });

  // the element the fragment names, if it is a panel or inside one
  function inPanel(hash) {
    var target = hash.length > 1 && document.getElementById(hash.slice(1));
    return target && target.closest('[role="tabpanel"]') ? target : null;
  }

  // A tab chosen by hand: a fragment that names a panel, from the link the page was opened with,
  // would now name one that is not shown, bring it back on reload and make that link do nothing
  // when followed again. It becomes the panel shown, without a history entry or a scroll.
  function choose(tab, focus) {
    select(tab, focus);
    if (inPanel(location.hash)) {
      try { history.replaceState(history.state, '', '#' + deepestPanel(tab).id); } catch (e) { /* keep the fragment */ }
    }
  }

  lists.forEach(function (list) {
    var own = tabsOf(list);
    own.forEach(function (tab, index) {
      tab.addEventListener('click', function () { choose(tab, false); });
      tab.addEventListener('keydown', function (event) {
        var next;
        if (event.key === 'ArrowRight' || event.key === 'ArrowDown') { next = own[(index + 1) % own.length]; }
        else if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') { next = own[(index - 1 + own.length) % own.length]; }
        else if (event.key === 'Home') { next = own[0]; }
        else if (event.key === 'End') { next = own[own.length - 1]; }
        if (next) { event.preventDefault(); choose(next, true); }
      });
    });
  });

  // A link to a panel selects it and scrolls to the section, as the panel itself was hidden
  // when the browser tried to scroll to it.
  // On load the scroll is instant, like the browser's own jump to a fragment; a click on a link
  // to a panel scrolls smoothly.
  function fromHash(instant) {
    var target = inPanel(location.hash);
    var panel = target && target.closest('[role="tabpanel"]');
    var tab = panel && byPanelId(panel.id);
    if (!tab) { return false; }
    select(tab, false);
    // a link to the panel lands on the section, with the tabs; a link to a heading in it on the heading
    var section = target === panel ? tab.closest('section') || panel : target;
    var options = instant ? { behavior: 'instant' } : undefined;
    section.scrollIntoView(options);
    // The browser scrolls to the fragment again once the panel is visible, to the panel rather
    // than the section; it stops doing so when the page has loaded, so scroll once more then.
    if (document.readyState !== 'complete') {
      window.addEventListener('load', function () { setTimeout(function () { section.scrollIntoView(options); }, 0); }, { once: true });
    }
    return true;
  }

  if (!fromHash(true)) {
    var remembered = null;
    try { remembered = localStorage.getItem(key); } catch (e) { /* storage unavailable */ }
    var tab = remembered && byPanelId(remembered);
    if (tab) { select(tab, false); }
  }
  pointLink();
  window.addEventListener('hashchange', function () { fromHash(false); });
  // A link to the fragment the address bar has already changes nothing, so no hashchange: go there
  // all the same, as the reader may have scrolled away.
  document.addEventListener('click', function (event) {
    var a = event.target.closest && event.target.closest('a[href]');
    if (!a || a === link || event.defaultPrevented || a.hash !== location.hash || a.href !== location.href) { return; }
    if (fromHash(false)) { event.preventDefault(); }
  });
})();
