// Main menu. The menus are plain disclosure elements that work without this
// script; it only closes them the way people expect.
// Runs only in the browser. Nothing is stored, sent or remembered.
(function () {
  var menus = Array.prototype.slice.call(document.querySelectorAll('[data-menu]'));
  function closeAll(except) {
    menus.forEach(function (m) { if (m !== except && m.open) m.open = false; });
  }
  menus.forEach(function (m) {
    // Older browsers ignore the shared name that keeps one menu open at a time.
    m.addEventListener('toggle', function () { if (m.open) closeAll(m); });
    m.addEventListener('focusout', function (e) {
      if (e.relatedTarget && !m.contains(e.relatedTarget)) m.open = false;
    });
  });
  document.addEventListener('click', function (e) {
    closeAll(menus.filter(function (m) { return m.contains(e.target); })[0]);
  });
  document.addEventListener('keydown', function (e) {
    if (e.key !== 'Escape') return;
    var m = menus.filter(function (x) { return x.open; })[0];
    if (!m) return;
    var inside = m.contains(document.activeElement);
    m.open = false;
    e.stopImmediatePropagation(); // one Escape closes one thing, not the Cite panel too
    if (inside) m.querySelector('summary').focus();
  });
  // A link to something inside a closed row opens the row first.
  function reveal() {
    var id = location.hash.slice(1), el;
    try { el = id && document.getElementById(decodeURIComponent(id)); } catch (e) { return; }
    if (!el) return;
    var opened = false;
    for (var n = el; n; n = n.parentElement) {
      if (n.tagName === 'DETAILS' && !n.open) { n.open = true; opened = true; }
    }
    if (opened) el.scrollIntoView();
  }
  window.addEventListener('hashchange', reveal);
  reveal();
  // The Back button can restore a page with its menu still open.
  window.addEventListener('pageshow', function (e) { if (e.persisted) closeAll(); });
})();
