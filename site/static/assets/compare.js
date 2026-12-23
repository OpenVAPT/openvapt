// The Side by Side panel on the comparison page. It copies what is already in
// the page, so without this script nothing is lost: every tool has its own row.
// Runs only in the browser. Nothing is stored, sent or remembered.
(function () {
  var box = document.querySelector('[data-versus]'), pick = document.getElementById('versus-pick');
  if (!box || !pick) return;
  var out = box.querySelector('[data-versus-out]'), status = box.querySelector('[data-versus-status]');
  function facts(id) {
    var row = document.getElementById(id), list = [['Best For', row.querySelector('.tool-best').textContent]];
    row.querySelectorAll('dl > div').forEach(function (d) {
      list.push([d.querySelector('dt').textContent, d.querySelector('dd').textContent]);
    });
    return { name: row.getAttribute('data-tool'), list: list };
  }
  function add(parent, tag, text) {
    var el = document.createElement(tag);
    if (text) el.textContent = text;
    return parent.appendChild(el);
  }
  function draw() {
    var a = facts('openvapt'), b = facts(pick.value);
    out.textContent = '';
    var table = add(out, 'table'), title = 'Comparing OpenVAPT With ' + b.name;
    add(table, 'caption', title).className = 'sr-only';
    var head = add(add(table, 'thead'), 'tr'), body = add(table, 'tbody');
    add(add(head, 'td'), 'span', 'Feature').className = 'sr-only';
    [a, b].forEach(function (t) { add(head, 'th', t.name).scope = 'col'; });
    a.list.forEach(function (f, i) {
      var tr = add(body, 'tr');
      add(tr, 'th', f[0]).scope = 'row';
      add(tr, 'td', f[1]);
      add(tr, 'td', b.list[i][1]);
    });
    return title;
  }
  pick.addEventListener('change', function () { status.textContent = draw(); });
  box.hidden = false;
  draw();
})();
