/* xRouteGuard UI script.
 * Served as an external file so the CSP can stay strict
 * (default-src 'self' blocks inline scripts and inline handlers).
 * The theme bootstrap runs synchronously in <head> before first paint. */
(function () {
  var t = 'dark';
  try { t = localStorage.getItem('xrg-theme') || 'dark'; } catch (e) {}
  document.documentElement.dataset.theme = t;
})();

function xrgTheme() {
  var el = document.documentElement;
  var next = el.dataset.theme === 'light' ? 'dark' : 'light';
  el.dataset.theme = next;
  try { localStorage.setItem('xrg-theme', next); } catch (e) {}
}

function xrgCopy(btn, text) {
  var done = function () {
    var old = btn.textContent;
    btn.textContent = 'copied';
    btn.classList.add('copied');
    setTimeout(function () { btn.textContent = old; btn.classList.remove('copied'); }, 1200);
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(done).catch(fallback);
  } else {
    fallback();
  }
  function fallback() {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); } catch (e) {}
    ta.remove();
    done();
  }
}

document.addEventListener('DOMContentLoaded', function () {
  document.querySelectorAll('.v3-themebtn').forEach(function (b) {
    b.addEventListener('click', function () { xrgTheme(); });
  });

  // Copy buttons: <button class="copybtn" data-copy="..."> — delegated so
  // no inline onclick handlers are needed (CSP).
  document.addEventListener('click', function (e) {
    var b = e.target.closest ? e.target.closest('.copybtn') : null;
    if (b) {
      e.preventDefault();
      xrgCopy(b, b.getAttribute('data-copy') || '');
    }
  });

  // Confirm dialogs: <form data-confirm="Are you sure?"> — delegated so no
  // inline onsubmit handlers are needed (CSP).
  document.addEventListener('submit', function (e) {
    var f = e.target;
    var msg = f.getAttribute && f.getAttribute('data-confirm');
    if (msg && !window.confirm(msg)) {
      e.preventDefault();
      e.stopPropagation();
    }
  }, true);

  var rail = document.getElementById('rail');
  var collapse = document.getElementById('railcollapse');
  if (rail && collapse) {
    try { if (localStorage.getItem('xrg-rail') === 'min') rail.classList.add('min'); } catch (e) {}
    collapse.addEventListener('click', function () {
      rail.classList.toggle('min');
      try {
        localStorage.setItem('xrg-rail', rail.classList.contains('min') ? 'min' : 'full');
      } catch (e) {}
    });
  }

  // Mirror the sidebar's active nav item into the mobile topbar.
  var on = document.querySelector('.v3-rail nav a.on');
  if (on) {
    var tb = document.querySelector('.v3-topbar nav a[href="' + on.getAttribute('href') + '"]');
    if (tb) tb.classList.add('on');
  }
});
