(function () {
  var root = document.documentElement;
  var themeBtn = document.getElementById('theme-toggle');

  function activeTheme() {
    var explicit = root.getAttribute('data-theme');
    if (explicit === 'light' || explicit === 'dark') return explicit;
    return 'dark';
  }

  function syncThemeLabel() {
    if (!themeBtn) return;
    var isLight = activeTheme() === 'light';
    themeBtn.textContent = isLight ? 'dark' : 'light';
    themeBtn.setAttribute('aria-pressed', String(isLight));
  }

  syncThemeLabel();

  if (themeBtn) {
    themeBtn.addEventListener('click', function () {
      var next = activeTheme() === 'dark' ? 'light' : 'dark';
      root.setAttribute('data-theme', next);
      try { localStorage.setItem('giskard-theme', next); } catch (e) {}
      syncThemeLabel();
    });
  }
})();
