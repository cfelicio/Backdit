(function () {
  try {
    var pref = (localStorage.getItem('backdit_theme') || 'system').toLowerCase();
    var sysDark =
      window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
    var effective =
      pref === 'dark' || (pref !== 'light' && sysDark) ? 'dark' : 'light';
    document.documentElement.dataset.theme = effective;
    document.documentElement.style.colorScheme = effective;
  } catch (e) {
    document.documentElement.dataset.theme = 'dark';
    document.documentElement.style.colorScheme = 'dark';
  }
})();
