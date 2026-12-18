/* Shared, pre-paint theme preference for the panel and sign-in page. */
(function () {
  const key = 'qeli_theme';
  const valid = value => ['dark', 'light', 'system'].includes(value);
  let saved;
  try { saved = localStorage.getItem(key); } catch {}
  // Keep the historical dark default until the operator explicitly chooses System.
  let state = { preference: valid(saved) ? saved : 'dark' };
  const media = typeof window.matchMedia === 'function'
    ? window.matchMedia('(prefers-color-scheme: dark)') : null;

  function apply() {
    const light = state.preference === 'light'
      || (state.preference === 'system' && media !== null && !media.matches);
    if (light) document.documentElement.setAttribute('data-theme', 'light');
    else document.documentElement.removeAttribute('data-theme');
  }

  window.qeliTheme = {
    get preference() { return state.preference; },
    setPreference(value) {
      if (!valid(value)) return false;
      state.preference = value;
      try { localStorage.setItem(key, value); } catch {}
      apply();
      return true;
    },
  };
  apply();

  document.addEventListener('alpine:init', function () {
    state = window.Alpine.reactive(state);
  });
  if (media) {
    const changed = () => { if (state.preference === 'system') apply(); };
    if (typeof media.addEventListener === 'function') media.addEventListener('change', changed);
    else if (typeof media.addListener === 'function') media.addListener(changed);
  }
  window.addEventListener('storage', function (event) {
    if (event.key !== key && event.key !== null) return;
    state.preference = valid(event.newValue) ? event.newValue : 'dark';
    apply();
  });
})();
