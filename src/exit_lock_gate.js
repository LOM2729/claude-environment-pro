(() => {
  const block = () => {
    document.documentElement?.removeAttribute('data-claude-lock-approved');
    window.stop();
    try { location.replace(chrome.runtime.getURL('blocked.html')); }
    catch { location.replace('about:blank'); }
  };
  let pending = false;
  async function check() {
    if (pending) return;
    pending = true;
    const timer = setTimeout(block, 3000);
    try {
      if (await chrome.runtime.sendMessage('check') !== true) return block();
      const reveal = () => document.documentElement?.setAttribute('data-claude-lock-approved', '');
      if (document.documentElement) reveal();
      else document.addEventListener('DOMContentLoaded', reveal, {once: true});
    } catch { block(); }
    finally { clearTimeout(timer); pending = false; }
  }
  check();
  setInterval(() => { if (!document.hidden) check(); }, 5000);
  addEventListener('pageshow', check);
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) document.documentElement?.removeAttribute('data-claude-lock-approved');
    else check();
  });
})();
