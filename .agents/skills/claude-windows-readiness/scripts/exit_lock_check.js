// No URLs supplied by a page. Only a read-only state bit leaves the local service.
async function checkLock() {
  if (typeof protectProfile === 'function' && !(await protectProfile())) return false;
  const response = await fetch('http://127.0.0.1:__PORT__/state', {
    credentials: 'omit', cache: 'no-store', redirect: 'error',
    headers: {'X-Lock-Key': '__KEY__'}, signal: AbortSignal.timeout(2000)
  });
  return response.status === 204;
}
chrome.runtime.onMessage.addListener((msg, sender, send) => {
  if (msg !== 'check' || sender.id !== chrome.runtime.id) return false;
  checkLock().then(send, () => send(false));
  return true;
});
