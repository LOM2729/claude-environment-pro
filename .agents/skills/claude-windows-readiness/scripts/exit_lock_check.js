// Isolated worker. Never accept a URL from the page or send browsing data.
chrome.runtime.onMessage.addListener((msg, sender, send) => {
  if (msg !== 'check' || sender.id !== chrome.runtime.id) return false;
  fetch('http://127.0.0.1:__PORT__/state', {
    credentials: 'omit', cache: 'no-store', redirect: 'error',
    headers: {'X-Lock-Key': '__KEY__'}, signal: AbortSignal.timeout(2000)
  }).then(response => send(response.status === 204), () => send(false));
  return true;
});
