// Generated only for an explicitly approved, dedicated Chrome/Edge profile.
const pinnedPAC = __PAC__;
async function protectProfile() {
  const config = await chrome.proxy.settings.get({incognito: false});
  if (config.levelOfControl === 'controlled_by_this_extension' &&
      config.value.pacScript?.data === pinnedPAC && config.value.pacScript.mandatory) return true;
  if (!['controllable_by_this_extension','controlled_by_this_extension'].includes(config.levelOfControl)) return false;
  await chrome.proxy.settings.set({scope: 'regular_only',
    value: {mode: 'pac_script', pacScript: {mandatory: true, data: pinnedPAC}}});
  const result = await chrome.proxy.settings.get({incognito: false});
  return result.levelOfControl === 'controlled_by_this_extension' && result.value.pacScript?.data === pinnedPAC;
}
chrome.runtime.onInstalled.addListener(() => protectProfile().catch(() => false));
chrome.runtime.onStartup.addListener(() => protectProfile().catch(() => false));
