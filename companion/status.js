async function render() {
  const { active, failed, lastSync, policy, web } = await chrome.storage.local.get([
    'active',
    'failed',
    'lastSync',
    'policy',
    'web',
  ])
  document.getElementById('state').textContent = failed
    ? 'Rules need attention'
    : active
      ? 'Restrictions active'
      : policy?.enabled
        ? 'Outside scheduled hours'
        : 'Restrictions off'
  document.getElementById('web').textContent = !policy?.webGuard
    ? 'Threat blocking off'
    : failed
      ? 'Check threat list sync'
      : web?.feed && web.until > Date.now()
        ? 'Threat blocking on · ' + web.count.toLocaleString() + ' domain entries'
        : web?.manual
          ? 'Personal blacklist only · refresh the network list'
          : 'Waiting for a current threat list'
  document.getElementById('sync').textContent = lastSync
    ? 'Last synced ' + new Date(lastSync).toLocaleString()
    : 'Using saved settings. Start your NetScope monitor to sync changes.'
}
const btn = document.getElementById('refresh')
btn.addEventListener('click', async () => {
  btn.disabled = true
  try {
    await chrome.runtime.sendMessage('sync')
    await render()
  } finally {
    btn.disabled = false
  }
})
render()
