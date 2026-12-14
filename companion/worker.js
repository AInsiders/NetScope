// Rules run in the browser on this device. No tabs, URLs, page contents,
// history, clicks or credentials are collected or sent to the monitor.
const dnr = chrome.declarativeNetRequest
const groups = chrome.runtime.getManifest().declarative_net_request.rule_resources.map((r) => r.id)
const noise = (bytes) => Array.from(bytes, (v) => v.toString(16).padStart(2, '0')).join('')
const octets = (hex) => Uint8Array.from(hex.match(/../g) || [], (v) => parseInt(v, 16))
const utf8 = (s) => new TextEncoder().encode(s)
const frames = ['main_frame', 'sub_frame']
let running

function restrictionActive(policy, date) {
  if (!policy.enabled) return false
  if (!policy.scheduled) return true
  const day = date.getDay()
  const at = String(date.getHours()).padStart(2, '0') + ':' + String(date.getMinutes()).padStart(2, '0')
  return policy.windows.some(({ days, start, end }) =>
    start < end
      ? days.includes(day) && at >= start && at < end
      : (days.includes(day) && at >= start) || (days.includes((day + 6) % 7) && at < end),
  )
}

async function signed(pair, saved, requestSites = false, sites = saved.web?.key || '') {
  const key = await crypto.subtle.importKey(
    'raw',
    octets(pair.key),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify'],
  )
  const nonce = noise(crypto.getRandomValues(new Uint8Array(32)))
  const ts = Date.now(),
    applied = saved.applied || 0,
    failed = !!saved.failed
  const proof = ['family-v2', nonce, ts, applied, failed, requestSites, sites].join('\n')
  const mac = noise(new Uint8Array(await crypto.subtle.sign('HMAC', key, utf8(proof))))
  const response = await fetch(pair.url, {
    method: 'POST',
    cache: 'no-store',
    credentials: 'omit',
    redirect: 'error',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ nonce, ts, applied, failed, mac, requestSites, sites }),
    signal: AbortSignal.timeout(requestSites ? 20000 : 4000),
  })
  if (!response.ok) throw Error('NetScope unavailable')
  const verify = async (signature, payload) => {
    if (
      !/^[0-9a-f]{64}$/.test(signature || '') ||
      !(await crypto.subtle.verify('HMAC', key, octets(signature), utf8(payload)))
    )
      throw Error('Unsigned response')
  }
  if (requestSites) {
    const bytes = await response.arrayBuffer()
    if (bytes.byteLength > 96 * 1024 * 1024) throw Error('Site list too large')
    const hash = noise(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)))
    await verify(response.headers.get('X-NetScope-Proof'), 'sites-v1\n' + nonce + '\n' + sites + '\n' + hash)
    return JSON.parse(new TextDecoder().decode(bytes))
  }
  const data = await response.json()
  await verify(data.mac, 'policy-v1\n' + nonce + '\n' + data.payload)
  const policy = JSON.parse(data.payload)
  if (policy.version < (saved.policy?.version || 0)) throw Error('Old policy')
  return policy
}

async function enforceFamily(policy, active) {
  const desired = active ? policy.categories : []
  const enabled = await dnr.getEnabledRulesets()
  const enableRulesetIds = groups.filter((k) => desired.includes(k) && !enabled.includes(k))
  const disableRulesetIds = enabled.filter((k) => !desired.includes(k))
  const rules = []
  const add = (id, priority, type, domains) => {
    if (active && domains.length)
      rules.push({
        id,
        priority,
        action: { type },
        condition: { requestDomains: domains, resourceTypes: frames },
      })
  }
  add(1, 3, 'allow', policy.allow)
  add(2, 2, 'block', policy.deny)
  await dnr.updateDynamicRules({ removeRuleIds: [1, 2], addRules: rules })
  if (enableRulesetIds.length || disableRulesetIds.length)
    await dnr.updateEnabledRulesets({ enableRulesetIds, disableRulesetIds })
}

// Signed data can supply only groups of domains, never arbitrary actions,
// redirects, JavaScript, headers or host permissions. A family exception
// cannot override a threat block. A site trust decision adds no allow rule.
const manualBase = 100,
  feedBase = 40000
const ids = (base, n) => Array.from({ length: n }, (_, i) => base + i)
const cleared = () => ({ key: '', manual: 0, feed: 0, until: 0, count: 0 })
async function setSites(pair, policy, old, web, online) {
  const want = (policy.webGuard && policy.sites?.key) || ''
  if (want === web.key && (want || (!web.manual && !web.feed))) return web
  let batches = { manual: [], feed: [] }
  if (want) {
    if (!online) throw Error('Waiting for site sync')
    batches = await signed(pair, old, true, want)
  }
  const addRules = []
  let count = 0
  const add = (groups, base) => {
    for (const [i, group] of groups.entries()) {
      if (!Array.isArray(group.names) || !group.names.length || group.names.length > 400)
        throw Error('Bad site group')
      const condition = { requestDomains: group.names, resourceTypes: frames }
      if (group.except?.length) condition.excludedRequestDomains = group.except
      addRules.push({ id: base + i, priority: 4, action: { type: 'block' }, condition })
      count += group.names.length
    }
  }
  add(batches.manual, manualBase)
  add(batches.feed, feedBase)
  if (addRules.length > 29998 || (batches.feed.length && policy.sites.until <= Date.now()))
    throw Error('Site list unavailable')
  // Reconcile with local state if the browser closed during the last write.
  let removeRuleIds = [...ids(manualBase, web.manual), ...ids(feedBase, web.feed)]
  if (!old.web || old.failed || old.updating)
    removeRuleIds = (await dnr.getDynamicRules()).filter((r) => r.id >= manualBase).map((r) => r.id)
  await chrome.storage.local.set({ updating: true })
  await dnr.updateDynamicRules({ removeRuleIds, addRules })
  return {
    key: want,
    manual: batches.manual.length,
    feed: batches.feed.length,
    until: policy.sites?.until || 0,
    count,
  }
}

async function sync(force) {
  const pair = await (await fetch(chrome.runtime.getURL('pair.json'))).json()
  const old = await chrome.storage.local.get([
    'applied',
    'active',
    'failed',
    'policy',
    'lastSync',
    'web',
    'updating',
  ])
  let policy = old.policy || pair.initial,
    lastSync = old.lastSync || 0,
    online = false
  try {
    policy = await signed(pair, old)
    lastSync = Date.now()
    online = true
  } catch {
    /* Keep the last verified family schedule while offline. */
  }
  const active = restrictionActive(policy, new Date())
  let failed = false
  try {
    if (force || old.failed || old.applied !== policy.version || old.active !== active)
      await enforceFamily(policy, active)
  } catch {
    failed = true
  }
  let web = old.web || cleared()
  try {
    if (old.updating || !old.web) {
      const rows = (await dnr.getDynamicRules()).filter((r) => r.id >= manualBase)
      if (rows.length) await dnr.updateDynamicRules({ removeRuleIds: rows.map((r) => r.id) })
      web = cleared()
    }
    if (web.feed && Date.now() >= web.until) {
      await dnr.updateDynamicRules({ removeRuleIds: ids(feedBase, web.feed) })
      web = { ...web, key: '', feed: 0, count: policy.sites?.personal || 0, until: 0 }
    }
    // Family schedules remain active when a threat feed expires. Personal
    // blacklist rules can still be used without a current feed.
    if (online) web = await setSites(pair, policy, old, web, online)
  } catch {
    failed = true
  }
  const applied = failed ? 0 : policy.version
  await chrome.storage.local.set({ active, applied, failed, policy, lastSync, web, updating: false })
  await chrome.action.setBadgeText({ text: failed ? '!' : active || web.feed || web.manual ? 'ON' : '' })
  await chrome.action.setBadgeBackgroundColor({ color: failed ? '#b73044' : '#046e61' })
  if (
    online &&
    (!old.applied || old.applied !== applied || old.failed !== failed || old.web?.key !== web.key)
  ) {
    try {
      await signed(pair, { policy, applied, failed, web })
    } catch {}
  }
}
function tick(force = false) {
  if (!running)
    running = sync(force).finally(() => {
      running = null
    })
  return running
}
async function start() {
  await chrome.alarms.create('policy', { periodInMinutes: 1 })
  await tick(true)
}
chrome.runtime.onInstalled.addListener(start)
chrome.runtime.onStartup.addListener(start)
chrome.alarms.onAlarm.addListener((a) => {
  if (a.name === 'policy') void tick()
})
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg === 'sync' && sender.id === chrome.runtime.id) {
    tick(true).then(
      () => sendResponse(true),
      () => sendResponse(false),
    )
    return true
  }
})
