import type { Facts } from './insights'
import { createContext, useContext, useEffect, useRef, useState } from 'react'

export const pages = {
  overview: 'Network overview',
  traffic: 'Traffic log',
  alerts: 'Threats',
  apps: 'Applications',
  devices: 'Devices',
  ids: 'IDS logs',
  library: 'Threat library',
  lists: 'Decision lists',
  firewall: 'Protection',
  ai: 'AI learning',
  settings: 'Settings',
  help: 'Help & setup',
}
export type Page = keyof typeof pages
export type Place = { city: string; country: string; lat: number; lon: number }
export type Flow = Place & {
  network?: Facts
  match: string
  evidence: string
  sha256: string
  list: string
  program: string
  pid: number
  id: number
  ts: number
  direction: string
  src: string
  dst: string
  sport: number
  dport: number
  remote: string
  port: number
  protocol: string
  transport: string
  bytes: number
  packets: number
  verdict: string
  origin: string
  domain: string
  severity: string
  score: number
  title: string
  detail: string
  signature: string
  review: string
  iface: string
  advice: string
  priority: number
}
export type Config = {
  intel: boolean
  refresh: boolean
  downloads: boolean
  appChecks: boolean
  programs: boolean
  capture: boolean
  ai: boolean
  autoBlock: boolean
  ids: boolean
  learning: boolean
  feedback: boolean
  phishing: boolean
  dns: boolean
  sensitivity: string
  retention: number
}
export type ToggleKey = Exclude<keyof Config, 'sensitivity' | 'retention'>
type Sensor = { state: string; message: string }
export type ProtectionEntry = {
  id: string
  peer: string
  direction: string
  program: string
  port: number
  reason: string
  since: number
  until: number
}
export type Approval = { id: string; title: string; description: string; app: boolean; image?: string }
export type Desktop = {
  filesChecked: number
  fileWarnings: number
  filesSkipped: number
  deviceMode?: string
  pairRequests?: number
  history: {
    records: number
    previous: number
    bytes: number
    saved: number
    issue?: string
    loading: boolean
  }
  strict: boolean
  strictMode: string
  trialUntil: number
  approvals: Approval[]
  starting: boolean
  checked: number
  tcp: number
  udp: number
  denied: number
  inboundDenied: number
  incomingTcp: number
  autoTotal: number
  active: ProtectionEntry[]
  remembered: ProtectionEntry[]
  health: { live: boolean; issue: string; missed: number; buffers: number; dropReports: boolean }
  message: string
  messageAt: number
  messageType: string
  saveIssue: string
}
export type System = {
  desktop: Desktop
  newDevices: number
  autopilot: boolean
  guardIssue: string
  protection: string
  startupProtected: number
  watch: Sensor
  checked: number
  skippedFiles: number
  feedStatus: Sensor
  feedTime: number
  feedFresh: boolean
  blacklist: number
  whitelist: number
  activeAuto: number
  canChooseLog: boolean
  passive: boolean
  replay: boolean
  host: string
  os: string
  ips: string[]
  iface: string
  start: number
  config: Config
  capture: Sensor
  ids: Sensor
  idsInput: string
  firewall: boolean
  firewallName: string
  protected: string[]
  storageError: string
  lastRuleError: string
  home: Place | null
  geo: boolean
  peers: number
  services: number
  samples: number
  reviews: number
  blocked: number
  trusted: number
  indicators: number
  dropped: number
  invalid: number
}
export type Bucket = { ts: number; in: number; out: number; blocked: number; threats: number }
export type Destination = Place & {
  total: number
  bytes: number
  blocked: number
  alerts: number
  last: number
}
export type Overview = {
  now: number
  span: number
  buckets: Bucket[]
  total: Bucket
  previous: Bucket
  locations: Destination[]
  unmapped: number
  peers: { ip: string; total: number; bytes: number }[]
  pending: number
  latest: Flow[]
  system: System
}
export type Rule = { ip: string; action: 'block' | 'trust'; reason: string; created: number; source: string }
export type Actions = {
  temporary: { peer: string; direction: string; port: number; expires: number; trigger: string }[]
  rules: Rule[]
  activity: { ts: number; message: string }[]
}
export type PatternLesson = {
  id: number
  ts: number
  name: string
  choice: string
  advice: string
  reward: number
}
export type Report = {
  adaptive: {
    retired: number
    replaced: number
    learned: number
    trainedRates: number
    lessons: number
    recent: PatternLesson[]
  }
  decisions: number
  correct: number
  recent: { ts: number; predicted: string; choice: string; reward: number }[]
  preferences: { option: keyof Config; value: string; count: number; last: number }[]
  labels: { key: string; choice: string; ts: number }[]
}
export type Records = { events: Flow[]; total: number; maxId: number; at: number }
export type Params = Record<string, string>
export const windows = [
  ['300', 'Last 5 minutes'],
  ['900', 'Last 15 minutes'],
  ['3600', 'Last hour'],
  ['21600', 'Last 6 hours'],
  ['86400', 'Last 24 hours'],
]
export const titles: Record<keyof Config, string> = {
  intel: 'Database matching',
  refresh: 'Network list updates',
  downloads: 'Download checks',
  appChecks: 'Check network apps automatically',
  programs: 'Identify applications',
  capture: 'Monitoring',
  ai: 'AI detection',
  autoBlock: 'Auto-block',
  ids: 'IDS monitoring',
  learning: 'Baseline learning',
  feedback: 'Reinforcement learning',
  phishing: 'Phishing detection',
  dns: 'Use cached network names',
  sensitivity: 'Sensitivity',
  retention: 'Log retention',
}

// Never include private filter values (IPs, program names or hashes) in
// URLs, WebView history or titles. Consume each in-memory navigation once.
let nextRoute: { page: Page; filters: Params } | undefined
export function route() {
  const name = location.hash.replace(/^#\/?/, '').split('?')[0]
  const page: Page = Object.hasOwn(pages, name) ? (name as Page) : 'overview'
  const filters: Params = nextRoute?.page === page ? nextRoute.filters : {}
  nextRoute = undefined
  return { page, filters }
}
export function go(page: Page, params?: Params) {
  nextRoute = { page, filters: params ? { ...params } : {} }
  const target = '#/' + page
  if (location.hash === target) window.dispatchEvent(new Event('hashchange'))
  else location.hash = target
}
export function clearNavigation() {
  nextRoute = undefined
  window.history.replaceState(null, '', location.pathname)
  document.title = 'NetScope'
}

let sessionToken = ''
export function setSessionToken(value: string) {
  sessionToken = value
}
async function request(path: string, body?: unknown, signal?: AbortSignal) {
  const headers: Record<string, string> = { 'X-NetScope': '1' }
  const ticket = sessionToken
  if (ticket) headers['X-NetScope-Session'] = ticket
  const importing = typeof body === 'string'
  if (body !== undefined) headers['Content-Type'] = importing ? 'text/plain' : 'application/json'
  const resp = await fetch('/api/' + path, {
    method: body === undefined ? 'GET' : 'POST',
    headers,
    body: importing ? body : JSON.stringify(body),
    signal,
  })
  if (resp.status === 401 && ticket && ticket === sessionToken)
    window.dispatchEvent(new Event('netscope-locked'))
  if (!resp.ok) {
    const error = await resp.json().catch(() => ({}))
    throw new Error(error.error || 'Request failed (' + resp.status + ')')
  }
  return resp
}
export async function api<T>(path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  return (await request(path, body, signal)).json()
}
export async function downloadCSV(query: string) {
  const response = await request('export?' + query)
  await saveDownload(response, 'netscope-' + new Date().toISOString().slice(0, 10) + '.csv')
}
export async function downloadCompanion(session: string) {
  await saveDownload(await request('family/bundle', { session }), 'NetScope-Family.zip')
}
async function saveDownload(response: Response, name: string) {
  const url = URL.createObjectURL(await response.blob())
  const a = document.createElement('a')
  a.href = url
  a.download = name
  a.click()
  setTimeout(() => URL.revokeObjectURL(url), 30000)
}

export function useData<T>(path: string | null, revision: number, interval = 0) {
  const [value, setValue] = useState<T>()
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const key = useRef('')
  useEffect(() => {
    if (path === null) return
    const source = new AbortController()
    const changed = key.current !== path
    key.current = path
    if (changed) setLoading(true)
    let timeout: number | undefined
    const load = async () => {
      try {
        const v = await api<T>(path, undefined, source.signal)
        if (!source.signal.aborted) {
          setValue(v)
          setError('')
        }
      } catch (e) {
        if (!source.signal.aborted) setError(message(e))
      } finally {
        if (!source.signal.aborted) {
          setLoading(false)
          if (interval > 0) timeout = window.setTimeout(load, interval)
        }
      }
    }
    load()
    return () => {
      source.abort()
      window.clearTimeout(timeout)
    }
  }, [path, revision, interval])
  return { value, error, loading }
}
export type Confirm = {
  title: string
  text: string
  button: string
  danger?: boolean
  action: () => Promise<void>
}
type Context = {
  overview: Overview
  system: System
  revision: number
  page: Page
  span: string
  notify: (msg: string, error?: boolean) => void
  refresh: () => void
  change: (patch: Partial<Config>) => void
  inspect: (event: Flow) => void
  confirm: (value: Confirm) => void
  device: () => void
  busy: boolean
}
export const AppContext = createContext<Context | null>(null)
export function useApp() {
  const c = useContext(AppContext)
  if (!c) throw Error('Dashboard is not ready')
  return c
}
export const message = (e: unknown) => (e instanceof Error ? e.message : String(e))
export const count = (v: number) => v.toLocaleString('en-US')
export const capitalize = (v: string) => v.charAt(0).toUpperCase() + v.slice(1)
export function bytes(n: number, precise = false): string {
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']
  const i = n > 0 ? Math.min(5, Math.floor(Math.log10(n) / 3)) : 0
  return (n / 1000 ** i).toFixed(i === 0 ? 0 : precise ? 2 : 1) + ' ' + units[i]
}
const hm = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' })
const hms = new Intl.DateTimeFormat('en-GB', {
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hourCycle: 'h23',
})
const dt = new Intl.DateTimeFormat('en-US', { month: 'short', day: 'numeric', year: 'numeric' })
export const time = (ms: number, seconds = true) => (seconds ? hms : hm).format(ms)
export const dateTime = (ms: number) => dt.format(ms) + ' · ' + time(ms)
export function ago(ms: number) {
  const t = Math.max(0, Math.floor((Date.now() - ms) / 1000))
  return t < 60
    ? 'Just now'
    : t < 3600
      ? Math.floor(t / 60) + 'm ago'
      : t < 86400
        ? Math.floor(t / 3600) + 'h ago'
        : Math.floor(t / 86400) + 'd ago'
}
const countries = new Intl.DisplayNames(['en'], { type: 'region' })
export function country(code: string) {
  if (!/^[A-Z]{2}$/.test(code)) return 'Unknown'
  return countries.of(code) || code
}
export const stateName: Record<string, string> = {
  running: 'Active',
  paused: 'Paused',
  error: 'Unavailable',
  idle: 'Not connected',
  starting: 'Connecting',
  complete: 'Complete',
  waiting: 'Waiting',
  partial: 'Limited',
}
