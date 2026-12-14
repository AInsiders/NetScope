import { useEffect, useState, type FormEvent } from 'react'
import {
  ArrowDown,
  ArrowLeft,
  ArrowRight,
  ArrowUp,
  ArrowUpRight,
  Ban,
  BookmarkPlus,
  Trash2,
  Check,
  CheckCheck,
  ChevronLeft,
  ChevronRight,
  Download,
  Ellipsis,
  Eye,
  FilterX,
  Inbox,
  Pause,
  Play,
  Search,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  ThumbsDown,
  ThumbsUp,
  X,
} from 'lucide-react'
import {
  api,
  bytes,
  capitalize,
  count,
  country,
  dateTime,
  downloadCSV,
  go,
  message,
  time,
  useApp,
  useData,
  windows,
  type Actions,
  type Flow,
  type Params,
  type Records,
  type Rule,
} from './data'
import {
  Badge,
  Copy,
  Direction,
  Empty,
  Endpoint,
  ErrorBox,
  Flag,
  IconButton,
  Info,
  Modal,
  Select,
  Spinner,
} from './ui'

const fields = [
  ['direction', 'Direction', ['inbound', 'outbound', 'local', 'unknown']],
  ['verdict', 'Status', ['allowed', 'observed', 'flagged', 'blocked', 'matched']],
  [
    'protocol',
    'Protocol',
    [
      'TCP',
      'UDP',
      'HTTPS',
      'TLS',
      'QUIC',
      'DNS',
      'HTTP',
      'SSH',
      'ICMPv4',
      'ICMPv6',
      'RDP',
      'SMTP',
      'IMAP',
      'NTP',
      'SMB',
      'DoT',
      'mDNS',
      'DHCP',
      'SCTP',
    ],
  ],
  [
    'origin',
    'Detected by',
    ['AI', 'Snort', 'Suricata', 'Capture', 'Socket', 'Firewall', 'Indicators', 'Downloads'],
  ],
  ['matched', 'Database match', ['any', 'ip', 'domain', 'sha256', 'cve', 'test']],
  ['decision', 'List at detection', ['safe', 'threat']],
  ['severity', 'Severity', ['critical', 'high', 'medium', 'low']],
  ['review', 'Review status', ['pending', 'safe', 'threat', 'reviewed']],
] as const
const inputs = [
  ['q', 'Search term', 'IP, domain or keyword'],
  ['sha256', 'File SHA-256', 'Exact digest'],
  ['signature', 'Signature ID', '1:1001001:1'],
  ['src', 'Source IP or CIDR', '192.168.1.0/24'],
  ['dst', 'Destination IP or CIDR', '192.168.1.24'],
  ['remote', 'Remote IP or CIDR', 'IPv4 or IPv6'],
  ['ports', 'Port or range', '53, 443, 8000-8080'],
  ['min', 'Minimum bytes', '0'],
  ['max', 'Maximum bytes', 'Unlimited'],
  ['country', 'Country code', 'US'],
  ['iface', 'Interface', 'eth0'],
] as const
const sorts = [
  ['', 'Newest first'],
  ['oldest', 'Oldest first'],
  ['largest', 'Largest first'],
  ['risk', 'Highest risk'],
  ['priority', 'AI priority'],
]
const nameOf = (k: string) =>
  k === 'program'
    ? 'Application'
    : fields.find((f) => f[0] === k)?.[1] || inputs.find((f) => f[0] === k)?.[1] || capitalize(k)
const activeKeys = (f: Params) =>
  Object.keys(f).filter((k) => !['sort', 'q'].includes(k) && !!f[k] && f[k] !== 'all')
function Advanced({
  current,
  onClose,
  onApply,
}: {
  current: Params
  onClose: () => void
  onApply: (p: Params) => void
}) {
  const { system } = useApp()
  const [draft, set] = useState<Params>(current)
  const [version, reload] = useState(0)
  const { value: saved, error: listError } = useData<{ name: string; params: Params }[]>('filters', version)
  const [preset, pick] = useState('')
  const [naming, nameMode] = useState(false)
  const [name, rename] = useState('')
  const [deleting, askDelete] = useState(false)
  const [error, setError] = useState('')
  const [checking, wait] = useState(false)
  const update = (key: string, value: string) => {
    set({ ...draft, [key]: value })
    setError('')
    pick('')
    askDelete(false)
  }
  const load = (v: string) => {
    pick(v)
    askDelete(false)
    nameMode(false)
    rename('')
    setError('')
    const target = saved?.find((item) => item.name === v)
    if (target) set({ ...target.params, sort: current.sort || '' })
  }
  const remove = async () => {
    wait(true)
    setError('')
    try {
      await api('filter', { action: 'remove', name: preset })
      reload((v) => v + 1)
      pick('')
      askDelete(false)
    } catch (e) {
      setError(message(e))
    } finally {
      wait(false)
    }
  }
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (draft.min && draft.max && Number(draft.min) > Number(draft.max)) {
      setError('Minimum bytes must not exceed maximum bytes.')
      return
    }
    const next = Object.fromEntries(
      Object.entries(draft)
        .filter(([, v]) => v?.trim() && v !== 'all')
        .map(([k, v]) => [k, v.trim()]),
    )
    if (next.country && !/^[A-Z]{2}$/.test(next.country)) {
      setError('Use a two-letter country code.')
      return
    }
    wait(true)
    try {
      await api('events?' + new URLSearchParams({ ...next, limit: '1' }))
      if (naming) {
        const params = Object.fromEntries(Object.entries(next).filter(([k]) => k !== 'sort'))
        await api('filter', { action: 'save', name: name.trim(), params })
      }
      onApply(next)
      onClose()
    } catch (e) {
      setError(message(e))
    } finally {
      wait(false)
    }
  }
  return (
    <Modal
      title="Advanced filters"
      wide
      onClose={onClose}
      footer={
        <>
          <button
            className="text-btn push"
            onClick={() => {
              set({})
              load('')
            }}
          >
            <FilterX size={16} />
            Reset
          </button>
          <button className="button" onClick={onClose}>
            Cancel
          </button>
          <button className="button primary" disabled={checking || (naming && !name.trim())} form="filters">
            {checking && <Spinner />}
            {naming ? 'Save & apply' : 'Apply filters'}
          </button>
        </>
      }
    >
      <form className="form-grid" id="filters" onSubmit={submit}>
        <div className="saved-filters span-all">
          {naming ? (
            <>
              <input
                aria-label="Filter name"
                maxLength={48}
                required
                value={name}
                placeholder="Name this filter"
                autoFocus
                onChange={(e) => rename(e.target.value)}
              />
              <IconButton label="Cancel save" onClick={() => nameMode(false)}>
                <X size={15} />
              </IconButton>
            </>
          ) : deleting ? (
            <>
              <span>Delete “{preset}”?</span>
              <button type="button" className="text-btn" onClick={() => askDelete(false)}>
                Cancel
              </button>
              <button type="button" className="text-btn critical" disabled={checking} onClick={remove}>
                Delete filter
              </button>
            </>
          ) : (
            <>
              {saved?.length ? (
                <Select
                  label="Load saved filter"
                  disabled={checking}
                  options={[
                    ['', 'Saved filters (' + saved.length + ')'],
                    ...saved.map((item) => [item.name, item.name]),
                  ]}
                  value={preset}
                  onChange={load}
                />
              ) : (
                <span className="muted small">No saved filters</span>
              )}
              {preset && (
                <IconButton label="Delete saved filter" onClick={() => askDelete(true)}>
                  <Trash2 size={15} />
                </IconButton>
              )}
              <button
                className="button"
                type="button"
                onClick={() => {
                  nameMode(true)
                  setError('')
                }}
              >
                <BookmarkPlus size={15} />
                Save filter
              </button>
            </>
          )}
        </div>
        {listError && (
          <div className="span-all">
            <ErrorBox>{listError}</ErrorBox>
          </div>
        )}
        {fields.map(([k, label, options]) => (
          <label key={k}>
            {label}
            <Select
              label={label}
              options={[
                ['', 'All'],
                ...options.map((v) => [
                  v,
                  k === 'decision'
                    ? v === 'safe'
                      ? 'Whitelist'
                      : 'Blacklist'
                    : v === 'any'
                      ? 'Any match'
                      : v === 'sha256'
                        ? 'File hash'
                        : v === 'cve'
                          ? 'CVE'
                          : v === 'ip'
                            ? 'IP address'
                            : v === 'matched'
                              ? 'Rule match'
                              : capitalize(v),
                ]),
              ]}
              value={draft[k] === 'all' ? '' : draft[k] || ''}
              onChange={(v) => update(k, v)}
            />
          </label>
        ))}
        {inputs.map(([k, label, placeholder]) => (
          <label key={k}>
            {label}
            <input
              type={k === 'min' || k === 'max' ? 'number' : 'text'}
              min="0"
              maxLength={k === 'country' ? 2 : 180}
              placeholder={placeholder}
              value={draft[k] || ''}
              onChange={(e) => update(k, k === 'country' ? e.target.value.toUpperCase() : e.target.value)}
            />
          </label>
        ))}
        {system.os === 'Windows' && (
          <label className="span-all">
            Application name
            <input
              maxLength={255}
              placeholder="Exact filename, such as msedge.exe"
              value={draft.program || ''}
              onChange={(e) => update('program', e.target.value)}
            />
          </label>
        )}
        <label>
          From (local time)
          <input
            type="datetime-local"
            value={asLocal(draft.since)}
            onChange={(e) => update('since', parseTime(e.target.value))}
          />
        </label>
        <label>
          To (local time)
          <input
            type="datetime-local"
            value={asLocal(draft.until)}
            onChange={(e) => update('until', parseTime(e.target.value))}
          />
        </label>
        <p className="span-all note">
          A custom start time overrides the dashboard time range. Port filters match either endpoint.
        </p>
        {error && (
          <div className="span-all">
            <ErrorBox>{error}</ErrorBox>
          </div>
        )}
      </form>
    </Modal>
  )
}
function asLocal(v: string | undefined) {
  if (!v || !Number.isFinite(+v) || Number.isNaN(+new Date(+v))) return ''
  return new Date(+v - new Date(+v).getTimezoneOffset() * 60000).toISOString().slice(0, 16)
}
function parseTime(v: string) {
  return v ? String(+new Date(v)) : ''
}

export function Traffic({
  scope = 'traffic',
  compact = false,
  initial = {},
}: {
  scope?: 'traffic' | 'alerts' | 'ids' | 'ai'
  compact?: boolean
  initial?: Params
}) {
  const { span, inspect, revision, system, overview, notify } = useApp()
  const alerts = scope !== 'traffic'
  const review = scope === 'alerts'
  const [filters, setFilters] = useState<Params>(() => {
    const p = { ...initial }
    if (review && p.review === undefined) p.review = 'pending'
    if (review && p.sort === undefined) p.sort = 'priority'
    delete p.scope
    delete p.offset
    delete p.limit
    delete p.maxId
    delete p.window
    return p
  })
  const [input, search] = useState(filters.q || '')
  const [open, show] = useState(false)
  const [exporting, download] = useState(false)
  const [page, setPage] = useState(0)
  const [limit, setLimit] = useState(compact ? 8 : 25)
  const [freeze, pause] = useState<{ until: number; maxId: number } | null>(null)
  const [period, setPeriod] = useState<string | undefined>(
    !compact &&
      (system.replay || (review && filters.review === 'pending') || scope === 'ids' || initial.window === '0')
      ? '0'
      : undefined,
  )
  const range = period ?? span
  const allTime = range === '0'
  const query = new URLSearchParams({ scope, window: range })
  if (system.replay && !allTime) query.set('until', String(overview.now))
  for (const [key, val] of Object.entries(filters)) if (val && val !== 'all') query.set(key, val)
  if (freeze) {
    query.set('maxId', String(freeze.maxId))
    if (!filters.until) query.set('until', String(freeze.until))
  }
  const path = 'events?' + query + '&limit=' + limit + '&offset=' + page * limit
  const { value: data, error, loading } = useData<Records>(path, revision, freeze ? 0 : 3000)
  const rowCount = data?.total || 0
  const keys = activeKeys(filters).filter((k) => k !== 'review' || !review)
  const update = (p: Params) => {
    setPage(0)
    setFilters(p)
    pause(null)
    if (p.review === 'pending' && filters.review !== 'pending') setPeriod('0')
  }
  useEffect(() => {
    const t = setTimeout(() => {
      if (input !== (filters.q || '')) update({ ...filters, q: input })
    }, 220)
    return () => clearTimeout(t)
  }, [input, filters])
  useEffect(() => {
    setPage(0)
    pause(null)
  }, [span])
  const clear = () => {
    search('')
    update({})
  }
  const togglePause = () => {
    if (freeze) {
      setPage(0)
      pause(null)
    } else if (data) pause({ until: data.at, maxId: data.maxId })
  }
  const toPage = (n: number) => {
    if (data && !freeze) pause({ until: data.at, maxId: data.maxId })
    setPage(n)
    document.getElementById('records')?.scrollIntoView({ block: 'start', behavior: 'smooth' })
  }
  const exportRows = async () => {
    download(true)
    try {
      await downloadCSV(query.toString())
      notify('Downloaded matching records as CSV')
    } catch (e) {
      notify(message(e), true)
    } finally {
      download(false)
    }
  }
  const title = compact
    ? system.replay
      ? 'Replayed traffic'
      : 'Live traffic'
    : review
      ? 'Review queue'
      : scope === 'ids'
        ? 'IDS alerts'
        : scope === 'ai'
          ? 'AI detections'
          : 'Traffic records'
  const sort = (key: string) => update({ ...filters, sort: filters.sort === key ? '' : key })
  const rowOpen = (e: Flow) => inspect(e)
  return (
    <section className={'panel records' + (compact ? ' compact' : '')} id="records">
      <div className="record-tools">
        <div className="records-heading">
          <h2>{title}</h2>
          <IconButton
            label={freeze ? 'Resume live updates' : 'Pause live updates'}
            className={'pause' + (freeze ? ' frozen' : '')}
            onClick={togglePause}
          >
            {freeze ? <Play size={14} fill="currentColor" /> : <Pause size={14} fill="currentColor" />}
          </IconButton>
          {freeze && <span className="paused">Paused</span>}
        </div>
        <div className="record-options">
          <label className="search">
            <Search size={16} />
            <input
              aria-label="Search traffic"
              value={input}
              onChange={(e) => search(e.target.value)}
              maxLength={180}
              placeholder={alerts ? 'Search alerts…' : 'Search traffic…'}
            />
            {input && (
              <IconButton label="Clear search" onClick={() => search('')}>
                <X size={14} />
              </IconButton>
            )}
          </label>
          <button
            className={'button filters-btn' + (keys.length ? ' active' : '')}
            onClick={() => show(true)}
          >
            <SlidersHorizontal size={16} />
            Filters{keys.length > 0 && <span className="counter">{keys.length}</span>}
          </button>
          <button
            className="button export"
            title="Export matching records to CSV"
            aria-label="Export CSV"
            disabled={exporting || !rowCount}
            onClick={exportRows}
          >
            {exporting ? <Spinner /> : <Download size={16} />}
            <span>Export</span>
          </button>
        </div>
      </div>
      {!compact && (
        <div className="sub-tools">
          {review ? (
            <div className="segmented">
              {[
                ['pending', 'Pending'],
                ['all', 'All threats'],
                ['threat', 'Confirmed'],
                ['safe', 'Safe'],
                ['reviewed', 'Reviewed'],
              ].map(([v, t]) => (
                <button
                  key={v}
                  className={(filters.review || 'all') === v ? 'chosen' : ''}
                  onClick={() => update({ ...filters, review: v })}
                >
                  {t}
                  {v === 'pending' && <span>{count(overview.pending)}</span>}
                </button>
              ))}
            </div>
          ) : (
            <span className="muted small">
              {count(rowCount)} {alerts ? 'alert' : 'record'}
              {rowCount !== 1 ? 's' : ''}
            </span>
          )}
          <div className="inline">
            <Select
              label="Time range for records"
              options={[...windows, ['0', 'All time']]}
              value={range}
              onChange={(v) => {
                setPeriod(v)
                setPage(0)
                pause(null)
              }}
            />
            <Select
              label="Sort records"
              options={sorts}
              value={filters.sort || ''}
              onChange={(sort) => update({ ...filters, sort })}
            />
          </div>
        </div>
      )}
      {keys.length > 0 && (
        <div className="chips">
          {keys.map((k) => (
            <button className="chip" key={k} onClick={() => update({ ...filters, [k]: '' })}>
              {nameOf(k)} · {['since', 'until'].includes(k) ? asLocal(filters[k]) : filters[k]}{' '}
              <X size={12} />
            </button>
          ))}
          <button className="text-btn" onClick={clear}>
            Clear all
          </button>
        </div>
      )}
      {error ? (
        <div className="inset">
          <ErrorBox>{error}</ErrorBox>
        </div>
      ) : !data ? (
        <div className="empty">
          <Spinner />
        </div>
      ) : data.events.length === 0 ? (
        <Empty
          title={review && filters.review === 'pending' ? 'No pending threats' : 'No matching records'}
          icon={<Inbox />}
        >
          {keys.length > 0 || input ? (
            <button className="inline-action" onClick={clear}>
              Clear filters <ArrowRight size={14} />
            </button>
          ) : scope === 'ids' ? (
            'Import an alert log or connect an IDS source.'
          ) : system.config.capture ? (
            'Try a wider time range or wait for new traffic.'
          ) : (
            'Resume traffic capture to record new flows.'
          )}
        </Empty>
      ) : (
        <div className={'table-scroll' + (loading ? ' updating' : '')}>
          <table className={alerts ? 'alert-table' : 'flow-table'}>
            <thead>
              <tr>
                <th>
                  <button onClick={() => sort('oldest')}>
                    Time {filters.sort === 'oldest' ? <ArrowUp /> : <ArrowDown />}
                  </button>
                </th>
                {alerts ? (
                  <>
                    <th>Detection</th>
                    <th>Remote IP</th>
                    <th>Source</th>
                    <th>Severity</th>
                    <th>AI priority</th>
                    <th>Review</th>
                  </>
                ) : (
                  <>
                    <th>Direction</th>
                    <th>Source IP</th>
                    <th>Destination IP</th>
                    <th>Protocol</th>
                    <th>Port</th>
                    <th>
                      {system.passive ? (
                        system.os === 'Windows' ? (
                          'App / size'
                        ) : (
                          'Size'
                        )
                      ) : (
                        <button onClick={() => sort('largest')}>
                          Size{filters.sort === 'largest' && <ArrowDown />}
                        </button>
                      )}
                    </th>
                    <th>Status</th>
                  </>
                )}
                <th aria-label="Details" />
              </tr>
            </thead>
            <tbody>
              {data.events.map((e) => (
                <tr
                  key={e.id}
                  tabIndex={0}
                  onClick={() => rowOpen(e)}
                  onKeyDown={(ev) => {
                    if (ev.key === 'Enter') rowOpen(e)
                  }}
                >
                  <td className="stamp" title={dateTime(e.ts)}>
                    {time(e.ts)}
                    {!compact && (
                      <small>
                        {new Date(e.ts).toLocaleDateString('en-US', { month: 'short', day: 'numeric' })}
                      </small>
                    )}
                  </td>
                  {alerts ? (
                    <>
                      <td className="event-title">
                        <strong title={e.title}>{e.title}</strong>
                        <small>
                          {e.direction === 'local'
                            ? e.program
                            : e.domain || e.signature || e.protocol + ' · ' + (e.port || '—')}
                        </small>
                      </td>
                      <td>
                        <Endpoint
                          ip={e.direction === 'local' ? 'Local file' : e.remote}
                          code={e.country}
                          local={e.direction === 'local'}
                        />
                      </td>
                      <td>{e.origin}</td>
                      <td>
                        <Badge value={e.severity} />
                      </td>
                      <td>
                        <span className={'advice ' + e.advice}>
                          {e.advice === 'prioritize' ? 'Prioritize' : e.advice ? 'Routine' : '—'}
                        </span>
                      </td>
                      <td>
                        <Badge value={e.review} />
                      </td>
                    </>
                  ) : (
                    <>
                      <td>
                        <Direction value={e.direction} />
                      </td>
                      <td>
                        {e.direction === 'local' ? (
                          <span className="local-name" title={e.program}>
                            {e.program}
                          </span>
                        ) : (
                          <Endpoint ip={e.src} code={e.country} local={e.direction === 'outbound'} />
                        )}
                      </td>
                      <td>
                        {e.direction === 'local' ? (
                          <Endpoint ip="Downloads" code="" local />
                        ) : (
                          <Endpoint ip={e.dst} code={e.country} local={e.direction === 'inbound'} />
                        )}
                      </td>
                      <td>
                        <span className="proto" title={e.transport}>
                          {e.protocol || '—'}
                        </span>
                      </td>
                      <td className="num">{e.port || '—'}</td>
                      <td className="num">
                        {e.packets || e.direction === 'local' ? (
                          bytes(e.bytes)
                        ) : e.pid ? (
                          <span
                            className="process-name"
                            title={(e.program || 'Application unavailable') + ' · PID ' + e.pid}
                          >
                            {e.program || 'PID ' + e.pid}
                          </span>
                        ) : (
                          '—'
                        )}
                      </td>
                      <td>
                        <Badge value={e.verdict} />
                      </td>
                    </>
                  )}
                  <td className="row-menu">
                    <IconButton label={'View record ' + e.id}>
                      <Ellipsis size={18} />
                    </IconButton>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <footer className="panel-foot table-foot">
        <span>
          {rowCount > 1
            ? count(page * limit + 1) + '–' + count(Math.min(rowCount, (page + 1) * limit)) + ' of '
            : ''}
          {count(rowCount)} {rowCount === 1 ? 'record' : 'records'}
        </span>
        {compact ? (
          <button className="inline-action" onClick={() => go('traffic', filters)}>
            View traffic log <ArrowUpRight size={15} />
          </button>
        ) : (
          <div className="inline">
            <Select
              label="Rows per page"
              value={String(limit)}
              options={['10', '25', '50', '100'].map((v) => [v, v + ' rows'])}
              onChange={(v) => {
                setLimit(+v)
                setPage(0)
              }}
            />
            <IconButton label="Previous page" onClick={() => toPage(page - 1)} disabled={!page}>
              <ChevronLeft size={17} />
            </IconButton>
            <IconButton
              label="Next page"
              onClick={() => toPage(page + 1)}
              disabled={(page + 1) * limit >= rowCount}
            >
              <ChevronRight size={17} />
            </IconButton>
          </div>
        )}
      </footer>
      {open && (
        <Advanced
          current={filters}
          onClose={() => show(false)}
          onApply={(next) => {
            search(next.q || '')
            update(next)
          }}
        />
      )}
    </section>
  )
}

export function RuleEditor({
  ip = '',
  action = 'block',
  onClose,
  remove,
}: {
  ip?: string
  action?: 'block' | 'trust'
  onClose: () => void
  remove?: Rule
}) {
  const { notify, refresh, system: s } = useApp()
  const [entry, set] = useState(ip)
  const [mode, choose] = useState(remove?.action || action)
  const [reason, change] = useState('')
  const [error, setError] = useState('')
  const [saving, wait] = useState(false)
  const block = mode === 'block'
  const name = remove ? (block ? 'Unblock IP' : 'Remove exception') : block ? 'Block IP' : 'Trust IP'
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    wait(true)
    try {
      await api('rule', { ip: remove?.ip || entry.trim(), action: remove ? 'remove' : mode, reason })
      refresh()
      notify(
        (s.demo ? 'Simulation · ' : '') +
          (remove ? 'Rule removed' : block ? 'Address blocked' : 'Trust exception added'),
      )
      onClose()
    } catch (e) {
      setError(message(e))
    } finally {
      wait(false)
    }
  }
  return (
    <Modal
      onClose={onClose}
      title={name}
      eyebrow={s.demo ? 'Simulated firewall' : 'Host firewall'}
      footer={
        <>
          <button className="button" disabled={saving} onClick={onClose}>
            Cancel
          </button>
          <button
            form="rule"
            className={'button ' + (block && !remove ? 'danger' : 'primary')}
            disabled={saving || (block && !s.firewall && !(remove?.source === 'Automatic' && s.protection))}
          >
            {saving ? <Spinner /> : block && !remove ? <Ban size={16} /> : <Check size={16} />}
            {name}
          </button>
        </>
      }
    >
      <form id="rule" className="vertical form-stack" onSubmit={submit}>
        {!remove && (
          <div className="segmented equal">
            <button type="button" className={block ? 'chosen' : ''} onClick={() => choose('block')}>
              <Ban size={15} />
              Block
            </button>
            <button type="button" className={!block ? 'chosen' : ''} onClick={() => choose('trust')}>
              <ShieldCheck size={16} />
              Trust exception
            </button>
          </div>
        )}
        <label>
          Remote IP address
          <input
            value={remove?.ip || entry}
            required
            readOnly={!!remove || !!ip}
            placeholder="IPv4 or IPv6 address"
            onChange={(e) => set(e.target.value)}
          />
        </label>
        {!remove && (
          <label>
            Reason (optional)
            <input
              value={reason}
              maxLength={240}
              placeholder="Why are you adding this rule?"
              onChange={(e) => change(e.target.value)}
            />
          </label>
        )}
        <p className="note">
          {remove
            ? block
              ? remove.source === 'Automatic'
                ? 'Release this automatic block. Its peer will be exempt for the next 10 minutes. Use the whitelist for a lasting exception.'
                : 'Remove both inbound and outbound NetScope blocks for this address. Other firewall rules still apply.'
              : 'Allow this address to be considered for automatic blocking again.'
            : block
              ? 'Block incoming and outgoing traffic for this IP across all ports. This can interrupt other services on the same address. The block stays until you remove it.'
              : 'Exclude this address from automatic blocking. Existing alerts and external firewall rules still apply.'}
        </p>
        {block && s.demo && <div className="callout">Demo mode changes sample traffic only.</div>}
        {block && !s.firewall && !(remove?.source === 'Automatic' && s.protection) && (
          <ErrorBox>
            Firewall control is off. Start NetScope with <code>--live --firewall</code> and administrator
            privileges.
          </ErrorBox>
        )}
        {error && <ErrorBox>{error}</ErrorBox>}
      </form>
    </Modal>
  )
}
export function FlowDrawer({ event: e, onClose }: { event: Flow; onClose: () => void }) {
  const { system: s, notify, revision, refresh } = useApp()
  const { value: actions } = useData<Actions>('actions', revision)
  const rule = actions?.rules.find((r) => r.ip === e.remote)
  const [editor, edit] = useState<'block' | 'trust' | 'remove'>()
  const [saving, wait] = useState(false)
  const [reviewed, setReviewed] = useState(e.review)
  type ReviewUpdate = { trained: boolean; reward: number; advice: string; priority: number; key: string }
  const [update, learned] = useState<ReviewUpdate>()
  const [reviewError, reportError] = useState('')
  const review = async (choice: string) => {
    wait(true)
    try {
      reportError('')
      const feedback = await api<ReviewUpdate>('review', { id: e.id, choice })
      learned(feedback)
      setReviewed(choice)
      refresh()
      notify(
        choice === 'reviewed'
          ? 'Review saved'
          : (choice === 'safe' ? 'Whitelisted' : 'Blacklisted') +
              (feedback.trained ? ' · Learning updated' : ''),
      )
    } catch (e) {
      reportError(message(e))
    } finally {
      wait(false)
    }
  }
  const blocked = rule?.action === 'block'
  return (
    <Modal
      drawer
      title={e.title || 'Connection details'}
      eyebrow={e.origin + ' · ' + dateTime(e.ts)}
      onClose={onClose}
      footer={
        <>
          <button
            className="button push"
            onClick={() => {
              onClose()
              go('traffic', e.sha256 ? { sha256: e.sha256, window: '0' } : { remote: e.remote, window: '0' })
            }}
          >
            <Eye size={16} />
            {e.sha256 ? 'Related events' : 'Related traffic'}
          </button>
          {e.direction === 'local' ? (
            <button
              className="button"
              onClick={() => {
                onClose()
                go('library')
              }}
            >
              Threat library
            </button>
          ) : rule ? (
            <button className="button" onClick={() => edit('remove')}>
              <ArrowLeft size={16} />
              {blocked ? 'Unblock IP' : 'Untrust IP'}
            </button>
          ) : (
            <>
              <button className="button" onClick={() => edit('trust')}>
                <ShieldCheck size={16} />
                Trust IP
              </button>
              <button className="button destructive" onClick={() => edit('block')}>
                <Ban size={15} />
                Block IP
              </button>
            </>
          )}
        </>
      }
    >
      <div className="vertical detail">
        <div className="inline">
          <Badge value={e.verdict} />
          {e.severity && <Badge value={e.severity} />}
          <Direction value={e.direction} />
        </div>
        {e.detail && <p className="explanation">{e.detail}</p>}
        {e.match && (
          <div className="callout">
            <ShieldAlert size={17} />
            <div>
              <strong>
                Threat library ·{' '}
                {e.match === 'sha256'
                  ? 'SHA-256'
                  : e.match === 'ip'
                    ? 'IP address'
                    : e.match === 'cve'
                      ? 'CISA KEV'
                      : e.match === 'test'
                        ? 'Harmless test'
                        : 'Domain'}
              </strong>
              {e.evidence && e.evidence !== e.detail && <p>{e.evidence}</p>}
              {e.list && <p>{e.list === 'threat' ? 'Blacklist' : 'Whitelist'} matched when recorded.</p>}
            </div>
          </div>
        )}
        {rule && (
          <div className="callout">
            {blocked ? 'A block rule exists for this peer.' : 'This peer has an auto-block exception.'}{' '}
            {rule.reason}
          </div>
        )}
        <div className="info-group">
          {e.sha256 && (
            <Info label="SHA-256">
              <span className="hash-text">{e.sha256}</span>
              <Copy text={e.sha256} />
            </Info>
          )}
          {e.direction === 'local' ? (
            <>
              <Info label="Filename">{e.program}</Info>
              <Info label="Size">{bytes(e.bytes, true)}</Info>
            </>
          ) : (
            <>
              <Info label="Source">
                <span className="address">{e.src}</span> <Copy text={e.src} />
              </Info>
              <Info label="Destination">
                <span className="address">{e.dst}</span> <Copy text={e.dst} />
              </Info>
              <Info label="Remote location">
                {e.country ? (
                  <span className="inline">
                    <Flag code={e.country} />
                    {[e.city, country(e.country)].filter(Boolean).join(', ')}
                  </span>
                ) : (
                  'Unavailable'
                )}
              </Info>
              {e.domain && <Info label="Hostname">{e.domain}</Info>}
              <Info label="Protocol">
                {e.protocol} {e.transport !== e.protocol && '· ' + e.transport}
              </Info>
              <Info label="Source → destination port">
                {e.sport || '—'} → {e.dport || '—'}
              </Info>
              {e.packets > 0 && (
                <Info label="Volume">
                  {bytes(e.bytes)} · {count(e.packets)} {e.packets === 1 ? 'packet' : 'packets'}
                </Info>
              )}
              {e.pid > 0 && (
                <Info label="Application">
                  {e.program || 'Name unavailable'} · PID {e.pid}
                </Info>
              )}
            </>
          )}
          <Info label="Interface">{e.iface}</Info>
          {e.signature && <Info label="Signature">{e.signature}</Info>}
          <Info label="Risk score">{e.score} / 100</Info>
        </div>
        <section className="feedback-card">
          <div className="spread">
            <h3>Analyst review</h3>
            {reviewed && <Badge value={reviewed} />}
          </div>
          {e.advice && (
            <p>
              At detection, the AI recommended{' '}
              <strong>{e.advice === 'prioritize' ? 'prioritizing this record' : 'routine review'}</strong>{' '}
              with a priority score of {e.priority}/100.
            </p>
          )}
          {reviewed === 'safe' || reviewed === 'threat' ? (
            <div className="decision-open">
              <p className="inline">
                <CheckCheck size={16} /> Your decision is recorded.
              </p>
              <button
                className="inline-action"
                onClick={() => {
                  onClose()
                  go('lists', { choice: reviewed })
                }}
              >
                View {reviewed === 'safe' ? 'whitelist' : 'blacklist'} <ArrowRight size={14} />
              </button>
            </div>
          ) : (
            <>
              <p>
                Mark safe adds this{' '}
                {e.sha256
                  ? 'file hash'
                  : e.domain
                    ? 'hostname'
                    : e.program
                      ? 'application, peer and service'
                      : 'peer and service'}{' '}
                to your whitelist. Confirm threat adds it to your blacklist.{' '}
                {s.config.feedback
                  ? 'Your decision teaches the model how to prioritize similar alerts.'
                  : 'Learning is paused. Your lists still apply.'}
                {s.config.autoBlock && e.direction !== 'local'
                  ? ' Eligible future connections can be blocked for 10 minutes.'
                  : ''}
                {s.demo || s.replay ? ' Changes stay in this session.' : ''}
              </p>
              <div className="review-options">
                <button className="button safe-review" disabled={saving} onClick={() => review('safe')}>
                  <ThumbsUp size={15} />
                  Mark safe
                </button>
                <button className="button destructive" disabled={saving} onClick={() => review('threat')}>
                  <ThumbsDown size={15} />
                  Confirm threat
                </button>
              </div>
              {reviewed === 'pending' && (
                <button className="text-btn" onClick={() => review('reviewed')} disabled={saving}>
                  <Check size={15} />
                  Mark reviewed without training
                </button>
              )}
            </>
          )}
          {reviewError && <ErrorBox>{reviewError}</ErrorBox>}
          {update?.trained && (
            <div className="training-result" role="status">
              <strong>
                {update.reward === 0
                  ? 'Label learned'
                  : update.reward === 1
                    ? 'Prediction matched · +1 reward'
                    : 'Prediction corrected · −1 reward'}
              </strong>
              {update.advice && (
                <p>
                  With the same evidence, the updated model would assign a priority of{' '}
                  <strong>{update.priority}/100</strong>. The original score stays in the log.
                </p>
              )}
              <button
                className="inline-action"
                onClick={() => {
                  onClose()
                  go('ai')
                }}
              >
                View learning history <ArrowRight size={14} />
              </button>
            </div>
          )}
        </section>
        {[e.port, e.sport, e.dport].some((n) => n === 53 || n === 853) && (
          <div className="callout warning">
            <ShieldAlert size={18} />
            This address may be your DNS resolver. Blocking it can disrupt name resolution.
          </div>
        )}
        <p className="small muted">
          {s.demo
            ? 'Simulated flow. No real network changes will be made.'
            : e.direction === 'local'
              ? 'File verification is read-only. NetScope never runs, deletes or quarantines downloads.'
              : 'Service names are inferred from ports. Observing a packet does not confirm it reached its destination.'}
        </p>
      </div>
      {editor && (
        <RuleEditor
          ip={e.remote}
          action={editor === 'trust' ? 'trust' : 'block'}
          remove={editor === 'remove' ? rule : undefined}
          onClose={() => edit(undefined)}
        />
      )}
    </Modal>
  )
}
