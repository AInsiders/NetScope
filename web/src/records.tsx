import { ExplainConnection, OpenPorts, observedName } from './insights'
import {
  approvalLimit,
  ApprovalButtons,
  ApprovalSelection,
  SelectBox,
  selectable,
  selectableApp,
  useSelection,
} from './approvals'
import { ConnectionSource } from './source'
import { useEffect, useRef, useState, type FormEvent } from 'react'
import {
  ArrowDown,
  ArrowRight,
  ArrowUp,
  ArrowUpRight,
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
  type Flow,
  type Params,
  type Records,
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
  ['area', 'Network', ['internet', 'nearby', 'lan', 'private', 'device', 'group', 'special']],
  ['direction', 'Direction', ['inbound', 'outbound', 'local', 'unknown']],
  ['verdict', 'Original status', ['observed', 'flagged', 'blocked']],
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
  ['origin', 'Detected by', ['AI', 'Snort', 'Suricata', 'Socket', 'Firewall', 'Indicators']],
  ['matched', 'Database match', ['any', 'ip', 'domain', 'sha256', 'cve', 'test']],
  ['decision', 'List at detection', ['safe', 'threat']],
  ['severity', 'Severity', ['critical', 'high', 'medium', 'low']],
  ['review', 'Review status', ['open', 'pending', 'safe', 'threat', 'reviewed', 'resolved', 'grouped']],
] as const
const inputs = [
  ['lookup', 'Network or vendor', 'Operator, ASN, adapter or cached name'],
  ['mac', 'Remote MAC', '00:11:22:33:44:55'],
  ['pid', 'Process ID', 'Exact Windows process ID'],
  ['q', 'Search term', 'IP, domain or keyword'],
  ['sha256', 'File SHA-256', 'Exact digest'],
  ['signature', 'Signature ID', '1:1001001:1'],
  ['src', 'Source IP or CIDR', '192.168.1.0/24'],
  ['dst', 'Destination IP or CIDR', '192.168.1.24'],
  ['remote', 'Remote IP or CIDR', 'IPv4 or IPv6'],
  ['ports', 'Port or range', '53, 443, 8000-8080'],
  ['min', 'Minimum bytes', '0'],
  ['max', 'Maximum bytes', 'Unlimited'],
  ['iface', 'Source', 'Windows events or TCP table'],
] as const
const sorts = [
  ['', 'Newest first'],
  ['oldest', 'Oldest first'],
  ['risk', 'Highest risk'],
  ['priority', 'AI priority'],
]
const nameOf = (k: string) =>
  k === 'image'
    ? 'App location'
    : k === 'unidentified'
      ? 'Unidentified app'
      : k === 'program'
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
    set({ ...draft, ...(key === 'program' ? { image: '', unidentified: '' } : {}), [key]: value })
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
              maxLength={180}
              placeholder={placeholder}
              value={draft[k] || ''}
              onChange={(e) => update(k, e.target.value)}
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
    delete p.history
    return p
  })
  const [input, search] = useState(filters.q || '')
  const [open, show] = useState(false)
  const [exporting, download] = useState(false)
  const [page, setPage] = useState(0)
  const [limit, setLimit] = useState(compact ? 8 : 25)
  const [freeze, pause] = useState<{ until: number; maxId: number; automatic?: boolean } | null>(null)
  const [historical, include] = useState(!compact && !alerts && initial.history === '1')
  const [period, setPeriod] = useState<string | undefined>(
    !compact &&
      (system.replay ||
        (review && filters.review === 'pending') ||
        scope === 'ids' ||
        historical ||
        initial.window === '0')
      ? '0'
      : undefined,
  )
  const range = period ?? span
  const allTime = range === '0'
  const query = new URLSearchParams({ scope, window: range })
  if (historical) query.set('history', '1')
  if (system.replay && !allTime) query.set('until', String(overview.now))
  for (const [key, val] of Object.entries(filters)) if (val && val !== 'all') query.set(key, val)
  if (freeze) {
    query.set('maxId', String(freeze.maxId))
    if (!filters.until) query.set('until', String(freeze.until))
  }
  const path = 'events?' + query + '&limit=' + limit + '&offset=' + page * limit
  const { value: data, error, loading } = useData<Records>(path, revision, freeze ? 0 : 3000)
  const rowCount = data?.total || 0
  const allowSelection =
    !compact && !system.replay && (scope === 'traffic' || scope === 'alerts' || scope === 'ai')
  const canPick = (e: Flow) => selectable(e) || (system.config.programs && selectableApp(e))
  const possible = allowSelection ? (data?.events || []).filter(canPick) : []
  const pick = useSelection<Flow>(
    (e) => String(e.id),
    () => {
      if (data && !freeze) pause({ until: data.at, maxId: data.maxId, automatic: true })
    },
  )
  const marked = pick.marked(possible)
  const selected = pick.selected
  const [expanding, showProgress] = useState(false)
  const across = useRef<AbortController | null>(null)
  const selectionKey = selected.map((e) => e.id).join(',')
  useEffect(() => {
    showProgress(false)
    return () => across.current?.abort()
  }, [path, selectionKey, revision])
  // Pin every page to the same session snapshot. Never use a filter itself
  // as a rule. The user still reviews a concrete set of event IDs.
  const totalToCheck = Math.min(approvalLimit, rowCount)
  const expand =
    !historical &&
    freeze &&
    !loading &&
    possible.length > 0 &&
    marked === possible.length &&
    selected.length === possible.length &&
    rowCount > limit &&
    (rowCount <= approvalLimit || page === 0)
  async function selectAcrossPages() {
    if (!expand || expanding) return
    const request = new AbortController()
    across.current = request
    showProgress(true)
    try {
      const pages = await Promise.all(
        Array.from({ length: Math.ceil(totalToCheck / 200) }, (_, i) =>
          api<Records>(
            'events?' + query + '&limit=' + Math.min(200, totalToCheck - i * 200) + '&offset=' + i * 200,
            undefined,
            request.signal,
          ),
        ),
      )
      if (request.signal.aborted) return
      const all = pages.flatMap((p) => p.events)
      const ids = new Set(all.map((e) => e.id))
      if (
        pages.some((p) => p.total !== rowCount) ||
        ids.size !== totalToCheck ||
        selected.some((e) => !ids.has(e.id))
      ) {
        throw new Error('The records changed. Clear the selection and try again.')
      }
      const eligible = all.filter(canPick)
      pick.toggle(eligible, true)
      if (eligible.length !== all.length)
        notify(
          count(all.length - eligible.length) +
            ' records could not be selected. Only eligible records from this PC are included.',
        )
    } catch (e) {
      if (!request.signal.aborted) notify(message(e), true)
    } finally {
      if (!request.signal.aborted) showProgress(false)
    }
  }
  useEffect(() => {
    if (freeze?.automatic && !selected.length) {
      setPage(0)
      pause(null)
    }
  }, [freeze, selected.length])
  useEffect(() => {
    pick.clear()
  }, [span, range, historical, scope, system.config.programs])
  const keys = activeKeys(filters).filter((k) => k !== 'review' || !review)
  const update = (p: Params) => {
    pick.clear()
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
      pick.clear()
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
          {freeze && <span className="paused">{selected.length ? 'Table paused' : 'Paused'}</span>}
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
                ['open', 'Open'],
                ['all', 'History'],
                ['threat', 'Confirmed'],
                ['safe', 'Safe'],
                ['reviewed', 'Reviewed'],
                ['resolved', 'Resolved'],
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
          ) : !alerts ? (
            <div className="inline log-switch">
              <div className="segmented">
                <button
                  aria-pressed={!historical}
                  className={!historical ? 'chosen' : ''}
                  onClick={() => {
                    include(false)
                    setPeriod(undefined)
                    setPage(0)
                    pause(null)
                  }}
                >
                  This session
                </button>
                <button
                  aria-pressed={historical}
                  className={historical ? 'chosen' : ''}
                  onClick={() => {
                    include(true)
                    setPeriod('0')
                    setPage(0)
                    pause(null)
                  }}
                >
                  Saved + live
                </button>
              </div>
              <OpenPorts />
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
              options={
                historical
                  ? [
                      ...windows,
                      ['604800', 'Last 7 days'],
                      ['2592000', 'Last 30 days'],
                      ['0', 'All retained'],
                    ]
                  : [...windows, ['0', 'All time']]
              }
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
      {allowSelection &&
        (selected.length > 0 ? (
          <ApprovalSelection
            ids={selected.map((e) => e.id)}
            clear={pick.clear}
            expanding={expanding}
            expand={
              expand
                ? {
                    label:
                      rowCount <= approvalLimit
                        ? 'Select across all ' + count(rowCount) + ' records'
                        : 'Select from first ' + count(approvalLimit),
                    run: selectAcrossPages,
                  }
                : undefined
            }
            canApproveApps={selected.some(selectableApp)}
            canApproveConnections={selected.some(selectable)}
          />
        ) : (
          scope === 'traffic' && (
            <div className="selection-hint">
              <span>Select rows to approve future connections or entire apps.</span>
              <button className="inline-action" onClick={() => go('firewall', { focus: 'approvals' })}>
                Saved approvals <ArrowRight size={14} />
              </button>
            </div>
          )
        ))}
      {review && filters.review === 'open' && (
        <div className="archive-note">
          Pending and confirmed alerts for this period. History includes closed reports and grouped copies.
        </div>
      )}
      {historical && (
        <div className="archive-note">
          {system.desktop.history.loading
            ? 'Reading encrypted history…'
            : count(system.desktop.history.previous) +
              ' records from previous sessions. Saved records are read-only.'}
        </div>
      )}
      {keys.length > 0 && (
        <div className="chips">
          {keys.map((k) => (
            <button
              className="chip"
              key={k}
              onClick={() =>
                update({
                  ...filters,
                  ...(k === 'program' || k === 'unidentified' ? { image: '' } : {}),
                  [k]: '',
                })
              }
            >
              {nameOf(k)} ·{' '}
              {k === 'image'
                ? filters[k] === 'unknown'
                  ? 'Unknown'
                  : 'Selected folder'
                : ['since', 'until'].includes(k)
                  ? asLocal(filters[k])
                  : filters[k]}{' '}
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
            'Resume monitoring to record new connections.'
          )}
        </Empty>
      ) : (
        <div className={'table-scroll' + (loading ? ' updating' : '')}>
          <table className={alerts ? 'alert-table' : 'flow-table'}>
            <thead>
              <tr>
                <th>
                  <div className="selection-time">
                    {allowSelection && (
                      <SelectBox
                        label="Select eligible records on this page"
                        disabled={loading || !possible.length}
                        checked={!!possible.length && marked === possible.length}
                        partial={marked > 0}
                        onChange={(v) => pick.toggle(possible, v)}
                      />
                    )}
                    <button onClick={() => sort('oldest')}>
                      Time {filters.sort === 'oldest' ? <ArrowUp /> : <ArrowDown />}
                    </button>
                  </div>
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
                    <th>Application</th>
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
                  className={pick.has(e) ? 'batch-marked' : undefined}
                  tabIndex={0}
                  onClick={() => rowOpen(e)}
                  onKeyDown={(ev) => {
                    if (ev.target === ev.currentTarget && ev.key === 'Enter') rowOpen(e)
                  }}
                >
                  <td className="stamp" title={dateTime(e.ts)}>
                    <div className="selection-time">
                      {allowSelection && (
                        <SelectBox
                          label={
                            'Select record ' + e.id + (e.program ? ' · ' + e.program : '') + ' · ' + e.remote
                          }
                          hint={
                            canPick(e)
                              ? selectable(e)
                                ? 'Select this connection'
                                : 'Select for whole-app approval only'
                              : e.id < 0
                                ? 'Saved records are read-only'
                                : 'Only live connections from this PC can be approved'
                          }
                          disabled={loading || !canPick(e)}
                          checked={pick.has(e)}
                          onChange={(v) => pick.toggle([e], v)}
                        />
                      )}
                      <div>
                        {time(e.ts)}
                        {e.id < 0 && <small className="saved-row">Saved</small>}
                        {!compact && (
                          <small>
                            {new Date(e.ts).toLocaleDateString('en-US', { month: 'short', day: 'numeric' })}
                          </small>
                        )}
                      </div>
                    </div>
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
                        {isClosed(e.review) ? (
                          <span className="muted" title="Severity at detection">
                            {capitalize(e.severity)}
                          </span>
                        ) : (
                          <Badge value={e.severity} />
                        )}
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
                          <>
                            <Endpoint ip={e.src} code={e.country} local={e.direction === 'outbound'} />
                            {!compact && e.direction === 'inbound' && (
                              <small className="peer-hint" title={observedName(e)}>
                                {observedName(e)}
                              </small>
                            )}
                          </>
                        )}
                      </td>
                      <td>
                        {e.direction === 'local' ? (
                          <Endpoint ip="Downloads" code="" local />
                        ) : (
                          <>
                            <Endpoint ip={e.dst} code={e.country} local={e.direction === 'inbound'} />
                            {!compact && e.direction !== 'inbound' && (
                              <small className="peer-hint" title={observedName(e)}>
                                {observedName(e)}
                              </small>
                            )}
                          </>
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
                        ) : e.pid || e.program ? (
                          <span
                            className="process-name"
                            title={
                              (e.program || 'Application unavailable') +
                              (e.pid ? ' · PID ' + e.pid : '') +
                              ' · View app details'
                            }
                          >
                            {e.program || 'PID ' + e.pid}
                          </span>
                        ) : (
                          '—'
                        )}
                      </td>
                      <td>
                        <RecordStatus event={e} />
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

function isClosed(review: string) {
  return ['safe', 'reviewed', 'resolved'].includes(review)
}

function RecordStatus({ event: e }: { event: Flow }) {
  if (isClosed(e.review) || e.review === 'grouped') {
    return (
      <span title={'At detection · ' + capitalize(e.verdict)}>
        <Badge value={e.review} />
      </span>
    )
  }
  return <Badge value={e.verdict}>{e.verdict === 'blocked' ? 'Denied' : undefined}</Badge>
}

function ProtectionReason({ event }: { event: Flow }) {
  const { revision } = useApp()
  const { value, error } = useData<{ title: string; detail: string; until?: number }>(
    'flow-explanation?id=' + event.id,
    revision,
    3000,
  )
  if (error) return <p className="muted">Current automatic protection status unavailable.</p>
  if (!value) return null
  const active = value.until && value.until > Date.now()
  if (value.until && !active) return null
  return (
    <div className={'flow-reason' + (active ? ' with-rule' : '')}>
      <ShieldCheck size={17} />
      <div>
        <strong>{value.title}</strong>
        <p>
          {value.detail}
          {active ? ' Ends at ' + time(value.until!) + '.' : ''}
        </p>
      </div>
    </div>
  )
}

function PatternFeedback({ event: e }: { event: Flow }) {
  const { system: s, refresh, notify } = useApp()
  const [row, set] = useState<{ id: number; name: string; reward: number; choice: string }>()
  const [working, wait] = useState(false)
  const [error, fail] = useState('')
  const teach = async (choice: string) => {
    if (working) return
    wait(true)
    fail('')
    try {
      if (row) {
        await api('coach', { action: 'undo', id: row.id })
        set(undefined)
        notify('Pattern lesson withdrawn')
      } else {
        set(await api('coach', { action: 'teach', id: e.id, choice }))
      }
      refresh()
    } catch (ex) {
      fail(message(ex))
    } finally {
      wait(false)
    }
  }
  if (
    !s.config.ai ||
    !s.config.feedback ||
    e.match ||
    e.sha256 ||
    e.list ||
    !e.advice ||
    !['AI', 'Capture', 'Socket'].includes(e.origin) ||
    !['inbound', 'outbound'].includes(e.direction) ||
    !['', 'pending'].includes(e.review) ||
    ['blocked', 'matched'].includes(e.verdict)
  )
    return null
  return (
    <details className="coach-details">
      <summary>Teach the AI without changing access</summary>
      <p>
        Adjust how NetScope ranks similar connections. This keeps your alerts, allow list and blocks
        unchanged.
      </p>
      {row ? (
        <div className="coach-result" role="status">
          <span>
            <strong>{row.name}</strong> · {row.choice === 'safe' ? 'Looks normal' : 'Looks suspicious'} ·{' '}
            {row.reward > 0 ? '+1' : '−1'} reward
          </span>
          <button className="inline-action" disabled={working} onClick={() => teach('')}>
            Undo lesson
          </button>
        </div>
      ) : (
        <div className="review-options">
          <button className="button" disabled={working} onClick={() => teach('safe')}>
            Looks normal
          </button>
          <button className="button" disabled={working} onClick={() => teach('threat')}>
            Looks suspicious
          </button>
        </div>
      )}
      {error && <ErrorBox>{error}</ErrorBox>}
    </details>
  )
}

export function FlowDrawer({ event: e, onClose }: { event: Flow; onClose: () => void }) {
  const { system: s, notify, refresh, confirm } = useApp()
  const [saving, wait] = useState(false)
  const actionable = e.id > 0 && e.network?.area !== 'device'
  const [reviewed, setReviewed] = useState(e.review)
  const current = { ...e, review: reviewed }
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
          ? 'Reviewed · Removed from open counts'
          : (choice === 'safe' ? 'Whitelisted' : 'Blacklisted') +
              (feedback.trained ? ' · Learning updated' : ''),
      )
    } catch (e) {
      reportError(message(e))
    } finally {
      wait(false)
    }
  }
  return (
    <Modal
      drawer
      title={
        reviewed === 'safe'
          ? 'Marked safe'
          : reviewed === 'resolved'
            ? 'Resolved report'
            : reviewed === 'reviewed'
              ? 'Closed report'
              : e.title || 'Connection details'
      }
      eyebrow={e.origin + ' · ' + dateTime(e.ts)}
      onClose={onClose}
      footer={
        <>
          <button
            className="button push"
            onClick={() => {
              onClose()
              go('traffic', {
                ...(e.sha256 ? { sha256: e.sha256 } : { remote: e.remote }),
                window: '0',
                ...(e.id < 0 ? { history: '1' } : {}),
              })
            }}
          >
            <Eye size={16} />
            {e.sha256 ? 'Related events' : 'Related traffic'}
          </button>
          <button
            className="button"
            onClick={() => {
              onClose()
              go('firewall')
            }}
          >
            <ShieldCheck size={16} />
            Protection
          </button>
        </>
      }
    >
      <div className="vertical detail">
        <div className="inline">
          <RecordStatus event={current} />
          {e.severity && !isClosed(reviewed) && reviewed !== 'grouped' && <Badge value={e.severity} />}
          <Direction value={e.direction} />
        </div>
        {e.id < 0 && <span className="archive-note">Saved observation · View only</span>}
        <ExplainConnection e={current} />
        {(isClosed(reviewed) || reviewed === 'grouped') && (
          <p className="small muted">
            Recorded at the time · {e.title && e.review !== 'grouped' ? e.title + ' · ' : ''}
            {capitalize(e.verdict)}
            {e.severity ? ' · ' + capitalize(e.severity) + ' severity' : ''}. This record is excluded from
            open counts.
          </p>
        )}
        {['Windows events', 'TCP table', 'Windows firewall'].includes(e.iface) && (
          <ConnectionSource key={'source-' + e.id} id={e.id} />
        )}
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
        {actionable && <ProtectionReason key={e.id} event={e} />}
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
              {e.country && (
                <Info label="Remote location">
                  <span className="inline">
                    <Flag code={e.country} />
                    {[e.city, country(e.country)].filter(Boolean).join(', ')}
                  </span>
                </Info>
              )}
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
              {!['Windows events', 'TCP table', 'Windows firewall'].includes(e.iface) &&
                (e.pid > 0 || e.program) && (
                  <Info label="Application">
                    {e.program || 'Name unavailable'}
                    {e.pid > 0 ? ' · PID ' + e.pid : ''}
                  </Info>
                )}
            </>
          )}
          <Info label="Interface">{e.iface}</Info>
          {e.signature && <Info label={e.origin === 'AI' ? 'Pattern ID' : 'Signature'}>{e.signature}</Info>}
          <Info label="Risk score">{e.score} / 100</Info>
        </div>
        {actionable && (
          <>
            <ApprovalButtons e={e} />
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
                    <CheckCheck size={16} />{' '}
                    {reviewed === 'safe'
                      ? 'This match is safe and excluded from automatic blocking.'
                      : 'This match is confirmed as a threat.'}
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
                  {reviewed === 'threat' && (
                    <button
                      className="button safe-review"
                      disabled={saving}
                      onClick={() =>
                        confirm({
                          title: 'Mark this match safe?',
                          text:
                            'This will trust the ' +
                            (e.sha256
                              ? 'file hash'
                              : e.domain
                                ? 'hostname'
                                : e.program
                                  ? 'app, peer, direction and service'
                                  : 'peer, direction and service') +
                            '. Matching alerts will leave the open counts and NetScope will release matching automatic blocks. Other Windows policies and approved-only restrictions still apply.',
                          button: 'Mark safe',
                          action: () => review('safe'),
                        })
                      }
                    >
                      <ThumbsUp size={15} />
                      Mark safe instead
                    </button>
                  )}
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
                    to your whitelist, closes matching alerts and releases matching automatic blocks. Confirm
                    threat adds it to your blacklist.{' '}
                    {s.config.feedback
                      ? 'Your decision teaches the model how to prioritize similar alerts.'
                      : 'Learning is paused. Your lists still apply.'}
                    {s.config.autoBlock &&
                    e.transport === 'TCP' &&
                    (e.iface === 'Windows events' || e.iface === 'TCP table')
                      ? ' Eligible future connections can be blocked for 10 minutes.'
                      : ''}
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
                  <PatternFeedback key={e.id} event={current} />
                  {(reviewed === 'pending' || (!reviewed && e.verdict === 'blocked')) && (
                    <div>
                      <button className="text-btn" onClick={() => review('reviewed')} disabled={saving}>
                        <Check size={15} />
                        Close report without training
                      </button>
                      <p className="small muted">
                        Closes only this report. Choose Mark safe to release matching automatic blocks.
                      </p>
                    </div>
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
          </>
        )}
        {[e.port, e.sport, e.dport].some((n) => n === 53 || n === 853) && (
          <div className="callout warning">
            <ShieldAlert size={18} />
            This address may be your DNS resolver. Blocking it can disrupt name resolution.
          </div>
        )}
        <p className="small muted">
          Service names are estimated from ports. A Windows denial is recorded only when Windows reports it.
        </p>
      </div>
    </Modal>
  )
}
