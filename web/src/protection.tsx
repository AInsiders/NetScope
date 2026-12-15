import { useState, useEffect, useLayoutEffect, useRef } from 'react'
import {
  Activity,
  AppWindow,
  ArrowRight,
  ArrowDownLeft,
  BellRing,
  BrainCircuit,
  ChevronRight,
  Clock3,
  FolderSearch,
  History,
  Info as InfoIcon,
  LockKeyhole,
  MonitorCheck,
  RotateCcw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  X,
  type LucideIcon,
} from 'lucide-react'
import {
  api,
  count,
  dateTime,
  go,
  message,
  useApp,
  useData,
  type ProtectionEntry,
  type Actions,
} from './data'
import { Empty, ErrorBox, IconButton, Info, Modal, Panel, Spinner, Toggle } from './ui'
import { ConnectionSource } from './source'
import {
  ApproveApp,
  ApprovalSelection,
  ChooseApp,
  SavedApprovals,
  SelectBox,
  useSelection,
} from './approvals'

function useGuard() {
  const { notify, refresh } = useApp()
  const [pending, set] = useState(false)
  async function action(name: string, key = '', ok = '') {
    if (pending) return
    set(true)
    try {
      await api('desktop', { action: name, key, confirm: true })
      if (ok) notify(ok)
    } catch (e) {
      notify(message(e), true)
    } finally {
      set(false)
      refresh()
    }
  }
  return { pending, action }
}

function useNow() {
  const [now, set] = useState(Date.now)
  useEffect(() => {
    const timer = setInterval(() => set(Date.now()), 500)
    return () => clearInterval(timer)
  }, [])
  return now
}

function timeLeft(until: number, now: number) {
  const left = Math.max(0, Math.ceil((until - now) / 1000))
  if (left >= 3600) return Math.ceil(left / 3600) + ' hr'
  if (left <= 59) return left + 's'
  return Math.floor(left / 60) + 'm ' + String(left % 60).padStart(2, '0') + 's'
}
function RestrictionNotice() {
  const {
    system: { desktop: d },
  } = useApp()
  const now = useNow()
  const { action, pending } = useGuard()
  const trial = d.trialUntil > 0
  const notice = useRef<HTMLDivElement>(null)
  useLayoutEffect(() => {
    const banner = notice.current
    const page = banner?.closest<HTMLElement>('.page-wrap')
    if (!banner || !page) return
    // Leave room for the sticky protection notice even when it wraps.
    const measure = () => page.style.setProperty('--approval-top', banner.offsetHeight + 12 + 'px')
    const observer = new ResizeObserver(measure)
    measure()
    observer.observe(banner)
    return () => {
      observer.disconnect()
      page.style.removeProperty('--approval-top')
    }
  }, [])
  return (
    <div ref={notice} className="lock-notice" role="alert">
      <LockKeyhole size={20} />
      <div>
        <strong>
          {d.strictMode === 'inbound' ? 'Only approved inbound connections' : 'Only approved connections'} ·{' '}
          {trial ? 'Trial' : 'On'}
        </strong>
        <p>
          {trial
            ? 'Test your access now. Automatic release in ' + timeLeft(d.trialUntil, now) + '.'
            : 'These restrictions end when you close NetScope.'}
        </p>
      </div>
      {trial && (
        <button
          className="button"
          disabled={pending || now >= d.trialUntil}
          onClick={() =>
            action('keep', '', 'Restrictions will last until you turn them off or close NetScope.')
          }
        >
          Keep on
        </button>
      )}
      <button
        className="button primary"
        disabled={pending}
        onClick={() => action('release-restrictions', '', 'Approved-only mode turned off')}
      >
        Turn off
      </button>
    </div>
  )
}
export function Issues() {
  const { system: s } = useApp()
  const d = s.desktop
  const [read, dismiss] = useState(0)
  return (
    <>
      {d.strict && <RestrictionNotice />}
      {d.message && d.messageAt > read && d.message !== s.lastRuleError && d.message !== s.guardIssue && (
        <div role="status" className={'shield-notice ' + d.messageType}>
          <BellRing size={18} />
          <div>{d.message}</div>
          <button
            className="inline-action"
            onClick={() => (d.messageType === 'alert' ? go('traffic', { window: '0' }) : go('firewall'))}
          >
            Review <ArrowRight size={14} />
          </button>
          <IconButton label="Dismiss alert" onClick={() => dismiss(d.messageAt)}>
            <X size={16} />
          </IconButton>
        </div>
      )}
    </>
  )
}

export function ProtectionBar() {
  const { system: s, change, busy, page } = useApp()
  const d = s.desktop,
    h = d.health
  const on = s.config.autoBlock,
    ready = s.config.capture && s.config.programs && !d.saveIssue
  const live = on && h.live
  const Icon = d.strict ? LockKeyhole : live ? ShieldCheck : on ? ShieldAlert : Shield
  const limited = on && (!h.live || !!h.missed || !!h.buffers || !s.feedFresh || !s.config.intel)
  const title = d.starting
    ? 'Waiting for Windows approval'
    : d.strict
      ? 'Approved connections only'
      : !s.config.capture
        ? 'Monitoring paused'
        : limited
          ? 'Protection on · Limited coverage'
          : on
            ? 'Automatic protection is on'
            : 'Monitoring this PC'
  let detail = live ? 'Windows events · TCP and UDP' : 'TCP snapshots every 2 seconds'
  if (!s.config.capture) detail = 'Resume monitoring to check new activity'
  if (!on && !s.config.programs) detail = 'Turn on Identify applications in Settings to enable protection'
  if (on && !s.feedFresh) detail += ' · List is out of date'
  if (!on && ready) detail += ' · Enable protection for event monitoring and automatic blocks'
  return (
    <section className={'shield-bar ' + (d.strict ? 'locked' : limited ? 'limited' : on ? 'armed' : 'idle')}>
      <div className="shield-emblem">{d.starting ? <Spinner /> : <Icon size={23} />}</div>
      <div className="shield-label">
        <h2>{title}</h2>
        <p>{detail}</p>
      </div>
      <div className="shield-count">
        <strong>{count(d.checked)}</strong>
        <small>Flows checked</small>
      </div>
      <div className="shield-action">
        {!on ? (
          ready ? (
            <button
              className="button primary"
              disabled={busy || d.starting}
              onClick={() => change({ autoBlock: true })}
            >
              {d.starting ? 'Starting…' : 'Enable protection'}
            </button>
          ) : (
            <button className="button" onClick={() => go('settings')}>
              Settings
            </button>
          )
        ) : page === 'overview' ? (
          <button className="button" onClick={() => go('firewall')}>
            Protection <ArrowRight size={14} />
          </button>
        ) : (
          <button className="button" disabled={busy} onClick={() => change({ autoBlock: false })}>
            <ShieldOff size={15} /> Pause protection
          </button>
        )}
      </div>
    </section>
  )
}

type Preview = {
  mode: string
  at: number
  checked: number
  matched: number
  unmatched: number
  unknown: number
  groups: number
  apps: { program: string; unmatched: number; unknown: number }[]
}

function AccessPreview({ mode }: { mode: string }) {
  const [revision, refresh] = useState(0)
  const { value, error, loading } = useData<Preview>('access-preview?mode=' + mode, revision)
  return (
    <section className="access-preview" aria-label="Approval impact preview">
      <div className="impact-heading">
        <strong>Current TCP connections</strong>
        <button className="inline-action" onClick={() => refresh((v) => v + 1)} disabled={loading}>
          <RotateCcw size={13} /> Refresh
        </button>
      </div>
      <div role="status">
        {error ? (
          <ErrorBox>{error}</ErrorBox>
        ) : !value || loading ? (
          <Spinner />
        ) : (
          <>
            <div className="impact-summary">
              <div>
                <b>{count(value.unmatched)}</b>Unapproved
              </div>
              <div>
                <b>{count(value.matched)}</b>Approved
              </div>
              <div>
                <b>{count(value.unknown)}</b>Unverified
              </div>
            </div>
            <p>
              {value.checked
                ? count(value.checked) +
                  ' ' +
                  (mode === 'inbound' ? 'incoming ' : '') +
                  'TCP ' +
                  (value.checked === 1 ? 'connection' : 'connections') +
                  ' checked at ' +
                  dateTime(value.at) +
                  '.'
                : 'No current TCP connections in this view.'}{' '}
              No rules changed.
            </p>
            {value.apps.length > 0 && (
              <div className="impact-rows">
                {value.apps.map((row) => (
                  <button
                    key={row.program}
                    aria-label={'Review traffic for ' + (row.program || 'unidentified apps')}
                    onClick={() =>
                      go('traffic', {
                        window: '0',
                        ...(mode === 'inbound' ? { direction: 'inbound' } : {}),
                        ...(row.program ? { program: row.program } : { unidentified: '1' }),
                      })
                    }
                  >
                    <span>{row.program || 'Unidentified'}</span>
                    <small>
                      {[
                        row.unmatched ? count(row.unmatched) + ' unapproved' : '',
                        row.unknown ? count(row.unknown) + ' unverified' : '',
                      ]
                        .filter(Boolean)
                        .join(' · ')}
                    </small>
                    <ChevronRight size={14} />
                  </button>
                ))}
                {value.groups > value.apps.length && (
                  <small>
                    Showing the first {count(value.apps.length)} of {count(value.groups)} app groups.
                  </small>
                )}
              </div>
            )}
          </>
        )}
      </div>
      <p>
        Estimate only. Windows can hide app identities. Direction is inferred. UDP, future connections and
        other policies are outside this preview.
      </p>
    </section>
  )
}

function AccessList() {
  const { system: s, confirm } = useApp()
  const d = s.desktop
  const [mode, choose] = useState(d.strict ? d.strictMode : 'both')
  const [preview, showPreview] = useState(false)
  const canPreview = !d.strict && s.config.capture && !d.starting
  const { pending, action } = useGuard()
  const n = d.approvals.filter((v) => mode === 'both' || v.app || v.description.startsWith('inbound')).length
  function toggle(next: boolean) {
    if (!next) {
      void action('release-restrictions', '', 'Approved-only mode turned off')
      return
    }
    confirm({
      title: mode === 'both' ? 'Restrict all network connections?' : 'Restrict incoming connections?',
      text:
        (mode === 'both'
          ? 'Windows will deny unapproved inbound and outbound network connections. This can cut off Internet, DNS, VPN and remote access immediately. '
          : 'Windows will deny unapproved incoming connections. Remote access and shared services can stop. ') +
        'Local loopback stays available. Only continue from this PC. You have 30 seconds to test and keep the restrictions before automatic release.',
      button: 'Start 30-second trial',
      danger: true,
      action: async () => action('restrict-' + mode),
    })
  }
  return (
    <Panel
      title="Only allow approved connections"
      className="approval-panel"
      aside={
        <Toggle
          label="Only allow approved connections"
          checked={d.strict}
          onChange={toggle}
          disabled={pending || (!d.strict && (!s.config.autoBlock || n === 0))}
        />
      }
    >
      <div className="access-intro">
        <p>
          Choose the apps or connections you want to let through. Everything else in the selected directions
          is denied, except local loopback.
        </p>
        <div className="scope-buttons" role="group" aria-label="Connection directions">
          {[
            ['both', 'Both directions'],
            ['inbound', 'Incoming only'],
          ].map(([k, label]) => (
            <button
              key={k}
              aria-pressed={mode === k}
              disabled={d.strict || pending}
              onClick={() => choose(k)}
            >
              {label}
            </button>
          ))}
        </div>
        {canPreview && (
          <button
            type="button"
            className="inline-action preview-button"
            aria-expanded={preview}
            onClick={() => showPreview((v) => !v)}
          >
            <Search size={14} /> {preview ? 'Hide preview' : 'Preview impact'}
          </button>
        )}
      </div>
      {preview && canPreview && (
        <AccessPreview
          key={mode + '-' + s.config.programs + '-' + d.approvals.map((x) => x.id).join(',')}
          mode={mode}
        />
      )}
      <SavedApprovals pending={pending} />
      <div className="panel-foot">
        <span>
          {d.trialUntil
            ? 'Finish the trial before editing.'
            : d.strict
              ? 'Confirmed changes apply immediately.'
              : !s.config.autoBlock
                ? 'Enable protection to use this switch.'
                : !n
                  ? 'Add a matching approval first.'
                  : 'Starts with a 30-second trial.'}
        </span>
        <button className="inline-action" onClick={() => go('traffic', { window: '0' })}>
          Traffic log <ArrowRight size={14} />
        </button>
      </div>
    </Panel>
  )
}

function Stat({
  title,
  value,
  icon: Icon,
  tip,
  onClick,
}: {
  title: string
  value: number
  icon: LucideIcon
  tip: string
  onClick?: () => void
}) {
  const content = (
    <>
      <span>
        <Icon size={16} />
        {title}
      </span>
      <strong>{count(value)}</strong>
      <small>{tip}</small>
    </>
  )
  return onClick ? (
    <button className="panel session-stat" onClick={onClick}>
      {content}
    </button>
  ) : (
    <div className="panel session-stat">{content}</div>
  )
}
function ProtectionDetails() {
  const { system: s } = useApp()
  const d = s.desktop,
    h = d.health
  return (
    <Panel
      title="Monitoring coverage"
      className="coverage-card"
      aside={<Activity size={18} className="accent" />}
    >
      <div className="info-group">
        <Info label="Windows TCP snapshots">
          {s.config.capture && s.capture.state === 'running' ? 'Every 2 seconds' : 'Unavailable'}
        </Info>
        <Info label="Connection events">
          {h.live
            ? 'TCP + UDP · IPv4 & IPv6'
            : d.starting
              ? 'Waiting for approval'
              : s.config.autoBlock
                ? 'Unavailable'
                : 'Off'}
        </Info>
        <Info label="Traffic checked">
          {count(d.tcp)} TCP · {count(d.udp)} UDP
        </Info>
        <Info label="Incoming TCP">
          <button
            className="inline-action"
            onClick={() => go('traffic', { window: '0', direction: 'inbound', protocol: 'TCP' })}
          >
            {count(d.incomingTcp)} observed <ArrowRight size={13} />
          </button>
        </Info>
        <Info label="Windows denials">
          {h.dropReports ? 'Reading available reports' : 'Reports unavailable'}
        </Info>
        <Info label="Lost events / buffers">
          {count(h.missed)} / {count(h.buffers)}
        </Info>
        <Info label="Threat list">
          {!s.config.intel ? 'Matching off' : s.feedFresh ? 'Current' : 'Stale · review only'}
        </Info>
        <Info label="Startup peers excluded">{s.config.autoBlock ? count(s.startupProtected) : '—'}</Info>
      </div>
      <div className="coverage-explain">
        <InfoIcon size={16} />
        <span>
          {h.issue ||
            (!h.live
              ? 'Snapshots can miss brief connections. Enable protection to request Windows connection events.'
              : h.missed || h.buffers
                ? 'Windows or NetScope reported gaps. Some events may be missing.'
                : 'Short-lived connections are checked as Windows reports them. Repeated UDP traffic is grouped by flow.')}
        </span>
      </div>
      <div className="panel-foot">
        <span>{s.config.refresh ? 'Automatic list updates' : 'Offline lists'}</span>
        <button className="inline-action" onClick={() => go('settings')}>
          Settings <ArrowRight size={14} />
        </button>
      </div>
    </Panel>
  )
}

function ProtectionRows({ items, learned }: { items: ProtectionEntry[]; learned: boolean }) {
  const now = useNow()
  const { action, pending } = useGuard()
  const { confirm } = useApp()
  return (
    <div className="guard-list">
      {items.map((v) => (
        <div key={v.id} className="guard-row">
          <div className="peer-shield">
            <Shield size={17} />
          </div>
          <div className="rule-desc">
            <strong>
              {v.program} · <span className="address">{v.peer}</span>
            </strong>
            <small>
              {v.direction} TCP/{v.port} · {v.reason}
            </small>
          </div>
          <span className="remaining">
            {v.until ? (
              <>
                <Clock3 size={13} />
                {timeLeft(v.until, now)}
              </>
            ) : (
              'Your decision'
            )}
          </span>
          {!learned ? (
            <>
              <button
                className="button"
                disabled={pending}
                onClick={() => action('undo', v.id, 'Rule released and paused for this session')}
              >
                <RotateCcw size={14} />
                Undo
              </button>
              <button
                className="text-btn"
                disabled={pending}
                onClick={() =>
                  confirm({
                    title: 'Mark this connection safe?',
                    text: 'Release this temporary rule and prevent automatic blocks for this program name, remote address, direction and service. Approved-only mode has a separate access list.',
                    button: 'Mark safe',
                    action: async () => action('trust', v.id, 'Saved as safe'),
                  })
                }
              >
                Mark safe
              </button>
            </>
          ) : v.until ? (
            <button
              className="button"
              disabled={pending}
              onClick={() => action('forget', v.id, 'Forgot this learned threat')}
            >
              Forget
            </button>
          ) : (
            <button className="text-btn" onClick={() => go('lists', { choice: 'threat' })}>
              Edit list
            </button>
          )}
        </div>
      ))}
    </div>
  )
}
function ProtectionHistory() {
  const {
    system: { desktop: d },
    revision,
  } = useApp()
  const [tab, set] = useState('active')
  const { value, error } = useData<Actions>(tab === 'activity' ? 'actions' : null, revision, 3500)
  const items = tab === 'active' ? d.active : d.remembered
  return (
    <Panel
      title="Protection history"
      className="history-card"
      aside={<History size={17} className="muted" />}
    >
      <div className="scope-buttons">
        {[
          ['active', 'Active rules · ' + d.active.length],
          ['learned', 'Remembered · ' + d.remembered.length],
          ['activity', 'Activity log'],
        ].map(([k, t]) => (
          <button key={k} aria-pressed={tab === k} onClick={() => set(k)}>
            {t}
          </button>
        ))}
      </div>
      {tab === 'activity' ? (
        error ? (
          <ErrorBox>{error}</ErrorBox>
        ) : !value?.activity.length ? (
          <Empty icon={<History />} title="No recent changes" />
        ) : (
          <div className="audit">
            {value.activity.map((i, index) => (
              <div key={index}>
                <time>{dateTime(i.ts)}</time>
                <span>{i.message}</span>
              </div>
            ))}
          </div>
        )
      ) : items.length ? (
        <ProtectionRows items={items} learned={tab === 'learned'} />
      ) : (
        <Empty
          icon={tab === 'active' ? <ShieldCheck /> : <BrainCircuit />}
          title={tab === 'active' ? 'No temporary rules active' : 'No remembered threats yet'}
        >
          {tab === 'active'
            ? 'New automatic blocks appear here with the reason and time remaining.'
            : 'Current list matches are remembered for up to 24 hours. Your confirmed decisions last until you remove them.'}
        </Empty>
      )}
    </Panel>
  )
}
export function ProtectionPage({ focus }: { focus?: string }) {
  useEffect(() => {
    if (focus === 'active') document.querySelector('.history-card')?.scrollIntoView({ block: 'start' })
    if (focus === 'approvals') document.getElementById('approval-list')?.scrollIntoView({ block: 'center' })
  }, [focus])
  const { system: s } = useApp()
  const d = s.desktop
  return (
    <div className="vertical shield-page">
      <ProtectionBar />
      <div className="session-stats">
        <Stat
          title="Checked this session"
          value={d.checked}
          icon={MonitorCheck}
          tip="TCP connections and UDP flows"
          onClick={() => go('traffic', { window: '0' })}
        />
        <Stat
          title="Open inbound denials"
          value={d.inboundDenied}
          icon={ArrowDownLeft}
          tip={d.health.dropReports ? 'Windows reports this session' : 'Reports unavailable'}
          onClick={() =>
            go('traffic', {
              window: '0',
              direction: 'inbound',
              verdict: 'blocked',
              review: 'open',
              iface: 'Windows firewall',
            })
          }
        />
        <Stat
          title="Active blocks"
          value={d.active.length}
          icon={ShieldCheck}
          tip="Automatic rules in effect now"
          onClick={() => go('firewall', { focus: 'active' })}
        />
        <Stat
          title="Learning samples"
          value={s.samples}
          icon={BrainCircuit}
          tip={s.config.learning ? 'Baseline learning enabled' : 'Baseline paused'}
          onClick={() => go('ai')}
        />
      </div>
      <div className="protection-layout">
        <AccessList />
        <ProtectionDetails />
      </div>
      <ProtectionHistory />
      <div className="callout">
        <InfoIcon size={17} />
        <span>
          High-confidence TCP matches can block new connections for ten minutes. A prediction alone stays in
          review.{' '}
          <button className="inline-action" onClick={() => go('help')}>
            See the criteria <ChevronRight size={13} />
          </button>
        </span>
      </div>
    </div>
  )
}
type Program = {
  program: string
  image?: string
  folder?: string
  eventId?: number
  approvalId?: number
  inbound: number
  outbound: number
  peers: number
  alerts: number
  denied: number
  last: number
}
export function AppsPage() {
  const { revision, span, system: s } = useApp()
  const { value: list, error, loading } = useData<Program[]>('programs?window=' + span, revision, 4000)
  const [search, type] = useState('')
  const [selected, select] = useState<Program>()
  const traffic = (p: Program) =>
    go(mode === 'alerts' ? 'alerts' : 'traffic', {
      ...(mode === 'alerts'
        ? { review: 'open' }
        : mode === 'denied'
          ? { review: 'open', verdict: 'blocked' }
          : {}),
      ...(p.program ? { program: p.program } : { unidentified: '1' }),
      ...(p.image && s.config.programs ? { image: p.image } : {}),
      window: span,
    })
  const [mode, set] = useState('all')
  const shown = (list || []).filter(
    (p) =>
      (mode === 'all' || (mode === 'alerts' ? p.alerts > 0 : p.denied > 0)) &&
      [p.program || 'Unidentified', s.config.programs ? p.folder : '']
        .join(' ')
        .toLowerCase()
        .includes(search.trim().toLowerCase()),
  )
  const most = Math.max(1, ...shown.map((p) => p.inbound + p.outbound))
  const pick = useSelection<Program>((p) => p.image || String(p.approvalId))
  const eligible = shown.filter((p) => p.approvalId && s.config.programs)
  const checkedCount = pick.marked(eligible)
  const approvedImages = new Set(s.desktop.approvals.filter((v) => v.app && v.image).map((v) => v.image))
  useEffect(() => {
    pick.clear()
  }, [span, mode, search, s.config.programs])
  return (
    <div className="vertical">
      {!s.config.programs && (
        <div className="callout">
          <InfoIcon size={17} />
          Application identification is off.{' '}
          <button className="inline-action" onClick={() => go('settings')}>
            Settings <ArrowRight size={14} />
          </button>
        </div>
      )}
      <Panel
        title="Network activity by application"
        className="app-panel"
        aside={<AppWindow size={18} className="accent" />}
      >
        <div className="app-tools">
          <div className="scope-buttons">
            {[
              ['all', 'All apps'],
              ['alerts', 'Open alerts'],
              ['denied', 'Open denials'],
            ].map(([k, t]) => (
              <button key={k} aria-pressed={mode === k} onClick={() => set(k)}>
                {t}
              </button>
            ))}
          </div>
          <label>
            <Search size={15} />
            <input
              aria-label="Search applications and folders"
              placeholder="Search apps or folders"
              value={search}
              onChange={(e) => type(e.currentTarget.value)}
            />
          </label>
        </div>
        {s.config.programs &&
          (pick.selected.length ? (
            <ApprovalSelection apps ids={pick.selected.map((p) => p.approvalId!)} clear={pick.clear} />
          ) : (
            <div className="selection-hint">
              <span>Check apps to approve all future connections at their verified paths.</span>
              <ChooseApp inline />
            </div>
          ))}
        {error ? (
          <ErrorBox>{error}</ErrorBox>
        ) : loading && !list ? (
          <Empty icon={<Spinner />} title="Loading activity" />
        ) : !shown.length ? (
          <Empty icon={<AppWindow />} title="No matching apps">
            Try a wider time range or a different filter.
          </Empty>
        ) : (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>
                    <div className="selection-time">
                      {s.config.programs && (
                        <SelectBox
                          label="Select all eligible apps shown"
                          disabled={loading || !eligible.length}
                          checked={!!eligible.length && checkedCount === eligible.length}
                          partial={checkedCount > 0}
                          onChange={(v) => pick.toggle(eligible, v)}
                        />
                      )}
                      Application
                    </div>
                  </th>
                  <th>Records</th>
                  <th>Peers</th>
                  <th>Incoming</th>
                  <th>Outgoing</th>
                  <th>Open alerts</th>
                  <th>Open denials</th>
                  <th>Latest</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((p) => (
                  <tr
                    key={p.program + '-' + (p.image || '')}
                    className={pick.has(p) ? 'batch-marked' : undefined}
                    onClick={() => traffic(p)}
                  >
                    <td>
                      <div className="application-entry">
                        {s.config.programs && (
                          <SelectBox
                            label={
                              'Select app ' + (p.program || 'Unidentified') + ' · ' + (p.folder || 'No path')
                            }
                            checked={pick.has(p)}
                            disabled={loading || !p.approvalId}
                            hint={
                              p.approvalId
                                ? 'Select ' + p.program + ' at ' + p.folder
                                : 'No verifiable running app record. Use Choose an installed app.'
                            }
                            onChange={(v) => pick.toggle([p], v)}
                          />
                        )}
                        <button
                          className="app-name"
                          title={s.config.programs ? p.folder : undefined}
                          aria-label={
                            'View traffic for ' +
                            (p.program || 'unidentified apps') +
                            (s.config.programs && p.folder ? ' in ' + p.folder : '')
                          }
                        >
                          <AppWindow size={16} />
                          <span>
                            <bdi>{p.program || 'Unidentified'}</bdi>
                            {s.config.programs && (
                              <small dir="ltr">{p.folder || 'Location unavailable'}</small>
                            )}
                          </span>
                          <ChevronRight size={13} />
                        </button>
                        {!!p.approvalId && s.config.programs && (
                          <ApproveApp
                            iconOnly
                            approved={approvedImages.has(p.image)}
                            id={p.approvalId}
                            name={p.program + ' · ' + (p.folder || '')}
                          />
                        )}
                        {!!p.eventId && s.config.programs && (
                          <IconButton
                            className="app-location"
                            label={
                              'App details for ' +
                              (p.program || 'unidentified app') +
                              (p.folder ? ' in ' + p.folder : '')
                            }
                            onClick={(event) => {
                              event.stopPropagation()
                              select(p)
                            }}
                          >
                            <FolderSearch size={17} />
                          </IconButton>
                        )}
                      </div>
                    </td>
                    <td>
                      <div className="mini-load">
                        <i style={{ width: (100 * (p.inbound + p.outbound)) / most + '%' }} />
                      </div>
                      {count(p.inbound + p.outbound)}
                    </td>
                    <td>{count(p.peers)}</td>
                    <td>{count(p.inbound)}</td>
                    <td>{count(p.outbound)}</td>
                    <td className={p.alerts ? 'alert-num' : ''}>{count(p.alerts)}</td>
                    <td>{count(p.denied)}</td>
                    <td>{dateTime(p.last)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="panel-foot">
          <span>
            Select an app to see its traffic. Use the folder icon for details about its latest connection.
          </span>
          <button className="inline-action" onClick={() => go('traffic', { window: span })}>
            All traffic <ArrowRight size={15} />
          </button>
        </div>
      </Panel>
      {!!selected?.eventId && (
        <Modal
          title="Application details"
          eyebrow={'Latest activity · ' + dateTime(selected.last)}
          onClose={() => select(undefined)}
          footer={
            <>
              {!!selected.approvalId && s.config.programs && (
                <ApproveApp
                  id={selected.approvalId}
                  name={selected.program}
                  approved={approvedImages.has(selected.image)}
                />
              )}
              <button className="button primary" onClick={() => traffic(selected)}>
                View traffic <ArrowRight size={16} />
              </button>
            </>
          }
        >
          <ConnectionSource key={selected.eventId} id={selected.eventId} />
        </Modal>
      )}
    </div>
  )
}
