import { useEffect, useRef, useState, type ReactNode } from 'react'
import { createRoot } from 'react-dom/client'
import {
  ArrowDownUp,
  ArrowRight,
  Bell,
  BrainCircuit,
  BrickWall,
  Database,
  ListChecks,
  Check,
  ChevronDown,
  ChevronRight,
  CircleAlert,
  CircleHelp,
  Clock3,
  Globe2,
  Inbox,
  LayoutDashboard,
  Menu,
  Monitor,
  RadioTower,
  Router,
  UsersRound,
  Settings2,
  ShieldAlert,
  SlidersHorizontal,
  X,
  type LucideIcon,
} from 'lucide-react'
import {
  AppContext,
  ago,
  api,
  count,
  go,
  message,
  pages,
  route,
  stateName,
  useApp,
  useData,
  windows,
  type Config,
  type Confirm,
  type Flow,
  type Overview,
  type Page,
} from './data'
import { Badge, Control, Empty, ErrorBox, IconButton, Info, Modal, Select, Spinner } from './ui'
import { MapPage, Summary, TrafficChart, WorldMap } from './visuals'
import { FlowDrawer, Traffic } from './records'
import { EnginePage, FirewallPage, IDSPage, SettingsPage, HelpPage } from './pages'
import { LibraryPage } from './library'
import { DecisionPage } from './decisions'
import { FamilyPage } from './family'
import { HomePage } from './home'
import './style.css'
import './intel.css'
import './family.css'
import './home.css'

const nav: [string, [Page, LucideIcon][]][] = [
  [
    'Monitoring',
    [
      ['overview', LayoutDashboard],
      ['traffic', ArrowDownUp],
      ['alerts', ShieldAlert],
      ['map', Globe2],
      ['devices', Router],
    ],
  ],
  [
    'Protection',
    [
      ['library', Database],
      ['lists', ListChecks],
      ['ids', RadioTower],
      ['firewall', BrickWall],
      ['ai', BrainCircuit],
      ['family', UsersRound],
    ],
  ],
]
function Logo() {
  return (
    <a href="#/overview" className="brand">
      <img src="/netscope.svg" alt="" />
      NetScope
    </a>
  )
}

function Sidebar({ close, mobile }: { close: () => void; mobile: boolean }) {
  const { overview, page, system: s } = useApp()
  const link = (key: Page, Icon: LucideIcon) => (
    <a
      key={key}
      className={'nav-link' + (page === key ? ' selected' : '')}
      href={'#/' + key}
      onClick={close}
      aria-current={page === key ? 'page' : undefined}
    >
      <Icon size={18} />
      {key === 'overview' ? 'Overview' : pages[key]}
      {key === 'alerts' && overview.pending > 0 && (
        <span className="nav-counter">{overview.pending > 99 ? '99+' : overview.pending}</span>
      )}
      {key === 'devices' && s.newDevices > 0 && (
        <span className="nav-counter lan-count" title="Unrecognized devices">
          {s.newDevices > 99 ? '99+' : s.newDevices}
        </span>
      )}
      {key === 'ids' && s.ids.state === 'error' && <CircleAlert size={14} className="warn-icon" />}
    </a>
  )
  return (
    <>
      {mobile && <div className="scrim" onClick={close} />}
      <aside className={'sidebar' + (mobile ? ' open' : '')}>
        <div className="brand-wrap" onClick={close}>
          <Logo />
          <IconButton className="mobile-only" label="Close menu" onClick={close}>
            <X size={18} />
          </IconButton>
        </div>
        <nav className="nav-blocks">
          {nav.map(([section, links]) => (
            <div className="nav-group" key={section}>
              <div className="eyebrow">{section}</div>
              {links.map(([key, icon]) => link(key, icon))}
            </div>
          ))}
        </nav>
        <div className="quick-wrap">
          <div className="eyebrow">Quick controls</div>
          <Control short name="capture" />
          <Control short name="ai" />
          <Control short name="autoBlock" />
        </div>
        <div className="sidebar-foot">
          {link('settings', Settings2)}
          <IconButton
            label="Help and setup"
            onClick={() => {
              close()
              go('help')
            }}
          >
            <CircleHelp size={17} />
          </IconButton>
        </div>
      </aside>
    </>
  )
}
function Notifications() {
  const { overview: o, inspect, system: s } = useApp()
  const [open, show] = useState(false)
  const wrap = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!open) return
    const hide = (e: PointerEvent) => {
      if (!wrap.current?.contains(e.target as Node)) show(false)
    }
    const esc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') show(false)
    }
    document.addEventListener('pointerdown', hide)
    document.addEventListener('keydown', esc)
    return () => {
      document.removeEventListener('pointerdown', hide)
      document.removeEventListener('keydown', esc)
    }
  }, [open])
  return (
    <div ref={wrap} className="notifications">
      <IconButton className="bell" label="Notifications" aria-expanded={open} onClick={() => show(!open)}>
        <Bell size={19} />
        {(o.pending > 0 || s.newDevices > 0) && <span />}
      </IconButton>
      {open && (
        <div className="popover">
          {s.newDevices > 0 && (
            <button
              className="notification device-notification"
              onClick={() => {
                show(false)
                go('devices')
              }}
            >
              <Router size={18} />
              <div>
                <strong>
                  {s.newDevices === 1
                    ? '1 device needs review'
                    : count(s.newDevices) + ' devices need review'}
                </strong>
                <span>Check your home network</span>
              </div>
              <ChevronRight size={15} />
            </button>
          )}
          <div className="spread">
            <h3>Pending threats</h3>
            <span>{count(o.pending)}</span>
          </div>
          {!o.latest.length ? (
            <Empty icon={<Inbox />} title="All caught up" />
          ) : (
            o.latest.map((e) => (
              <button
                key={e.id}
                className="notification"
                onClick={() => {
                  show(false)
                  inspect(e)
                }}
              >
                <ShieldAlert size={18} className={e.severity} />
                <div>
                  <strong>{e.title}</strong>
                  <span>
                    {e.origin} · {e.remote || e.program} · {ago(e.ts)}
                  </span>
                </div>
                <ChevronRight size={15} />
              </button>
            ))
          )}
          <button
            className="inline-action"
            onClick={() => {
              show(false)
              go('alerts')
            }}
          >
            Open review queue <ArrowRight size={15} />
          </button>
        </div>
      )}
    </div>
  )
}
function Header({
  open,
  onSpan,
  offline,
}: {
  open: () => void
  onSpan: (value: string) => void
  offline: boolean
}) {
  const { page, span, system: s, device } = useApp()
  const sensor = offline ? 'offline' : s.capture.state
  return (
    <header className="topbar">
      <div className="heading">
        <IconButton label="Open menu" className="mobile-only" onClick={open}>
          <Menu size={22} />
        </IconButton>
        <h1>{pages[page]}</h1>
        <span className={'live-tag ' + sensor} title={s.capture.message}>
          <i />
          {sensor === 'running'
            ? s.demo
              ? 'Simulated'
              : s.passive
                ? 'Observing'
                : 'Live'
            : stateName[sensor] || 'Offline'}
        </span>
      </div>
      <div className="toolbar">
        <button className="device-button" aria-label="Device and data source" onClick={device}>
          <Monitor size={17} />
          <span className="host">{s.host}</span>
          <span className={'demo-tag' + (s.config.autoBlock && !s.demo ? ' protecting' : '')}>
            {s.demo
              ? 'Demo'
              : s.replay
                ? 'Replay'
                : s.config.autoBlock
                  ? 'Protection on'
                  : s.firewall
                    ? 'Manual'
                    : 'Read only'}
          </span>
          <ChevronDown size={14} />
        </button>
        {['overview', 'map'].includes(page) && (
          <Select
            value={span}
            icon={<Clock3 size={16} />}
            label="Time range"
            className="range"
            options={windows}
            onChange={onSpan}
          />
        )}
        <span className="toolbar-rule" />
        <Notifications />
      </div>
    </header>
  )
}
function DeviceModal({ close }: { close: () => void }) {
  const { system: s } = useApp()
  return (
    <Modal
      title={s.host}
      onClose={close}
      eyebrow="Device & data source"
      footer={
        <>
          <button
            className="button push"
            onClick={() => {
              close()
              go('help')
            }}
          >
            <CircleHelp size={16} />
            Setup guide
          </button>
          <button
            className="button primary"
            onClick={() => {
              close()
              go('settings')
            }}
          >
            <SlidersHorizontal size={15} />
            Settings
          </button>
        </>
      }
    >
      <div className="vertical">
        <div className="callout">
          {s.demo
            ? 'Demo mode uses generated records. All firewall and router actions are simulated. Open NetScope Monitor for read-only observation on this computer.'
            : s.passive
              ? 'Adapter totals and TCP snapshots are available. Short sessions may be missed. Per-connection sizes and hostnames require packet capture.'
              : s.replay
                ? 'Offline replay reads a capture file. Firewall actions and live capture are disabled.'
                : 'Live mode reads this device’s network interfaces. Logs and learning history stay on this device.'}
        </div>
        <div className="info-group">
          <Info label="Operating system">{s.os}</Info>
          <Info label="IP addresses">{s.ips.join(', ') || 'No assigned IP'}</Info>
          <Info label="Interface">{s.iface}</Info>
          <Info label="Capture">
            <Badge value={s.capture.state}>{stateName[s.capture.state]}</Badge>
          </Info>
          <Info label="IDS">{s.idsInput || 'Import only'}</Info>
          <Info label="Firewall">{s.firewallName}</Info>
          <Info label="Automatic blocking">{s.config.autoBlock ? s.protection : 'Off'}</Info>
          <Info label="Threat database">
            {s.config.intel ? 'Checking observed activity' : 'Matching paused'}
          </Info>
          {s.firewall && !s.demo && (
            <Info label="Protected addresses">{s.protected.join(', ') || 'No additional ranges'}</Info>
          )}
          <Info label="GeoIP">
            {s.demo ? 'Sample locations' : s.geo ? 'Local database' : 'Not configured'}
          </Info>
          <Info label="Map origin">{s.home?.city || 'Not configured'}</Info>
        </div>
        {!s.firewall && !s.protection && (
          <p className="note">
            Firewall changes are disabled. Real blocking requires starting a separate session with{' '}
            <code>--autopilot</code> for temporary blocks. Keep monitoring read-only if losing a connection
            would be disruptive.
          </p>
        )}
        {!s.idsInput && (
          <p className="note">
            Use Import log on the Snort IDS page, or start the monitor with <code>--ids-log</code> to watch
            new alerts.
          </p>
        )}
        <p className="note">
          To enable the map locally, use <code>--geo-db</code> with a GeoIP City database and{' '}
          <code>--location</code> with your approximate latitude and longitude.
        </p>
      </div>
    </Modal>
  )
}
function ConfirmAction({ value, close }: { value: Confirm; close: () => void }) {
  const [busy, wait] = useState(false)
  const [error, set] = useState('')
  return (
    <Modal
      title={value.title}
      onClose={() => {
        if (!busy) close()
      }}
      footer={
        <>
          <button className="button" disabled={busy} onClick={close}>
            Cancel
          </button>
          <button
            className={'button ' + (value.danger ? 'danger' : 'primary')}
            disabled={busy}
            onClick={async () => {
              wait(true)
              try {
                await value.action()
                close()
              } catch (e) {
                set(message(e))
              } finally {
                wait(false)
              }
            }}
          >
            {busy && <Spinner />}
            {value.button}
          </button>
        </>
      }
    >
      <p className="explanation">{value.text}</p>
      {error && <ErrorBox>{error}</ErrorBox>}
    </Modal>
  )
}

function Screen({ initial }: { initial: Record<string, string> }) {
  const { page } = useApp()
  switch (page) {
    case 'overview':
      return (
        <div className="vertical overview">
          <Summary />
          <div className="visual-grid">
            <TrafficChart />
            <WorldMap />
          </div>
          <Traffic compact />
        </div>
      )
    case 'traffic':
      return <Traffic initial={initial} />
    case 'alerts':
      return <Traffic scope="alerts" initial={initial} />
    case 'map':
      return <MapPage />
    case 'library':
      return <LibraryPage initial={initial} />
    case 'lists':
      return <DecisionPage initial={initial} />
    case 'ids':
      return <IDSPage />
    case 'firewall':
      return <FirewallPage />
    case 'ai':
      return <EnginePage />
    case 'devices':
      return <HomePage />
    case 'family':
      return <FamilyPage />
    case 'settings':
      return <SettingsPage />
    case 'help':
      return <HelpPage />
  }
}
function App() {
  const [{ page, filters }, navigate] = useState(route)
  const [span, setSpan] = useState('3600')
  const gotDefault = useRef(false)
  const [revision, setRevision] = useState(0)
  const [menu, setMenu] = useState(false)
  const [drawer, inspect] = useState<Flow>()
  const [device, showDevice] = useState(false)
  const [dialog, confirm] = useState<Confirm>()
  const [busy, wait] = useState(false)
  const [toast, post] = useState<{ text: string; error: boolean }>()
  const refresh = () => setRevision((v) => v + 1)
  const notify = (text: string, error = false) => post({ text, error })
  const { value: o, error } = useData<Overview>('overview?window=' + span, revision, 3000)
  useEffect(() => {
    if (o && !gotDefault.current) {
      gotDefault.current = true
      if (!o.system.demo) setSpan('300')
    }
  }, [o])
  useEffect(() => {
    const nav = () => {
      navigate(route())
      setMenu(false)
      inspect(undefined)
      showDevice(false)
      confirm(undefined)
      window.scrollTo(0, 0)
    }
    const esc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMenu(false)
    }
    window.addEventListener('hashchange', nav)
    window.addEventListener('keydown', esc)
    return () => {
      window.removeEventListener('hashchange', nav)
      window.removeEventListener('keydown', esc)
    }
  }, [])
  useEffect(() => {
    document.title = pages[page] + ' · NetScope'
  }, [page])
  useEffect(() => {
    if (!toast) return
    const t = setTimeout(() => post(undefined), 3800)
    return () => clearTimeout(t)
  }, [toast])
  if (!o)
    return (
      <div className="startup">
        <Logo />
        {error ? (
          <>
            <ErrorBox>{error}</ErrorBox>
            <button className="button" onClick={refresh}>
              Retry
            </button>
          </>
        ) : (
          <Spinner />
        )}
      </div>
    )
  const s = o.system
  const change = (patch: Partial<Config>) => {
    const apply = async () => {
      wait(true)
      try {
        await api('settings', patch)
        refresh()
        notify('Settings updated' + (s.demo ? ' · Demo mode' : ''))
      } finally {
        wait(false)
      }
    }
    if ((patch.autoBlock && !s.protection) || (patch.ids && !s.idsInput)) {
      showDevice(true)
      return
    }
    if (patch.autoBlock && !s.demo) {
      confirm({
        title: 'Enable automatic blocking?',
        text:
          'Qualifying matches will restrict new TCP connections to a specific peer and service for ten minutes. Shared services may be affected. Active peers at startup are protected. Additional exclusions include ' +
          (s.protected.join(', ') || 'no additional management addresses') +
          '.',
        button: 'Enable auto-block',
        danger: true,
        action: apply,
      })
    } else if (patch.retention && patch.retention < s.config.retention) {
      confirm({
        title: 'Shorten log retention?',
        text:
          'Records and audit entries older than ' +
          patch.retention +
          ' days will be removed immediately. This cannot be undone.',
        button: 'Change retention',
        danger: true,
        action: apply,
      })
    } else apply().catch((e) => notify(message(e), true))
  }
  let problem: ReactNode = null
  if (error) problem = 'Dashboard disconnected. ' + error
  else if (s.storageError || s.lastRuleError) problem = s.storageError || s.lastRuleError
  else if (s.guardIssue) problem = s.guardIssue
  else if (s.config.downloads && s.watch.state === 'error') problem = s.watch.message
  else if (['error', 'partial'].includes(s.capture.state)) problem = s.capture.message
  else if (s.ids.state === 'error') problem = s.ids.message
  return (
    <AppContext.Provider
      value={{
        overview: o,
        system: s,
        revision,
        page,
        span,
        notify,
        refresh,
        inspect,
        confirm,
        change,
        busy,
        device: () => showDevice(true),
      }}
    >
      <Sidebar close={() => setMenu(false)} mobile={menu} />
      <main>
        <div className="page-wrap">
          <Header open={() => setMenu(true)} onSpan={setSpan} offline={!!error} />
          {problem && (
            <div className="system-warning">
              <ErrorBox>
                {problem}{' '}
                <button className="text-btn" onClick={() => go('help')}>
                  Setup guide
                </button>
              </ErrorBox>
            </div>
          )}
          {s.passive && s.config.capture && ['traffic', 'overview'].includes(page) && (
            <div className="callout system-warning">
              <Monitor size={16} />
              <span>
                {s.capture.message} TCP direction is estimated. Per-connection sizes and hostnames require
                packet capture.
              </span>
            </div>
          )}
          {s.replay && page === 'overview' && (
            <div className="callout system-warning">{s.capture.message}</div>
          )}
          <Screen key={page + JSON.stringify(filters)} initial={filters} />
        </div>
      </main>
      {drawer && <FlowDrawer event={drawer} onClose={() => inspect(undefined)} />}
      {dialog && <ConfirmAction value={dialog} close={() => confirm(undefined)} />}
      {device && <DeviceModal close={() => showDevice(false)} />}
      {toast && (
        <div className={'toast' + (toast.error ? ' failed' : '')} role="status">
          {toast.error ? <CircleAlert size={18} /> : <Check size={18} />}
          {toast.text}
          <IconButton label="Dismiss" onClick={() => post(undefined)}>
            <X size={14} />
          </IconButton>
        </div>
      )}
    </AppContext.Provider>
  )
}

createRoot(document.getElementById('root')!).render(<App />)
