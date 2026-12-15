import { DeviceCenter, DeviceNotice } from './devices'
import { AccessGate, LockButton } from './access'
import { MonitorSmartphone } from 'lucide-react'
import { Neighbors, AddressSearch } from './insights'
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
  AppWindow,
  Inbox,
  LayoutDashboard,
  Menu,
  Monitor,
  RadioTower,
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
import { Summary, TrafficChart, TopPeers } from './visuals'
import { FlowDrawer, Traffic } from './records'
import { EnginePage, IDSPage, SettingsPage, HelpPage } from './pages'
import { LibraryPage } from './library'
import { DecisionPage } from './decisions'
import { ProtectionPage, Issues, ProtectionBar, AppsPage } from './protection'
import './style.css'
import './intel.css'
import './desktop.css'

const nav: [string, [Page, LucideIcon][]][] = [
  [
    'Monitoring',
    [
      ['overview', LayoutDashboard],
      ['traffic', ArrowDownUp],
      ['alerts', ShieldAlert],
      ['apps', AppWindow],
      ['devices', MonitorSmartphone],
    ],
  ],
  [
    'Security',
    [
      ['firewall', BrickWall],
      ['ai', BrainCircuit],
      ['lists', ListChecks],
      ['library', Database],
      ['ids', RadioTower],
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
      {key === 'devices' && !!s.desktop.pairRequests && (
        <span className="nav-counter">{s.desktop.pairRequests}</span>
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
          <LockButton />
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
        {(o.pending > 0 || s.desktop.active.length > 0) && <span />}
      </IconButton>
      {open && (
        <div className="popover">
          {s.desktop.active.length > 0 && (
            <button
              className="notification"
              onClick={() => {
                show(false)
                go('firewall')
              }}
            >
              <ShieldAlert size={18} />
              <div>
                <strong>Automatic blocks</strong>
                <span>{s.desktop.active.length} active · View details or undo</span>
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
          {sensor === 'running' ? 'Live' : stateName[sensor] || 'Offline'}
        </span>
      </div>
      <div className="toolbar">
        <button className="device-button" aria-label="Device and data source" onClick={device}>
          <Monitor size={17} />
          <span className="host">{s.host}</span>
          <span className={'mode-tag' + (s.config.autoBlock ? ' protecting' : '')}>
            {s.desktop.strict ? 'Restricted' : s.config.autoBlock ? 'Protection on' : 'Monitoring'}
          </span>
          <ChevronDown size={14} />
        </button>
        {['overview', 'apps'].includes(page) && (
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
          {s.desktop.health.live
            ? 'Windows is reporting TCP connection and UDP flow events. Adapter counters provide traffic totals.'
            : 'NetScope is checking TCP snapshots. Enable protection for Windows connection events and UDP activity.'}
        </div>
        <div className="info-group">
          <Info label="Operating system">{s.os}</Info>
          <Info label="IP addresses">{s.ips.join(', ') || 'No assigned IP'}</Info>
          <Info label="Interface">{s.iface}</Info>
          <Info label="Monitoring">
            <Badge value={s.capture.state}>{stateName[s.capture.state]}</Badge>
          </Info>
          <Info label="IDS">{s.idsInput || 'Import only'}</Info>
          <Info label="Firewall">{s.firewallName}</Info>
          <Info label="Automatic blocking">{s.config.autoBlock ? s.protection : 'Off'}</Info>
          <Info label="Threat database">
            {s.config.intel ? 'Checking observed activity' : 'Matching paused'}
          </Info>
          <Info label="Windows events">{s.desktop.health.live ? 'Connected' : 'Unavailable'}</Info>
          <Info label="Protected startup peers">{count(s.startupProtected)}</Info>
          <Info label="Open denial reports">{count(s.desktop.denied)} from Windows this session</Info>
        </div>
        <p className="note">
          Connection history is kept for up to 30 days. History, learning, approvals and decisions are
          encrypted for your Windows account.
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
            <TopPeers />
          </div>
          <Traffic compact />
        </div>
      )
    case 'traffic':
      return <Traffic initial={initial} />
    case 'alerts':
      return <Traffic scope="alerts" initial={initial} />
    case 'apps':
      return <AppsPage />
    case 'devices':
      return (
        <div className="vertical">
          <DeviceCenter />
          <AddressSearch />
          <Neighbors />
        </div>
      )
    case 'library':
      return <LibraryPage initial={initial} />
    case 'lists':
      return <DecisionPage initial={initial} />
    case 'ids':
      return <IDSPage />
    case 'firewall':
      return <ProtectionPage focus={initial.focus} />
    case 'ai':
      return <EnginePage />
    case 'settings':
      return <SettingsPage />
    case 'help':
      return <HelpPage />
  }
}
function App() {
  const [{ page, filters }, navigate] = useState(route)
  const [span, setSpan] = useState('300')
  const [revision, setRevision] = useState(0)
  const [menu, setMenu] = useState(false)
  const [drawer, inspect] = useState<Flow>()
  const [device, showDevice] = useState(false)
  const [dialog, confirm] = useState<Confirm>()
  const [busy, wait] = useState(false)
  const [toast, post] = useState<{ text: string; error: boolean }>()
  const refresh = () => setRevision((v) => v + 1)
  const notify = (text: string, error = false) => post({ text, error })
  const { value: o, error } = useData<Overview>('overview?window=' + span, revision, 1700)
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
        notify('Settings updated')
      } finally {
        wait(false)
      }
    }
    if (patch.ids && !s.idsInput) {
      go('ids')
      return
    }
    if (patch.appChecks) {
      confirm({
        title: 'Check network apps automatically?',
        text: 'NetScope will read verified local Windows program files up to 256 MiB as connections are observed. It compares fingerprints and checks unfamiliar programs with the local model. Warnings can include an app name and hash in encrypted history. No file is uploaded, executed or blocked by this check. Checks can use disk and CPU time.',
        button: 'Enable app checks',
        action: apply,
      })
      return
    }
    if (patch.autoBlock !== undefined) {
      const enabling = patch.autoBlock
      const action = async () => {
        wait(true)
        try {
          await api('desktop', { action: enabling ? 'enable' : 'pause', confirm: true })
          refresh()
          notify(enabling ? 'Windows protection enabled' : 'Restrictions and automatic rules released')
        } finally {
          wait(false)
          refresh()
        }
      }
      if (!enabling) {
        action().catch((e) => notify(message(e), true))
        return
      }
      confirm({
        title: 'Enable protection on this PC?',
        text: 'Approve the Windows prompt for network events and ten-minute automatic blocks. Eligible confirmed threats and repeated matches on a current IP list can interrupt new TCP connections. The app will check for updated lists over HTTPS unless you turn updates off in Settings. Approved-only mode stays off.',
        button: 'Continue to Windows',
        action,
      })
      return
    }
    apply().catch((e) => notify(message(e), true))
  }
  let problem: ReactNode = null
  if (error) problem = 'Could not refresh. ' + error
  else if (s.storageError || s.lastRuleError) problem = s.storageError || s.lastRuleError
  else if (s.guardIssue) problem = s.guardIssue
  else if (s.desktop.history.issue) problem = s.desktop.history.issue
  else if (s.desktop.saveIssue) problem = s.desktop.saveIssue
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
          <Issues />
          <DeviceNotice />
          {page === 'overview' && <ProtectionBar />}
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

createRoot(document.getElementById('root')!).render(
  <AccessGate>
    <App />
  </AccessGate>,
)
