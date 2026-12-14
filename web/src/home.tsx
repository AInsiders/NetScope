import { useState, useEffect, type FormEvent, type ReactNode } from 'react'
import {
  ArrowLeft,
  ArrowRight,
  CalendarCheck,
  Check,
  ChevronRight,
  CircleHelp,
  EthernetPort,
  ExternalLink,
  Eye,
  Info as InfoIcon,
  KeyRound,
  Laptop,
  ListChecks,
  LockKeyhole,
  Monitor,
  Pause,
  Play,
  RefreshCw,
  Router,
  Search,
  ShieldCheck,
  Smartphone,
  Speaker,
  Tablet,
  Thermometer,
  Tv,
  Unplug,
  Wifi,
  X,
} from 'lucide-react'
import { api, go, message, time, useApp, useData } from './data'
import { Badge, Copy, Empty, ErrorBox, IconButton, Info, Modal, Select, Spinner, Toggle } from './ui'
import { ParentForm } from './family'

type Device = {
  ip: string
  mac: string
  label: string
  name: string
  kind: string
  connection: string
  source: string
  online: string
  access: string
  known: boolean
  protected: boolean
  essential: boolean
  owned: boolean
  canPause: boolean
  canResume: boolean
}
type Network = {
  network: string
  networks: { key: string; gateway: string; interface: string }[]
  gateway: string
  local: string
  interface: string
  users: Device[]
  driver: string
  watch: boolean
  manager: boolean
  ready: boolean
  updated: number
  problem: string
}
type Session = { session: string; expiry: number }
type Command = (action: string, options?: Record<string, unknown>) => Promise<Network>
type Anchor = { network: Network; sample: boolean }
type Dialog = 'setup' | 'edit' | 'pause' | 'resume' | 'unlock' | 'watch' | 'disconnect'
const names = (d: Device) => d.label || d.name
const statuses: Record<string, string> = {
  online: 'Online',
  offline: 'Offline',
  leased: 'Assigned',
  seen: 'Seen here',
}
const sources: Record<string, string> = {
  online: 'The router reports this device as active.',
  offline: 'The router has a saved record for this device.',
  leased: 'A router address assignment can outlast a connection.',
  seen: 'Your computer remembers this device. It may have disconnected.',
}
const routerTypes = [
  ['unknown', 'I’m not sure'],
  ['isp', 'Provider router or modem'],
  ['eero', 'eero'],
  ['nest', 'Google / Nest Wifi'],
  ['fritz', 'FRITZ!Box'],
  ['asus', 'ASUS'],
  ['netgear', 'NETGEAR / Orbi'],
  ['tplink', 'TP-Link / Deco'],
  ['openwrt', 'OpenWrt'],
  ['unifi', 'UniFi'],
  ['other', 'Another router'],
]
const integration: Record<string, string> = { fritz: 'FRITZ!Box', openwrt: 'OpenWrt', unifi: 'UniFi' }
const instructions: Record<string, [string, string, string]> = {
  unknown: [
    'Find the box that provides Wi-Fi',
    'Look for a brand or internet provider on the label. If a separate Wi-Fi box is plugged into the modem, use the Wi-Fi box.',
    'Try the provider’s official app or the local settings page. Look for Devices, Connected devices or Clients. Match the address shown in NetScope.',
  ],
  isp: [
    'Use your provider’s app',
    'Open the app used to set up your service, such as Xfinity, My Spectrum or Smart Home Manager. Use the account that manages this home.',
    'Choose Wi-Fi or Internet, then Devices or Profiles. Check the device address before using Pause or Resume. A modem alone may have no device controls.',
  ],
  eero: [
    'Open the eero app',
    'On Home, open the device list and select the device you recognize. Check its device details against NetScope.',
    'Use Pause for this device or manage a profile and its schedule. Check which devices are in a profile before changing it.',
  ],
  nest: [
    'Open Google Home',
    'Select the correct home, then Wi-Fi and Devices. Identify the device by its address.',
    'Use Family Wi-Fi to set a pause or a schedule. Changes to a family group affect all its members.',
  ],
  tplink: [
    'Open Deco or Tether',
    'Select your TP-Link network, open Clients, and compare the address with the device details in NetScope.',
    'Look under Parental Controls or Family. Available controls depend on the model and service plan.',
  ],
  netgear: [
    'Open Nighthawk or Orbi',
    'Choose your network and open Device Manager. Compare the router’s hardware address for a device with its entry here.',
    'If offered by your model, use the access switch beside that device. Keep the computer and router you are using connected.',
  ],
  asus: [
    'Open ASUS Router',
    'Choose Devices, then open a device to check its hardware address. You can also use the local Device list.',
    'Use the selected device’s Internet access control. Use Family for schedules if your router supports them.',
  ],
  fritz: [
    'Use FRITZ!Box',
    'Look in Home Network and Network for devices. Internet and Filters lists restrictions. A user with app access can connect via encrypted TR-064.',
    'Compatible versions can report devices and pause one device at a time. An existing filter profile still applies when you resume.',
  ],
  openwrt: [
    'Use OpenWrt',
    'Open the router’s LuCI page. The overview shows active address leases. The optional connection reads them using the encrypted local ubus service.',
    'Use a restricted account with permission to read DHCP leases. Manage internet access in the router’s own interface.',
  ],
  unifi: [
    'Use UniFi Network',
    'In the UniFi console, open Client Devices. A local Network integration key with read access to one site can bring this list into NetScope.',
    'The connection is read-only. Manage client restrictions and groups in UniFi Network.',
  ],
  other: [
    'Open your router’s device list',
    'Find the official app on the router label, or open the local settings page if the router supports it.',
    'Look for Connected devices, Access control or Parental controls. Match the device by its address and only change a device you recognize.',
  ],
}

function DeviceIcon({ device: d }: { device: Device }) {
  const kind = (d.kind + ' ' + d.name).toLowerCase()
  const Icon =
    kind.includes('tablet') || kind.includes('ipad')
      ? Tablet
      : kind.includes('phone')
        ? Smartphone
        : kind.includes('thermostat')
          ? Thermometer
          : kind.includes('tv')
            ? Tv
            : kind.includes('speaker')
              ? Speaker
              : kind.includes('computer') || kind.includes('laptop')
                ? Laptop
                : Monitor
  return (
    <span
      className={
        'lan-icon ' +
        (!d.known ? 'unseen' : d.online === 'offline' ? 'offline' : d.access === 'paused' ? 'hold' : '')
      }
    >
      <Icon size={19} />
    </span>
  )
}
function RouterLink({ network: n, sample }: Anchor) {
  if (sample || !n.gateway) return null
  return (
    <a className="button" target="_blank" rel="noopener noreferrer" href={'https://' + n.gateway + '/'}>
      Open router settings <ExternalLink size={14} />
    </a>
  )
}
function NetworkSteps({ now }: { now: number }) {
  return (
    <div className="lan-steps">
      {['Find router', 'Choose a method', 'Connect'].map((label, i) => (
        <div key={label} className={now === i ? 'current' : now > i ? 'done' : ''}>
          <i>{now > i ? <Check size={13} /> : i + 1}</i>
          {label}
        </div>
      ))}
    </div>
  )
}

function Setup({
  network: n,
  sample,
  send,
  done,
  authorize,
}: { send: Command; done: () => void; authorize: ReactNode } & Anchor) {
  const [step, goTo] = useState(0)
  const [brand, select] = useState('unknown')
  const [user, setUser] = useState('')
  const [secret, password] = useState('')
  const [cert, trust] = useState('')
  const [owned, own] = useState(false)
  const [pending, wait] = useState(false)
  const [error, fail] = useState('')
  const guide = instructions[brand]
  const driver = integration[brand]
  const canPair = n.ready && n.manager && !n.driver && (sample || driver)
  const canPractice = sample && !n.driver
  async function importCert(f?: File) {
    trust('')
    fail('')
    if (!f) return
    if (f.size > 16384) {
      fail('Choose a public router certificate up to 16 KiB.')
      return
    }
    try {
      const b = new Uint8Array(await f.arrayBuffer())
      if (new TextDecoder().decode(b).includes('PRIVATE KEY')) {
        fail('Only the public certificate is needed. Never choose a private key.')
        return
      }
      trust(btoa(String.fromCharCode(...b)))
    } catch {
      fail('Could not read the public certificate.')
    }
  }
  async function connect() {
    wait(true)
    fail('')
    try {
      await send('connect', {
        login: sample ? undefined : { driver, user: user.trim(), secret, certificate: cert },
        confirm: true,
      })
      done()
    } catch (e) {
      fail(message(e))
    } finally {
      password('')
      wait(false)
    }
  }
  const back = () => {
    fail('')
    password('')
    setUser('')
    trust('')
    own(false)
    goTo(step - 1)
  }
  return (
    <Modal
      title="Router setup"
      eyebrow="Home network"
      onClose={() => {
        if (!pending) done()
      }}
      footer={
        <>
          {step > 0 && (
            <button className="button push" onClick={back} disabled={pending}>
              <ArrowLeft size={15} />
              Back
            </button>
          )}
          {step === 0 ? (
            <button className="button primary" onClick={() => goTo(1)}>
              Show me how <ArrowRight size={15} />
            </button>
          ) : step === 1 ? (
            <>
              {canPair ? (
                <button className="button primary" onClick={() => goTo(2)}>
                  {canPractice ? 'Pair sample router' : 'Connect ' + driver}
                  <ChevronRight size={15} />
                </button>
              ) : (
                <button className="button primary" onClick={done}>
                  Done
                </button>
              )}
            </>
          ) : (
            !authorize && (
              <button
                className="button primary"
                disabled={pending || (!sample && (!owned || !secret || (brand !== 'unifi' && !user.trim())))}
                onClick={connect}
              >
                {pending ? <Spinner /> : <ShieldCheck size={16} />}
                {sample ? 'Connect sample' : 'Connect securely'}
              </button>
            )
          )}
        </>
      }
    >
      <div className="vertical lan-guide">
        <NetworkSteps now={step} />
        {step === 0 && (
          <>
            <div className="lan-found">
              <span className="lan-icon">
                <Router size={21} />
              </span>
              <div>
                <strong>
                  {sample ? 'Sample router' : n.gateway ? 'Router found' : 'No router detected'}
                </strong>
                <small>
                  {n.gateway ? n.interface + ' · ' + n.gateway : 'Use your internet provider’s app'}
                </small>
              </div>
              {n.gateway && <Check size={18} />}
            </div>
            <label>
              Which router do you use?
              <Select value={brand} onChange={select} label="Router type" options={routerTypes} />
            </label>
            <p className="note">
              Unsure of the brand? Choose “I’m not sure” for help finding the settings. Your Wi-Fi password
              and router sign-in can be different.
            </p>
            {n.networks.length > 1 && (
              <p className="note">
                Several networks are available. Choose your home connection on the device page before pairing.
              </p>
            )}
          </>
        )}
        {step === 1 && (
          <>
            <div>
              <h3>{guide[0]}</h3>
              <p className="note">{guide[1]}</p>
              <p className="note">{guide[2]}</p>
            </div>
            {sample ? (
              <div className="callout">
                Practice with the sample router. No real sign-in or network change is possible here.
              </div>
            ) : (
              <>
                {n.gateway && (
                  <div className="lan-address">
                    <RouterLink sample={sample} network={n} />
                    <span>
                      {n.gateway}
                      <Copy text={n.gateway} />
                    </span>
                  </div>
                )}
                <p className="note">
                  Only open a trusted home router. If its page is missing or shows a certificate warning, use
                  the official app. Some providers disable local settings.
                </p>
                {!n.manager && (
                  <div className="callout">
                    For direct pairing, stop Monitor and open NetScope Home Network. It works without
                    administrator access.
                  </div>
                )}
                {!n.ready && n.manager && (
                  <div className="callout">
                    NetScope cannot verify the local gateway yet. Refresh the device list on your home network
                    before pairing.
                  </div>
                )}
              </>
            )}
            {n.driver ? (
              <p className="note">
                {n.driver} is already linked. End pairing from the device page to choose a different
                connection.
              </p>
            ) : (
              !driver &&
              !sample && (
                <p className="note">
                  NetScope can connect directly to supported FRITZ!Box, UniFi and OpenWrt routers. Use the
                  Back button if you recognize one of those names.
                </p>
              )
            )}
          </>
        )}
        {step === 2 &&
          (authorize ||
            (sample ? (
              <div className="callout">
                Use simulated device names and access switches. No passwords are needed.
              </div>
            ) : (
              <>
                <div>
                  <h3>
                    {driver} · {n.gateway}
                  </h3>
                  <p className="note">
                    {brand === 'fritz'
                      ? 'Use a dedicated FRITZ!Box account with app access. Each pause still requires confirmation.'
                      : 'Use a read-only account or key. Changes to the router are unavailable through this connection.'}
                  </p>
                </div>
                {brand !== 'unifi' && (
                  <label>
                    Router username
                    <input
                      required
                      value={user}
                      maxLength={128}
                      onChange={(e) => setUser(e.currentTarget.value)}
                      autoComplete="off"
                      autoCapitalize="none"
                      spellCheck={false}
                    />
                  </label>
                )}
                <label>
                  {brand === 'unifi' ? 'Local API key' : 'Router password'}
                  <input
                    type="password"
                    value={secret}
                    onChange={(e) => password(e.currentTarget.value)}
                    autoComplete="off"
                    maxLength={512}
                  />
                </label>
                <details>
                  <summary>Router uses its own certificate</summary>
                  <p className="note">
                    Choose the public certificate exported from your trusted router. NetScope will require an
                    exact match. Never upload a private key.
                  </p>
                  <input
                    aria-label="Public router certificate"
                    type="file"
                    accept=".cer,.crt,.pem,.der"
                    onChange={(e) => void importCert(e.currentTarget.files?.[0])}
                  />
                </details>
                <p className="note">
                  Sign-in details are sent only to NetScope on this computer and used to connect to this
                  gateway over HTTPS. The connection lasts until you end pairing, the session expires, the
                  network changes or NetScope exits.
                </p>
                <label className="lan-checkbox">
                  <input type="checkbox" checked={owned} onChange={(e) => own(e.currentTarget.checked)} />I
                  manage this network and recognize this router.
                </label>
              </>
            )))}
        {error && <ErrorBox>{error}</ErrorBox>}
      </div>
    </Modal>
  )
}

function EditDevice({
  d,
  network: n,
  done,
  send,
  authorized,
  openSetup,
}: {
  d: Device
  done: () => void
  send: Command
  authorized: ReactNode
  network: Network
  openSetup: () => void
}) {
  const [label, name] = useState(d.label)
  const [known, trust] = useState(d.known)
  const [essential, protect] = useState(d.essential)
  const [error, fail] = useState('')
  const [pending, wait] = useState(false)
  const editable = n.manager && n.ready
  async function save(e: FormEvent) {
    e.preventDefault()
    wait(true)
    fail('')
    try {
      await send('save', { mac: d.mac, ip: d.ip, label: label.trim(), known, essential })
      done()
    } catch (e) {
      fail(message(e))
    } finally {
      wait(false)
    }
  }
  return (
    <Modal
      title={names(d)}
      eyebrow="Device details"
      onClose={() => {
        if (!pending) done()
      }}
      footer={
        <>
          <button className="button" onClick={done} disabled={pending}>
            Close
          </button>
          {editable && !authorized && (
            <button type="submit" form="save-device" className="button primary" disabled={pending}>
              {pending ? <Spinner /> : <Check size={15} />}Save device
            </button>
          )}
        </>
      }
    >
      <div className="vertical lan-guide">
        <div className="info-group">
          <Info label="Source">
            {d.source} · {statuses[d.online]}
          </Info>
          <Info label="Local address">
            {d.ip}
            <Copy text={d.ip} />
          </Info>
          <Info label="Hardware address">
            {d.mac}
            <Copy text={d.mac} />
          </Info>
          <Info label="Internet access">
            {d.access === 'paused'
              ? d.owned
                ? 'Paused by NetScope'
                : 'Paused on router'
              : d.access === 'profile'
                ? 'Router profile restriction'
                : d.access === 'allowed'
                  ? 'Allowed by router'
                  : 'Check router settings'}
          </Info>
        </div>
        <p className="note">
          {sources[d.online]}{' '}
          {d.protected
            ? 'This device is protected from changes.'
            : 'A private hardware address can change, so check the address before marking it known.'}
        </p>
        {editable ? (
          authorized || (
            <form id="save-device" className="form-stack lan-form" onSubmit={save}>
              <label>
                Device name
                <input
                  value={label}
                  onChange={(e) => name(e.currentTarget.value)}
                  placeholder={d.name}
                  maxLength={48}
                  autoComplete="off"
                />
              </label>
              <div className="control">
                <div>
                  <span>Known device</span>
                  <p>Remove it from device review. Threat detection stays on.</p>
                </div>
                <Toggle
                  label="Known device"
                  checked={known || essential}
                  disabled={essential}
                  onChange={trust}
                />
              </div>
              <div className="control">
                <div>
                  <span>Keep connected</span>
                  <p>
                    {d.owned
                      ? 'Resume internet access first.'
                      : 'Protect this device from internet pauses in NetScope.'}
                  </p>
                </div>
                <Toggle
                  label="Keep connected"
                  checked={essential || d.protected}
                  disabled={d.owned || d.protected}
                  onChange={(v) => {
                    protect(v)
                    if (v) trust(true)
                  }}
                />
              </div>
              {error && <ErrorBox>{error}</ErrorBox>}
            </form>
          )
        ) : (
          <p className="note">
            Open NetScope Home Network to save names and manage access on a supported network.
          </p>
        )}
        <div className="lan-links">
          <button className="inline-action" onClick={() => go('traffic', { remote: d.ip, window: '0' })}>
            Traffic with this PC
            <ArrowRight size={14} />
          </button>
          <button className="inline-action" onClick={openSetup}>
            Router guide
            <CircleHelp size={15} />
          </button>
        </div>
      </div>
    </Modal>
  )
}

function AccessDialog({
  operation,
  network: n,
  sample,
  d,
  send,
  done,
  authorize,
}: {
  operation: 'pause' | 'resume' | 'disconnect' | 'watch'
  d?: Device
  done: () => void
  send: Command
  authorize: ReactNode
} & Anchor) {
  const [pending, wait] = useState(false)
  const [error, fail] = useState('')
  const end = operation === 'disconnect',
    watch = operation === 'watch',
    pause = operation === 'pause'
  const label = end
    ? 'End pairing'
    : watch
      ? n.watch
        ? 'Pause device watch'
        : 'Enable device watch'
      : pause
        ? 'Pause internet'
        : 'Resume internet'
  const details = end
    ? 'NetScope will forget the active router session. Your Wi-Fi, saved device labels and existing router restrictions will stay as they are.'
    : watch
      ? 'Device watch checks for unfamiliar devices in the background while NetScope is running. You can still refresh the page manually.'
      : pause
        ? 'The router will stop internet access for this device until you resume it. The pause can remain after NetScope exits. Only continue if you have identified this device and it is safe to take offline.'
        : 'NetScope will ask the router to release this pause. Any separate router or family settings still apply.'
  async function apply() {
    wait(true)
    fail('')
    try {
      const result = await send(operation, { confirm: true, mac: d?.mac, ip: d?.ip, watch: !n.watch })
      if (d) {
        const current = result.users.find((x) => x.mac === d.mac)
        if (!current || current.access !== (pause ? 'paused' : 'allowed')) {
          fail(
            'Request sent. The router has not confirmed the expected access yet. Close this dialog and refresh before trying again.',
          )
          return
        }
      }
      done()
    } catch (e) {
      fail(message(e))
    } finally {
      wait(false)
    }
  }
  return (
    <Modal
      title={label + '?'}
      eyebrow={sample ? 'Simulated network' : 'Home network'}
      onClose={() => {
        if (!pending) done()
      }}
      footer={
        <>
          <button className="button" onClick={done} disabled={pending}>
            {error ? 'Close' : 'Cancel'}
          </button>
          {!authorize && !error && (
            <button className={'button ' + (pause ? 'danger' : 'primary')} disabled={pending} onClick={apply}>
              {pending ? <Spinner /> : pause ? <Pause size={15} /> : <Check size={16} />}
              {label}
            </button>
          )}
        </>
      }
    >
      <div className="vertical lan-guide">
        {d && (
          <div className="lan-found">
            <DeviceIcon device={d} />
            <div>
              <strong>{names(d)}</strong>
              <small>
                {d.ip} · {d.mac}
              </small>
            </div>
          </div>
        )}
        <p className="explanation">{details}</p>
        {sample && <div className="callout">Simulation only. No change to your real network.</div>}
        {authorize}
        {error && <ErrorBox>{error}</ErrorBox>}
      </div>
    </Modal>
  )
}

function DeviceList({
  network: n,
  open,
  pending,
  refresh,
}: {
  network: Network
  open: (mode: Dialog, d?: Device) => void
  pending: boolean
  refresh: () => void
}) {
  const [filter, choose] = useState('all')
  const [query, set] = useState('')
  const [max, limit] = useState(30)
  const tabs = [
    ['all', 'All devices'],
    ['new', 'Needs review'],
    ['paused', 'Paused'],
  ]
  const matches = (d: Device, tab: string) =>
    tab === 'all' || (tab === 'new' ? !d.known && d.online !== 'offline' : d.access === 'paused')
  const rows = n.users.filter(
    (d) =>
      matches(d, filter) &&
      [d.label, d.name, d.ip, d.mac, d.kind, d.connection]
        .join(' ')
        .toLowerCase()
        .includes(query.trim().toLowerCase()),
  )
  return (
    <section className="panel lan-devices">
      <div className="lan-filter">
        <div className="choice-tabs">
          {tabs.map(([k, title]) => (
            <button
              key={k}
              aria-pressed={k === filter}
              onClick={() => {
                choose(k)
                limit(30)
              }}
            >
              {title}
              <span>{n.users.filter((d) => matches(d, k)).length}</span>
            </button>
          ))}
        </div>
        <div className="lan-search">
          <label className="search">
            <Search size={16} />
            <input
              aria-label="Find device"
              value={query}
              placeholder="Name or address"
              onChange={(e) => {
                set(e.currentTarget.value)
                limit(30)
              }}
            />
            {query && (
              <IconButton label="Clear device search" onClick={() => set('')}>
                <X size={15} />
              </IconButton>
            )}
          </label>
          <IconButton label="Refresh devices" disabled={pending} onClick={refresh}>
            {pending ? <Spinner /> : <RefreshCw size={16} />}
          </IconButton>
        </div>
      </div>
      {rows.length ? (
        <div className="lan-table">
          <div className="lan-head lan-line">
            <span>Device</span>
            <span>Local address</span>
            <span>Connection</span>
            <span>Internet</span>
            <span>Actions</span>
          </div>
          {rows.slice(0, max).map((d) => {
            const paused = d.access === 'paused'
            return (
              <div className="lan-line lan-device" key={d.mac}>
                <button className="lan-name" onClick={() => open('edit', d)} title={'View ' + names(d)}>
                  <DeviceIcon device={d} />
                  <div>
                    <strong>{names(d)}</strong>
                    <small className={!d.known ? 'lan-unknown' : ''}>
                      {!d.known ? (
                        'Needs review'
                      ) : d.protected || d.essential ? (
                        <>
                          <ShieldCheck size={13} /> Protected
                        </>
                      ) : (
                        'Known device'
                      )}
                    </small>
                  </div>
                </button>
                <div className="lan-ip">
                  <strong>{d.ip}</strong>
                  <small>{d.mac}</small>
                </div>
                <div className="lan-connection" title={sources[d.online]}>
                  <span>
                    {d.connection === 'Wi-Fi' ? (
                      <Wifi size={14} />
                    ) : d.connection === 'Ethernet' ? (
                      <EthernetPort size={14} />
                    ) : (
                      <Eye size={14} />
                    )}
                    {d.connection || d.source}
                  </span>
                  <small>{statuses[d.online]}</small>
                </div>
                <div className="lan-status">
                  <Badge
                    value={
                      paused
                        ? 'waiting'
                        : d.access === 'allowed' && d.online === 'online'
                          ? 'running'
                          : 'idle'
                    }
                  >
                    {paused
                      ? 'Paused'
                      : d.access === 'profile'
                        ? 'Restricted'
                        : d.online === 'offline'
                          ? 'Offline'
                          : d.access === 'allowed'
                            ? 'Allowed'
                            : 'Unknown'}
                  </Badge>
                </div>
                <div className="lan-buttons">
                  {d.canPause || d.canResume ? (
                    <button
                      className={'button ' + (paused ? 'active' : '')}
                      onClick={() => open(paused ? 'resume' : 'pause', d)}
                      disabled={pending}
                    >
                      {paused ? <Play size={13} /> : <Pause size={13} />}
                      {paused ? 'Resume' : 'Pause'}
                    </button>
                  ) : (
                    <button className="text-btn" onClick={() => open('edit', d)}>
                      Details
                    </button>
                  )}
                  <IconButton label={'Manage ' + names(d)} onClick={() => open('edit', d)}>
                    <ChevronRight size={16} />
                  </IconButton>
                </div>
              </div>
            )
          })}
          {max < rows.length && (
            <button className="inline-action lan-more" onClick={() => limit(max + 30)}>
              Show more devices
            </button>
          )}
        </div>
      ) : (
        <Empty
          title={
            query
              ? 'No matching devices'
              : filter === 'paused'
                ? 'No paused devices'
                : filter === 'new'
                  ? 'No devices need review'
                  : 'No additional devices seen'
          }
          icon={<ListChecks />}
        >
          {query
            ? 'Try another name, IP or hardware address.'
            : filter === 'all'
              ? 'Pair a supported router for more complete device information.'
              : ''}
        </Empty>
      )}
      <div className="lan-foot">
        <span>
          Updated {time(n.updated)} · {n.driver || 'Local records'}
        </span>
        <span>Excludes this computer and its router</span>
      </div>
    </section>
  )
}

export function HomePage() {
  const { system: s, revision, refresh, notify } = useApp()
  const [latest, update] = useState<Network>()
  const [pass, unlock] = useState<Session>()
  const [dialog, modal] = useState<{ mode: Dialog; device?: Device; network: string }>()
  const [pending, wait] = useState(false)
  const { value: network, error } = useData<Network>('home', revision, 10000)
  const { value: parent } = useData<{ configured: boolean; lockedUntil: number }>('family', revision, 10000)
  const n = latest && latest.updated >= (network?.updated || 0) ? latest : network
  const sample = s.demo
  useEffect(() => {
    if (!pass) return
    const id = window.setTimeout(
      () => {
        unlock(undefined)
        modal(undefined)
        notify('Network controls locked')
      },
      Math.max(0, pass.expiry - Date.now()),
    )
    return () => {
      window.clearTimeout(id)
      void api('family', { action: 'lock', session: pass.session }).catch(() => {})
    }
  }, [pass])
  useEffect(() => {
    if (dialog && dialog.network !== n?.network) modal(undefined)
  }, [n?.network, dialog])
  if (!n) return error ? <ErrorBox>{error}</ErrorBox> : <Spinner />
  const send: Command = async (action, options = {}) => {
    wait(true)
    try {
      const result = await api<Network>('home', {
        action,
        session: pass?.session,
        network: n.network,
        ...options,
      })
      update(result)
      refresh()
      if (action === 'save') notify('Device updated')
      if (action === 'connect') notify(sample ? 'Sample router paired' : 'Router connected')
      if (action === 'disconnect') notify('Pairing ended. Network settings are unchanged.')
      if (action === 'refresh') notify('Device list refreshed')
      return result
    } catch (err) {
      if (message(err).includes('parent PIN')) unlock(undefined)
      throw err
    } finally {
      wait(false)
    }
  }
  const run = (action: string, options?: Record<string, unknown>) =>
    void send(action, options).catch((e) => notify(message(e), true))
  const open = (mode: Dialog, device?: Device) => modal({ mode, device, network: n.network })
  const close = () => modal(undefined)
  const mode = dialog?.mode
  const lock = s.newDevices
  const needsPin = !sample && n.manager && (!pass || Date.now() >= pass.expiry)
  const authorize = needsPin ? (
    <div className="lan-auth">
      {parent ? (
        <>
          <strong>
            <KeyRound size={15} />
            {parent.configured ? 'Unlock with your parent PIN' : 'Create a parent PIN'}
          </strong>
          <p className="note">
            {parent.configured
              ? 'Authorizes this panel for five minutes.'
              : 'This protects router changes and parental controls on this computer. Use a separate PIN from your router password.'}
          </p>
          <ParentForm
            mode={parent.configured ? 'unlock' : 'setup'}
            lockedUntil={parent.lockedUntil}
            update={(v) => {
              unlock({ session: v.session, expiry: v.expiry })
              if (mode === 'unlock') close()
            }}
          />
        </>
      ) : (
        <Spinner />
      )}
    </div>
  ) : null
  if (s.replay)
    return (
      <section className="panel">
        <Empty icon={<Router />} title="Router access is off during replay">
          Open NetScope Home Network on your computer, or use the demo to practice with simulated devices.
        </Empty>
      </section>
    )
  return (
    <div className="vertical home-page">
      {error && <ErrorBox>{error}</ErrorBox>}
      {n.problem && <ErrorBox>{n.problem}</ErrorBox>}
      <div className="lan-cards">
        <section className="panel lan-summary">
          <div className="lan-title">
            <div className="lan-gateway">
              <Router size={26} />
            </div>
            <div>
              <strong>
                {sample ? 'Sample home network' : n.driver || n.interface || 'Connect to your network'}
              </strong>
              <small>
                {n.driver
                  ? sample
                    ? 'FRITZ!Box · Simulated connection'
                    : 'Router paired · ' + n.interface
                  : n.gateway
                    ? 'Using records from this computer'
                    : 'Waiting for a route'}
              </small>
            </div>
            <button className="button primary" onClick={() => open('setup')}>
              <CircleHelp size={16} />
              Router setup
            </button>
          </div>
          {n.networks.length > 1 && (
            <Select
              label="Home connection"
              options={n.networks.map((x) => [x.key, x.interface + ' · ' + x.gateway])}
              value={n.network}
              disabled={pending || !!n.driver}
              onChange={(network) => run('select', { network })}
            />
          )}
          <div className="lan-protected">
            <span>
              <Router size={16} />
              Router <strong>{n.gateway || 'Unknown'}</strong>
            </span>
            <span>
              <Monitor size={16} />
              This PC <strong>{n.local || 'Unknown'}</strong>
            </span>
            <span>
              <ShieldCheck size={15} /> Protected
            </span>
          </div>
        </section>
        <section className="panel lan-watch">
          <div className="lan-title">
            <span className="lan-icon">
              <Eye size={19} />
            </span>
            <h2>Device watch</h2>
            <Toggle
              label="Device watch"
              checked={n.watch}
              disabled={!n.ready || !n.manager || pending}
              onChange={() => open('watch')}
            />
          </div>
          <p className="note">
            {!n.manager
              ? 'Open NetScope Home Network to watch for new devices.'
              : n.watch
                ? 'Checks every 30 seconds and flags unfamiliar devices. Only you can pause a device.'
                : 'Background checks are paused. Refresh the list to see changes.'}
          </p>
        </section>
      </div>
      <div className="lan-options">
        <div className="lan-hint">
          {lock > 0 ? (
            <>
              <span>
                <ListChecks size={16} />
              </span>
              <strong>{lock === 1 ? '1 device needs review' : lock + ' devices need review'}</strong>
            </>
          ) : (
            <>
              <CalendarCheck size={16} />
              <strong>{n.watch ? 'No pending devices' : 'Device list'}</strong>
            </>
          )}
        </div>
        <div className="lan-links">
          {n.manager && !sample && n.ready && (
            <button
              className="inline-action"
              onClick={() => {
                if (needsPin) open('unlock')
                else unlock(undefined)
              }}
            >
              {needsPin ? <KeyRound size={14} /> : <LockKeyhole size={14} />}
              {needsPin ? 'Unlock controls' : 'Lock controls'}
            </button>
          )}
          <RouterLink sample={sample} network={n} />
          {n.driver && (
            <button className="text-btn" onClick={() => open('disconnect')}>
              <Unplug size={14} />
              End pairing
            </button>
          )}
        </div>
      </div>
      <DeviceList network={n} open={open} pending={pending} refresh={() => run('refresh')} />
      <div className="lan-explain">
        <InfoIcon size={15} />
        <p>
          {sample
            ? 'Try a pause or rename a sample device. No real router is connected.'
            : n.driver === 'FRITZ!Box'
              ? 'Pause is available only for eligible clients. Use your router’s app to manage existing access profiles.'
              : n.driver === 'OpenWrt'
                ? 'Assigned addresses come from the router’s DHCP leases. A lease does not confirm a current connection.'
                : n.driver === 'UniFi'
                  ? 'UniFi provides a read-only list of connected clients. Manage access in UniFi Network.'
                  : '“Seen here” means a device was in this computer’s local records. Use Router setup to see more devices.'}{' '}
          Traffic logs show what this computer can observe.
        </p>
      </div>
      {mode === 'setup' && (
        <Setup network={n} sample={sample} send={send} authorize={authorize} done={close} />
      )}
      {mode === 'unlock' && authorize && (
        <Modal title="Network controls" onClose={close}>
          {authorize}
        </Modal>
      )}
      {mode === 'edit' && dialog?.device && (
        <EditDevice
          d={dialog.device}
          network={n}
          send={send}
          authorized={authorize}
          done={close}
          openSetup={() => open('setup')}
        />
      )}
      {(mode === 'pause' || mode === 'resume' || mode === 'watch' || mode === 'disconnect') && (
        <AccessDialog
          operation={mode}
          network={n}
          sample={sample}
          authorize={authorize}
          d={dialog?.device}
          send={send}
          done={close}
        />
      )}
    </div>
  )
}
