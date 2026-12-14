import { useState } from 'react'
import {
  Activity,
  ArrowRight,
  ChevronRight,
  Database,
  Globe2,
  Laptop,
  Network,
  Radio,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'
import { api, bytes, count, country, dateTime, go, message, time, useApp, useData, type Flow } from './data'
import { Copy, Empty, ErrorBox, Info, Modal, Panel, Spinner } from './ui'

export type Facts = {
  area: string
  adapter?: string
  localMAC?: string
  mac?: string
  vendor?: string
  neighbor?: string
  gateway?: boolean
  names?: string[]
  operator?: string
  asn?: number
  country?: string
  state?: string
  reply?: boolean
  cachedAt?: number
  traffic: {
    first?: number
    last?: number
    sent?: number
    received?: number
    sends?: number
    receives?: number
    retries?: number
    reconnects?: number
    closed?: number
  }
}
type ContextDetails = {
  first: number
  last: number
  previous: number
  sameApp: number
  facts?: Facts
  reports?: { origin: string; severity: string; title: string; when: number; signature: string }[]
}
type LocalDevice = {
  ip: string
  mac?: string
  adapter?: string
  state?: string
  vendor?: string
  gateway?: boolean
  local?: boolean
  privateMAC?: boolean
  inbound: number
  outbound: number
  alerts: number
  denied: number
  first: number
  last: number
  names?: string[]
  programs?: string[]
  changed?: boolean
}
type Inventory = {
  rows: LocalDevice[]
  updated: number
  unavailable: boolean
  dnsProblem: boolean
  truncated: boolean
}
type IPReport = {
  ip: string
  family: string
  area: string
  special?: string
  owner: { name: string; asn: number; country: string }
  firstIP?: string
  lastIP?: string
  registry?: string
  names?: string[]
  asnDate: string
  vendorDate: string
  seen: number
  inbound: number
  denied: number
  alerts: number
  first: number
  last: number
  programs: string[]
  ports: number[]
  listed: boolean
  fresh: boolean
  listDate: number
  mac?: string
  vendor?: string
  locallyAssigned?: boolean
  matches?: LocalDevice[]
}
type Registration = {
  registry: string
  name: string
  handle: string
  start: string
  end: string
  type: string
  country: string
  updated: string
  checked: number
}
type Ports = {
  at: number
  issue?: string
  truncated: boolean
  rows: {
    local: string
    port: number
    protocol: string
    pid: number
    program: string
    path?: string
    reach: string
  }[]
}

const areas: Record<string, string> = {
  lan: 'Same network',
  private: 'Private network',
  internet: 'Internet',
  group: 'Group traffic',
  device: 'This PC',
  special: 'Special address',
}
export const areaName = (v?: string) => (v ? areas[v] || 'Other' : 'Unknown')
const label = (e: Flow) => e.program || (e.pid ? 'Process ' + e.pid : 'An unidentified app')
export const observedName = (e: Flow) =>
  e.domain ||
  e.network?.names?.[0] ||
  e.network?.vendor ||
  e.network?.operator ||
  (e.network ? areaName(e.network.area) : '')
const duration = (n: number) =>
  n < 1000
    ? Math.max(0, n) + ' ms'
    : n < 60000
      ? (n / 1000).toFixed(1) + ' seconds'
      : n < 3600000
        ? Math.floor(n / 60000) + ' min ' + Math.floor((n / 1000) % 60) + ' sec'
        : Math.floor(n / 3600000) + ' hr ' + Math.floor((n / 60000) % 60) + ' min'
const services: Record<string, string> = {
  HTTPS: 'encrypted web traffic, such as browsing or app updates',
  HTTP: 'web traffic',
  QUIC: 'modern web traffic, streaming or app updates',
  TLS: 'a secure web or app service',
  DNS: 'looking up the network address of a name',
  DoT: 'encrypted name lookups',
  mDNS: 'finding printers, speakers or other local devices',
  NTP: 'setting the clock',
  DHCP: 'obtaining network settings',
  RDP: 'remote desktop access',
  SSH: 'remote administration or secure file transfer',
  SMB: 'Windows file or printer sharing',
  SMTP: 'sending email',
  IMAP: 'reading email',
}
function likelyService(e: Flow) {
  const port = e.network?.reply ? e.sport : e.dport || e.port
  if (e.network?.area === 'device')
    return 'The two endpoints are on this computer. Local apps often communicate this way.'
  const hint =
    services[e.protocol] ||
    (
      {
        1900: 'finding devices on the local network',
        5355: 'finding names on the local network',
        137: 'Windows name lookups',
        138: 'Windows network announcements',
        139: 'Windows file sharing',
        389: 'directory lookups',
        636: 'encrypted directory lookups',
        853: 'encrypted name lookups',
        3478: 'voice or video calls',
        5228: 'mobile push notifications',
        993: 'encrypted email',
        995: 'encrypted email',
        21: 'file transfer',
        25: 'sending email',
        500: 'VPN setup',
        4500: 'VPN traffic',
        1194: 'VPN connections',
        51820: 'VPN connections',
      } as Record<number, string>
    )[port]
  if (hint)
    return 'Port ' + port + ' is often used for ' + hint + '. The port alone cannot confirm what was sent.'
  if (e.network?.reply)
    return 'This looks like a reply to an earlier request from the same app. UDP has no connection handshake.'
  return 'The port doesn’t identify a specific service. Check whether this app was expected to use the network.'
}

export function ExplainConnection({ e }: { e: Flow }) {
  const { revision } = useApp()
  const [research, show] = useState(false)
  const { value: v } = useData<ContextDetails>('context?id=' + e.id, revision, e.id > 0 ? 5000 : 0)
  const f = v?.facts || e.network,
    t = f?.traffic
  const denied = e.iface === 'Windows firewall' || e.verdict === 'blocked',
    table = e.iface === 'TCP table'
  const inside = f?.area === 'device',
    inbound = e.direction === 'inbound',
    udp = e.transport === 'UDP'
  const app = label(e),
    peer = e.remote || 'an unknown address'
  const ids = e.iface === 'IDS' || e.iface === 'Imported IDS'
  const action = ids
    ? e.origin +
      ' reported activity from ' +
      (e.src || 'an unknown source') +
      ' to ' +
      (e.dst || 'an unknown destination') +
      '. A signature alone cannot tell whether a connection succeeded.'
    : denied
      ? inbound
        ? 'Windows blocked an incoming attempt from ' + peer + '.'
        : 'Windows blocked an attempt by ' + app + ' to reach ' + peer + '.'
      : inside
        ? app + ' communicated with another endpoint on this PC.'
        : table
          ? app +
            ' had a TCP connection ' +
            (f?.state === 'outbound' || f?.state === 'inbound' ? 'in progress ' : '') +
            'with ' +
            peer +
            '.'
          : f?.reply
            ? app + ' received data from ' + peer + ' after sending to it recently.'
            : inbound
              ? udp
                ? app + ' received a UDP message from ' + peer + '.'
                : app + ' accepted an incoming connection from ' + peer + '.'
              : udp
                ? app + ' sent a UDP message to ' + peer + '.'
                : app + ' opened a connection to ' + peer + '.'
  const closed = ['safe', 'reviewed', 'resolved'].includes(e.review)
  const flagged = !!e.severity && !closed && e.review !== 'grouped'
  const next = closed
    ? (e.review === 'safe' ? 'Marked safe. ' : e.review === 'resolved' ? 'Resolved. ' : 'Reviewed. ') +
      (denied
        ? 'The original denial remains in history. Other Windows policies can still deny traffic.'
        : 'This record is kept for reference and is excluded from open alerts.')
    : denied
      ? 'The attempt was denied. This alone doesn’t establish an attack or show which Windows rule stopped it.'
      : e.list === 'safe'
        ? 'A saved decision marked this activity safe. Review it if the app or destination has changed.'
        : e.list === 'threat'
          ? 'This matches a threat you confirmed. Check Protection for an active rule.'
          : e.match === 'ip'
            ? 'This address matched a threat list. Check the app and the evidence before taking action.'
            : flagged || v?.reports?.length
              ? 'Review the evidence below. An unusual connection can also come from a new app, update or change in routine.'
              : inbound && !f?.reply && !inside
                ? 'If you weren’t expecting incoming traffic, check which app received it and whether you use that service.'
                : 'No warning was recorded for this event. That alone cannot establish that a connection is safe.'
  const transfer = !!(t?.sends || t?.receives)
  return (
    <section className={'plain-report' + (flagged ? ' flagged-report' : '')}>
      <div className="plain-top">
        <span className="eyebrow">What happened</span>
        <span>{areaName(f?.area)}</span>
      </div>
      <strong>{action}</strong>
      {table && <p>Direction is estimated from the Windows connection table.</p>}
      <p>{likelyService(e)}</p>
      <div className="plain-next">
        {flagged ? <ShieldAlert size={16} /> : <Activity size={16} />}
        <span>{next}</span>
      </div>
      {v && (
        <p>
          {v.previous === 0
            ? 'No earlier activity with this address appears in the retained log.'
            : count(v.previous) +
              ' earlier records for this address since ' +
              dateTime(v.first) +
              '.' +
              (v.sameApp
                ? ' The same app location, service and direction appeared ' + count(v.sameApp) + ' times.'
                : '')}
        </p>
      )}
      {f?.names?.length ? (
        <p>
          Possible names from this PC’s cache · <bdi>{f.names.join(', ')}</bdi>. Multiple services can share
          one address.
        </p>
      ) : null}
      {f?.operator && (
        <p>
          Network operator · <bdi>{f.operator}</bdi>
          {f.asn ? ' (AS' + f.asn + ')' : ''}. {f.country ? 'Registered in ' + country(f.country) + '. ' : ''}
          The server may be elsewhere.
        </p>
      )}
      {f?.mac && (
        <p>
          {f.gateway ? 'Gateway' : 'Local hardware address'} · <span className="address">{f.mac}</span>
          {f.vendor ? ' · ' + f.vendor : ''} {f.neighbor ? '(' + f.neighbor.toLowerCase() + ')' : ''}
        </p>
      )}
      {e.remote && (
        <button className="inline-action" onClick={() => show(true)}>
          <Search size={15} /> Investigate {e.remote}
          <ChevronRight size={14} />
        </button>
      )}
      <details>
        <summary>Network details and measured activity</summary>
        <div className="info-group">
          {f?.adapter && <Info label="Network adapter">{f.adapter}</Info>}
          {f?.localMAC && (
            <Info label="This PC’s MAC">
              {f.localMAC}
              <Copy text={f.localMAC} />
            </Info>
          )}
          {f?.mac && (
            <Info label="Other device MAC">
              {f.mac}
              <Copy text={f.mac} />
            </Info>
          )}
          {f?.cachedAt && (f.mac || f.names?.length) ? (
            <Info label="Cache checked">{dateTime(f.cachedAt)}</Info>
          ) : null}
          <Info label="Source of evidence">{e.iface}</Info>
          <Info label="First observed">{dateTime(e.ts)}</Info>
          {f?.state && (
            <Info label="TCP state when seen">
              {f.state === 'inbound' || f.state === 'outbound' ? 'Connecting' : f.state}
            </Info>
          )}
          {t?.last && (
            <Info label={t.closed ? 'Close reported' : 'Latest transfer event'}>
              {dateTime(t.closed || t.last)}
            </Info>
          )}
          {t?.closed && t.closed >= e.ts ? (
            <Info label="Time observed">{duration(t.closed - e.ts)}</Info>
          ) : null}
          {transfer && (
            <Info label="Sent / received">
              {t?.sends ? bytes(t.sent || 0, true) : 'Unmeasured'} /{' '}
              {t?.receives ? bytes(t.received || 0, true) : 'Unmeasured'}
            </Info>
          )}
          {transfer && (
            <Info label="Send / receive events">
              {count(t?.sends || 0)} / {count(t?.receives || 0)}
            </Info>
          )}
          {!!t?.retries && <Info label="Retransmissions">{count(t.retries)}</Info>}
          {!!t?.reconnects && <Info label="Reconnect attempts">{count(t.reconnects)}</Info>}
        </div>
        <p>
          {transfer
            ? 'Sizes come from Windows events observed while monitoring. They can be partial.'
            : 'Windows did not supply transfer sizes for this record.'}{' '}
          NetScope does not read messages, passwords or page contents.
        </p>
      </details>
      {!!v?.reports?.length && (
        <div className="correlated">
          <strong>Related IDS evidence</strong>
          <p>Same addresses, ports and transport within 30 seconds. Timing alone cannot establish a cause.</p>
          {v.reports.map((r, i) => (
            <p key={i}>
              {r.origin} · {time(r.when)} · {r.title} {r.signature}
            </p>
          ))}
        </div>
      )}
      {research && <AddressDialog address={e.remote} close={() => show(false)} />}
    </section>
  )
}

function RegistryLookup({ ip, registry }: { ip: string; registry: string }) {
  const [v, set] = useState<Registration>()
  const [busy, wait] = useState(false)
  const [error, report] = useState('')
  const lookup = async () => {
    wait(true)
    report('')
    try {
      set(await api<Registration>('registry', { ip, confirm: true }))
    } catch (e) {
      report(message(e))
    } finally {
      wait(false)
    }
  }
  if (v)
    return (
      <div className="info-group">
        <Info label="Registry">
          {v.registry} · {dateTime(v.checked)}
        </Info>
        <Info label="Registered network">{v.name || v.handle || 'No name published'}</Info>
        <Info label="Address block">
          {v.start} – {v.end}
        </Info>
        {v.country && <Info label="Registration country">{country(v.country)}</Info>}
        {v.type && <Info label="Registration type">{v.type}</Info>}
        {v.updated && <Info label="Registry updated">{v.updated}</Info>}
      </div>
    )
  return (
    <div className="registry-control">
      <p>
        This optional check sends only <bdi>{ip}</bdi> to {registry}. Like any web request, it also reveals
        your public IP to that registry.
      </p>
      {error && <ErrorBox>{error}</ErrorBox>}
      <button disabled={busy} className="button" onClick={lookup}>
        {busy ? <Spinner /> : <Globe2 size={15} />} Check {registry} online
      </button>
    </div>
  )
}
function Research({ address, done }: { address: string; done?: () => void }) {
  const { revision } = useApp()
  const { value: v, error } = useData<IPReport>('research?q=' + encodeURIComponent(address), revision)
  if (error) return <ErrorBox>{error}</ErrorBox>
  if (!v) return <Empty icon={<Spinner />} title="Checking local data" />
  return (
    <div className="research-results">
      <div className="result-identity">
        <span className="source-glyph">{v.mac ? <Network size={19} /> : <Globe2 size={19} />}</span>
        <div>
          <div className="eyebrow">{v.mac ? 'Hardware address' : v.family + ' · ' + areaName(v.area)}</div>
          <h3>
            {v.ip || v.mac} <Copy text={v.ip || v.mac || address} />
          </h3>
        </div>
      </div>
      {v.mac ? (
        <>
          <p>
            {v.locallyAssigned
              ? 'This is a locally assigned address. It may be randomized, so a vendor cannot be inferred.'
              : v.vendor
                ? 'The hardware prefix is registered to ' + v.vendor + '.'
                : 'No manufacturer match in this snapshot.'}
          </p>
          <p className="muted">
            IEEE hardware prefixes · {v.vendorDate}. A hardware address can change or be reused.
          </p>
        </>
      ) : (
        <>
          {v.special && <p>{v.special}. This address stays local to NetScope for research.</p>}
          {!!v.owner?.asn && (
            <div className="info-group">
              <Info label="Network operator">
                <bdi>{v.owner.name}</bdi>
              </Info>
              <Info label="Network number">AS{v.owner.asn}</Info>
              {v.owner.country && <Info label="Registered country">{country(v.owner.country)}</Info>}
              <Info label="Routing range">
                {v.firstIP} – {v.lastIP}
              </Info>
            </div>
          )}
          {v.area === 'internet' && (
            <p className="muted">
              IPtoASN snapshot · {v.asnDate}. The routing organization may host many customers. An IP address
              can’t identify the person behind it.
            </p>
          )}
          {v.names?.length ? (
            <p>Possible cached names · {v.names.join(', ')}. This does not prove which site was contacted.</p>
          ) : null}
          <div className={'list-check' + (v.listed ? ' attention' : '')}>
            {v.listed ? <ShieldAlert size={18} /> : <Database size={18} />}
            <div>
              <b>
                {v.listed ? 'Exact address found on the threat list' : 'No exact IP match in the local list'}
              </b>
              <p>
                {v.fresh ? 'Current snapshot' : 'Snapshot may be out of date'}
                {v.listDate > 0 ? ' · ' + dateTime(v.listDate) : ''}.{' '}
                {v.listed
                  ? 'Review the app and timing before acting.'
                  : 'An unlisted address can still be unsafe.'}
              </p>
            </div>
          </div>
          {v.seen ? (
            <div className="info-group">
              <Info label="Connections and reports">
                {count(v.seen)} · {count(v.inbound)} incoming
              </Info>
              <Info label="Open denials / alerts this session">
                {count(v.denied)} / {count(v.alerts)}
              </Info>
              <Info label="Earliest retained">{dateTime(v.first)}</Info>
              <Info label="Most recent">{dateTime(v.last)}</Info>
              {v.programs.length > 0 && <Info label="Frequent apps">{v.programs.join(', ')}</Info>}
              {v.ports.length > 0 && <Info label="Service ports">{v.ports.join(', ')}</Info>}
            </div>
          ) : (
            <p>No matching activity in the retained log.</p>
          )}
        </>
      )}
      {v.matches?.map((n, i) => (
        <div className="matched-device" key={i}>
          <strong>
            {n.local
              ? 'This PC'
              : n.gateway
                ? 'Router or gateway'
                : n.names?.[0] || n.vendor || 'Local device'}
          </strong>
          <p>
            {n.ip} · {n.mac || 'MAC unavailable'}
            {n.vendor ? ' · ' + n.vendor : ''} · {n.adapter}
          </p>
          <p>
            {n.last ? 'Last observed ' + dateTime(n.last) : 'Windows cache only'}
            {n.changed ? ' · Address changed' : ''}
          </p>
        </div>
      ))}
      {v.registry && <RegistryLookup ip={v.ip} registry={v.registry} />}
      {(!!v.seen || v.matches?.some((m) => m.last)) && (
        <button
          className="inline-action"
          onClick={() => {
            done?.()
            go('traffic', { ...(v.mac ? { mac: v.mac } : { remote: v.ip }), window: '0', history: '1' })
          }}
        >
          View matching traffic <ArrowRight size={15} />
        </button>
      )}
    </div>
  )
}
export function AddressDialog({ address, close }: { address: string; close: () => void }) {
  return (
    <Modal title="Address details" eyebrow="Local research" onClose={close}>
      <Research address={address} done={close} />
    </Modal>
  )
}

export function AddressSearch() {
  const [text, type] = useState('')
  const [selected, pick] = useState('')
  return (
    <Panel
      title="Investigate an address"
      aside={<Search size={18} className="accent" />}
      className="address-search"
    >
      <div className="insight-body">
        <form
          className="research-form"
          onSubmit={(e) => {
            e.preventDefault()
            pick(text.trim())
          }}
        >
          <input
            aria-label="IP or MAC address"
            placeholder="Enter an IPv4, IPv6 or MAC address"
            value={text}
            onChange={(e) => type(e.target.value)}
            maxLength={64}
            spellCheck={false}
            autoComplete="off"
          />
          <button className="button primary" disabled={!text.trim()}>
            <Search size={15} /> Look up
          </button>
        </form>
        <p className="small muted">
          Checks your retained activity, network ownership, hardware vendors and local threat data. No scans.
        </p>
        {selected && <Research key={selected} address={selected} />}
      </div>
    </Panel>
  )
}

export function Neighbors() {
  const { revision } = useApp()
  const [tab, change] = useState('observed')
  const [filter, type] = useState('')
  const [selected, pick] = useState('')
  const [history, include] = useState(false)
  const { value: v, error } = useData<Inventory>('neighbors?history=' + (history ? 1 : 0), revision, 15000)
  const rows = v?.rows || []
  const visible = rows.filter(
    (n) =>
      (tab === 'all' || (tab === 'observed' ? !!n.last : tab === 'changed' ? n.changed : n.local)) &&
      [n.ip, n.mac, n.vendor, n.adapter, ...(n.names || []), ...(n.programs || [])]
        .join(' ')
        .toLowerCase()
        .includes(filter.trim().toLowerCase()),
  )
  return (
    <Panel
      title="Local network"
      className="network-inventory"
      aside={
        <span className="small muted">
          {v?.updated ? 'Cache checked at ' + time(v.updated) : 'Waiting for Windows'}
        </span>
      }
    >
      <div className="insight-body">
        <p>
          See which addresses exchanged traffic with this computer or were reported in a denied attempt.
          Windows may remember other devices even after they go offline.
        </p>
        <div className="inventory-tools">
          <div className="scope-buttons">
            {[
              ['observed', 'Activity'],
              ['all', 'All known'],
              ['changed', 'Changes'],
              ['local', 'This PC'],
            ].map(([value, label]) => (
              <button key={value} onClick={() => change(value)} aria-pressed={tab === value}>
                {label}
              </button>
            ))}
          </div>
          <input
            aria-label="Search local network"
            placeholder="Device, IP, MAC or app"
            value={filter}
            onChange={(e) => type(e.target.value)}
          />
        </div>
        <label className="include-saved">
          <input type="checkbox" checked={history} onChange={(e) => include(e.target.checked)} /> Include
          saved history
        </label>
        {error && <ErrorBox>{error}</ErrorBox>}
        {v?.unavailable && (
          <p className="muted">The current neighbor cache is unavailable. Only recorded activity is shown.</p>
        )}
        {tab === 'changed' && (
          <p className="muted">
            One IP and adapter appeared with different hardware addresses. Reconnecting, switching networks or
            using address privacy can explain this.
          </p>
        )}
      </div>
      {!v && !error ? (
        <Empty icon={<Spinner />} title="Reading local activity" />
      ) : visible.length === 0 ? (
        <Empty
          icon={<Network />}
          title={tab === 'observed' ? 'No local activity in this view' : 'No matching entries'}
        >
          {tab === 'observed' ? (
            <button className="inline-action" onClick={() => change('all')}>
              Show the Windows cache <ArrowRight size={15} />
            </button>
          ) : (
            'Try another filter.'
          )}
        </Empty>
      ) : (
        <div className="neighbor-list">
          {visible.map((n) => (
            <div className="neighbor-entry" key={[n.ip, n.mac, n.adapter].join('|')}>
              <span className="source-glyph">
                {n.local ? <Laptop size={18} /> : n.gateway ? <Radio size={18} /> : <Network size={17} />}
              </span>
              <div>
                <b>
                  {n.local
                    ? 'This PC'
                    : n.gateway
                      ? 'Network gateway'
                      : n.names?.[0] || n.vendor || 'Device name unknown'}
                </b>
                <button className="neighbor-link" onClick={() => pick(n.ip)}>
                  {n.ip}
                </button>
                <small>
                  {n.adapter} · {n.state || 'Recorded earlier'}
                  {n.changed ? ' · Address changed' : ''}
                </small>
              </div>
              <div>
                <button className="neighbor-link" disabled={!n.mac} onClick={() => pick(n.mac || '')}>
                  {n.mac || 'MAC unavailable'}
                </button>
                <small>{n.privateMAC ? 'Locally assigned' : n.vendor || 'Vendor unknown'}</small>
              </div>
              <div>
                {n.last ? (
                  <>
                    <b>{count(n.inbound + n.outbound)} records</b>
                    <small>
                      {count(n.inbound)} in · {count(n.outbound)} out · {count(n.denied)} open denials
                    </small>
                    <small>{n.programs?.slice(0, 3).join(', ')}</small>
                  </>
                ) : (
                  <small>{n.local ? 'Your adapter' : 'Cache only'}</small>
                )}
              </div>
              <button className="button" onClick={() => pick(n.ip)}>
                Details <ChevronRight size={14} />
              </button>
            </div>
          ))}
        </div>
      )}
      <div className="panel-foot">
        <span>
          {visible.length} {visible.length === 1 ? 'address' : 'addresses'}
          {v?.truncated ? ' · Limited to 2,048 entries' : ''} · Addresses may be shared or randomized.
        </span>
        <button
          className="inline-action"
          onClick={() => go('traffic', { area: 'nearby', window: '0', ...(history ? { history: '1' } : {}) })}
        >
          Local traffic <ArrowRight size={15} />
        </button>
      </div>
      {selected && <AddressDialog key={selected} address={selected} close={() => pick('')} />}
    </Panel>
  )
}

export function OpenPorts() {
  const [open, show] = useState(false)
  const [filter, type] = useState('')
  const [tick, update] = useState(0)
  const { value: v, error } = useData<Ports>(open ? 'endpoints' : null, tick)
  const list =
    v?.rows.filter((r) =>
      [r.port, r.pid, r.program, r.protocol, r.path, r.local, r.reach]
        .join(' ')
        .toLowerCase()
        .includes(filter.trim().toLowerCase()),
    ) || []
  return (
    <>
      <button
        className="inline-action"
        onClick={() => {
          update((x) => x + 1)
          show(true)
        }}
      >
        <Radio size={15} /> Listening ports
      </button>
      {open && (
        <Modal
          title="Listening ports and UDP endpoints"
          eyebrow={v ? 'This PC · ' + time(v.at) : 'This PC'}
          wide
          onClose={() => show(false)}
        >
          <div className="vertical ports-panel">
            <p>
              TCP listeners wait for incoming requests. UDP ports can send or receive messages. A port listed
              here may still be protected by Windows, your router or an app’s own access rules.
            </p>
            <div className="inventory-tools">
              <input
                placeholder="Search app, folder, port or address"
                aria-label="Search listening ports"
                value={filter}
                onChange={(e) => type(e.target.value)}
              />
              <button className="button" onClick={() => update((x) => x + 1)}>
                Refresh
              </button>
            </div>
            {error ? (
              <ErrorBox>{error}</ErrorBox>
            ) : !v ? (
              <Spinner />
            ) : (
              <>
                {v.issue && <ErrorBox>{v.issue}</ErrorBox>}
                <p className="muted">
                  {count(list.length)} endpoints{v.truncated ? ' · Limited to 4,096 entries' : ''}
                </p>
                {list.map((r, i) => (
                  <div className="port-entry" key={i}>
                    <div>
                      <b>{r.program || 'App unidentified'}</b>
                      {r.pid > 0 && <small>PID {r.pid}</small>}
                    </div>
                    <div>
                      <b>
                        {r.protocol} · {r.port}
                      </b>
                      <small>
                        {r.reach} · {r.local}
                      </small>
                    </div>
                    <span className="port-file">
                      {r.path}
                      {r.path && <Copy text={r.path} />}
                    </span>
                  </div>
                ))}
              </>
            )}
          </div>
        </Modal>
      )}
    </>
  )
}
export function HistoryControl() {
  const { system: s, refresh, confirm, notify } = useApp()
  const h = s.desktop.history
  return (
    <div className="history-settings">
      <div className="spread">
        <b>Encrypted history</b>
        <ShieldCheck size={16} />
      </div>
      <p>
        NetScope keeps up to 30 days, 100,000 records or 64 MiB on this PC. App paths, addresses, hardware
        details and IDS evidence can reveal private activity.
      </p>
      <p>
        {h.loading
          ? 'Opening saved records…'
          : count(h.records) +
            ' records saved · ' +
            bytes(h.bytes) +
            (h.saved ? ' · Last saved at ' + time(h.saved) : '')}
      </p>
      {h.issue && <ErrorBox>{h.issue}</ErrorBox>}
      <div className="spread">
        <button className="inline-action" onClick={() => go('traffic', { history: '1', window: '0' })}>
          View history <ArrowRight size={14} />
        </button>
        <button
          className="text-btn"
          disabled={h.loading}
          onClick={() =>
            confirm({
              title: 'Clear connection history?',
              text: 'Remove the live connection log, previous sessions and network counters from this PC. Monitoring continues. Learning, approvals, original IDS files and active rules are kept. This cannot be undone.',
              danger: true,
              button: 'Clear history',
              action: async () => {
                await api('clear-history', { action: 'clear-connection-history', confirm: true })
                refresh()
                notify('Connection history cleared')
              },
            })
          }
        >
          Clear history
        </button>
      </div>
    </div>
  )
}
