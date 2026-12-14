import { useState } from 'react'
import {
  ArrowRight,
  Check,
  ChevronDown,
  ChevronRight,
  Folder,
  Globe2,
  HardDrive,
  Link2,
  Monitor,
  Network,
  Pencil,
  Radio,
  ShieldCheck,
  Unlink,
  UsersRound,
  X,
} from 'lucide-react'
import { api, count, dateTime, go, message, time, useApp, useData } from './data'
import { ErrorBox, IconButton, Modal, Panel, Select, Spinner } from './ui'

type NetworkProfile = { ip: string; name: string; category: string; key: string }
type RemoteApp = {
  id: string
  name: string
  connections: number
  recent: number
  eligible: boolean
  allowed: boolean
  paused: boolean
}
type Device = {
  id: string
  name: string
  label?: string
  group?: string
  role?: 'member' | 'manager'
  address: string
  last: number
  approvedAt?: number
  accepted: boolean
  online: boolean
  pending?: boolean
  confirmed?: boolean
  match?: string
  until?: number
  incoming?: boolean
  status: string
  apps?: RemoteApp[]
  requested?: string[]
}
type Center = {
  id: string
  name: string
  enabled: boolean
  active?: string
  preferred?: string
  trusted?: string
  problem?: string
  networks: NetworkProfile[]
  peers: Device[]
  local?: Device
  folders?: Record<string, string>
  selected?: string[]
  history: { at: number; text: string }[]
}
type Command = {
  action: string
  device?: string
  app?: string
  role?: string
  match?: string
  group?: string
  name?: string
  network?: string
}
type Request = (
  request: Command,
  confirmation?: { title: string; text: string; button: string; danger?: boolean },
) => void
const pretty = (d: Device) => d.label || d.name
const shortID = (s: string) => s.slice(0, 6).toUpperCase()
const explainer: Record<string, string> = {
  'no-monitor': 'Application monitoring is off or unavailable on the sharing PC.',
  'no-protection': 'App activity is visible. Enable Windows protection on the sharing PC to pause apps.',
  'rule-error': 'Windows did not confirm an app restriction. Review permissions on the sharing PC.',
  limited: 'Showing up to 96 apps. Locally approved apps appear first.',
}
function EditDevice({
  name,
  group,
  save,
  close,
}: {
  name: string
  group?: string
  save: (name: string, group: string) => Promise<void>
  close: () => void
}) {
  const [label, rename] = useState(name),
    [section, move] = useState(group || ''),
    [busy, wait] = useState(false),
    [error, report] = useState('')
  return (
    <Modal title={group === undefined ? 'Name this PC' : 'Organize device'} eyebrow="Devices" onClose={close}>
      <form
        className="vertical form-stack"
        onSubmit={async (e) => {
          e.preventDefault()
          wait(true)
          report('')
          try {
            await save(label.trim(), section.trim())
            close()
          } catch (err) {
            report(message(err))
          } finally {
            wait(false)
          }
        }}
      >
        <label>
          Device name
          <input autoFocus required maxLength={64} value={label} onChange={(e) => rename(e.target.value)} />
        </label>
        {group !== undefined ? (
          <label>
            Group
            <input
              value={section}
              maxLength={40}
              onChange={(e) => move(e.target.value)}
              placeholder="Office, reception or family"
            />
          </label>
        ) : null}
        <p className="small muted">
          {group === undefined
            ? 'Only paired computers receive this name. Nearby computers see a short ID.'
            : 'Your names and groups are saved only on this computer.'}
        </p>
        {error && <ErrorBox>{error}</ErrorBox>}
        <button disabled={busy || !label.trim()} className="button primary">
          Save changes
        </button>
      </form>
    </Modal>
  )
}
function PairReview({ d, act, busy }: { d: Device; act: Request; busy: boolean }) {
  const sharing = d.role === 'member'
  const code = d.match || ''
  return (
    <div className="pair-review">
      <div className="spread">
        <strong>{d.incoming ? 'Pairing request' : 'Compare on both PCs'}</strong>
        <span className="small muted">
          {d.name} · {d.address}
        </span>
      </div>
      <div className="pair-comparison">
        <b>
          {code.slice(0, 4)} {code.slice(4)}
        </b>
        <div>
          <strong>{sharing ? 'Share this PC’s app activity' : 'Manage their PC'}</strong>
          <p>
            {sharing
              ? 'They’ll see app names and connection counts. You decide here which apps they may pause.'
              : 'You’ll see their app names and activity. They choose which apps you may pause.'}{' '}
            Only confirm if both screens show the same eight digits and the intended roles.
          </p>
        </div>
      </div>
      <div className="spread">
        <span className="small muted">
          {d.confirmed ? 'Waiting for approval on the other PC…' : 'Confirm by ' + time(d.until || 0)}
        </span>
        <div className="inline">
          <button
            className="button"
            disabled={busy}
            onClick={() => act({ action: 'reject', device: d.id, match: code })}
          >
            <X size={14} />
            Cancel
          </button>
          {!d.confirmed && (
            <button
              className="button primary"
              disabled={busy}
              onClick={() => act({ action: 'accept', device: d.id, match: code })}
            >
              <Check size={15} />
              Codes match
            </button>
          )}
        </div>
      </div>
    </div>
  )
}
function PeerApps({ d, center, act, busy }: { d: Device; center: Center; act: Request; busy: boolean }) {
  const local = d.role === 'member',
    source = local ? center.local : d
  const [q, search] = useState('')
  const apps = (source?.apps || [])
    .filter((a) => a.name.toLowerCase().includes(q.trim().toLowerCase()))
    .sort(
      (a, b) =>
        Number(b.paused) - Number(a.paused) ||
        Number(b.allowed) - Number(a.allowed) ||
        b.connections - a.connections ||
        a.name.localeCompare(b.name),
    )
  return (
    <div className="peer-apps">
      <p>
        {local
          ? 'You share app names and counts with ' +
            pretty(d) +
            '. Grant permission one app at a time. Removing permission releases its managed pause.'
          : 'You can pause new connections for approved apps while these PCs are connected. Allow removes only this managed pause. Other Windows rules still apply.'}
      </p>
      {!d.online && (
        <p className="muted">
          Offline · Keep NetScope open on both PCs on the same trusted network. Both need to be unlocked once
          after opening.
        </p>
      )}
      {!!source?.status && explainer[source.status] && <p className="muted">{explainer[source.status]}</p>}
      {(d.online || local) && (
        <>
          {(source?.apps || []).length > 5 && (
            <input
              type="search"
              value={q}
              onChange={(e) => search(e.target.value)}
              placeholder="Find an app"
              aria-label="Find an app on the shared PC"
            />
          )}
          {apps.length === 0 && (
            <p className="muted">
              {q ? 'No matching apps.' : 'No active or recently seen network apps to show yet.'}
            </p>
          )}
          <div className="peer-scroll">
            {apps.map((a) => {
              const selected = center.selected?.includes(a.id),
                requested = d.requested?.includes(a.id)
              const allow = !!requested || a.paused
              const state = a.paused
                ? 'Paused'
                : requested
                  ? 'Requested'
                  : a.allowed
                    ? 'Approved'
                    : a.eligible
                      ? 'View only'
                      : 'Unavailable'
              return (
                <div key={a.id} className="managed-app">
                  <div>
                    <strong>{a.name}</strong>
                    {local && center.folders?.[a.id] && <small>{center.folders[a.id]}</small>}
                    <small>
                      {count(a.connections)} current TCP · {count(a.recent)} recent records in 5 min
                    </small>
                  </div>
                  <span className={a.paused ? 'paired-warn' : a.allowed ? 'paired-good' : 'muted'}>
                    {state}
                  </span>
                  {local ? (
                    <button
                      className="button"
                      disabled={busy || (!selected && (!a.eligible || !d.online))}
                      onClick={() =>
                        act(
                          { action: selected ? 'revoke' : 'grant', device: d.id, app: a.id },
                          selected
                            ? undefined
                            : {
                                title: 'Allow control of ' + a.name + '?',
                                text:
                                  'Only ' +
                                  pretty(d) +
                                  ' will be able to pause new network connections from this local executable. You can withdraw this permission here at any time.',
                                button: 'Grant permission',
                              },
                        )
                      }
                    >
                      {selected ? 'Revoke' : 'Grant'}
                    </button>
                  ) : (
                    <button
                      className="button"
                      disabled={busy || !d.online || (!allow && !a.allowed)}
                      onClick={() =>
                        act(
                          { action: allow ? 'allow' : 'block', device: d.id, app: a.id },
                          allow
                            ? undefined
                            : {
                                title: 'Pause ' + a.name + '?',
                                text:
                                  'Ask ' +
                                  pretty(d) +
                                  ' to block new network connections for this app while connected. Existing connections may continue. The other PC must confirm enforcement.',
                                button: 'Pause app',
                                danger: true,
                              },
                        )
                      }
                    >
                      {allow ? 'Allow' : 'Pause'}
                    </button>
                  )}
                </div>
              )
            })}
          </div>
        </>
      )}
    </div>
  )
}
function NetworkSettings({ v, act, busy }: { v: Center; act: Request; busy: boolean }) {
  const allowed = v.networks.filter((n) => n.category !== 'Public' || n.key === v.trusted)
  return (
    <div className="discovery-settings">
      <div className="spread">
        <div>
          <strong>Find nearby NetScope PCs</strong>
          <p className="muted">
            Uses a local signal on one physical Ethernet or Wi-Fi network. Only a short device identity and a
            temporary session ID are advertised.
          </p>
        </div>
        <button
          role="switch"
          aria-checked={v.enabled}
          aria-label="Find nearby NetScope PCs"
          disabled={busy}
          className="device-toggle"
          onClick={() =>
            act(
              { action: v.enabled ? 'disable' : 'enable' },
              v.enabled
                ? {
                    title: 'Pause device connections?',
                    text: 'Discovery, app sharing and managed pauses will stop. Your pairings and app permissions stay saved.',
                    button: 'Turn off',
                  }
                : undefined,
            )
          }
        >
          <span />
        </button>
      </div>
      {v.enabled && (
        <>
          {allowed.length > 0 && (
            <Select
              label="Discovery adapter"
              value={v.preferred || ''}
              disabled={busy}
              options={[
                ['', 'Use an available trusted network'],
                ...allowed.map((n) => [n.key, n.name + ' · ' + n.ip]),
                ...(v.preferred && !allowed.some((n) => n.key === v.preferred)
                  ? [[v.preferred, 'Selected adapter unavailable']]
                  : []),
              ]}
              onChange={(network) => act({ action: 'choose-network', network })}
            />
          )}
          {v.networks.map((n) => (
            <div className="adapter-line" key={n.key + n.ip}>
              <Network size={16} />
              <div>
                <strong>
                  {n.name} · {n.ip}
                </strong>
                <small>
                  Windows {n.category}{' '}
                  {n.key === v.active ? '· In use' : n.key === v.trusted ? '· Trusted in NetScope' : ''}
                </small>
              </div>
              {n.category === 'Public' && n.key !== v.trusted && (
                <button
                  className="button"
                  disabled={busy}
                  onClick={() =>
                    act(
                      { action: 'trust-network', network: n.key },
                      {
                        title: 'Trust this network in NetScope?',
                        text: 'Only do this on a home or work network you control. Nearby computers may see this PC’s local address and NetScope ID. Windows still treats the network as Public. No firewall settings will change.',
                        button: 'Trust this network',
                      },
                    )
                  }
                >
                  Trust this network
                </button>
              )}
            </div>
          ))}
          {v.trusted && (
            <button
              className="inline-action"
              disabled={busy}
              onClick={() => act({ action: 'untrust-network' })}
            >
              Remove the Public network exception
            </button>
          )}
          <p className="muted">
            Discovery normally runs only on Private or Domain profiles with local IPv4 addresses. Guest
            isolation, VPNs, restricted mode or firewall rules can prevent pairing. NetScope won’t change
            them.
          </p>
        </>
      )}
    </div>
  )
}

export function DeviceCenter() {
  const { revision, refresh, confirm, notify } = useApp()
  const { value: v, error } = useData<Center>('devices', revision, 2200)
  const [busy, wait] = useState(false),
    [active, expand] = useState(''),
    [edit, rename] = useState(''),
    [query, find] = useState(''),
    [network, settings] = useState(false)
  const send = async (cmd: Command) => {
    wait(true)
    try {
      await api('devices', { ...cmd, confirm: true })
      refresh()
    } finally {
      wait(false)
    }
  }
  const act: Request = (cmd, confirmation) => {
    if (confirmation) {
      confirm({ ...confirmation, action: () => send(cmd) })
      return
    }
    void send(cmd).catch((e) => notify(message(e), true))
  }
  if (error) return <ErrorBox>{error}</ErrorBox>
  if (!v) return <Spinner />
  const adapter = v.networks.find((n) => n.key === v.active)
  const nearby = v.peers.filter((p) => !p.accepted && !p.pending)
  const pending = v.peers.filter((p) => p.pending)
  const paired = v.peers.filter((d) => d.accepted)
  const selected = paired.find((d) => d.id === edit)
  const matches = paired.filter((d) =>
    [d.label, d.name, d.group, d.address, d.id].join(' ').toLowerCase().includes(query.trim().toLowerCase()),
  )
  const noNetwork = !adapter && v.enabled
  const onlyPublic =
    v.networks.length > 0 && v.networks.every((n) => n.category === 'Public' && n.key !== v.trusted)
  return (
    <Panel
      title="NetScope PCs"
      className="device-center"
      aside={
        <button className="inline-action" aria-expanded={network} onClick={() => settings(!network)}>
          <Radio size={15} />
          {v.enabled ? 'Discovery settings' : 'Discovery off'}
          <ChevronDown size={15} />
        </button>
      }
    >
      <div className="device-content">
        <div className="this-device">
          <span className="source-glyph">
            <Monitor size={20} />
          </span>
          <div>
            <div className="inline">
              <strong>{v.name}</strong>
              <IconButton label="Name this PC" onClick={() => rename('self')}>
                <Pencil size={14} />
              </IconButton>
            </div>
            <small>
              This PC · NetScope {shortID(v.id)} {adapter ? ' · ' + adapter.name + ' · ' + adapter.ip : ''}
            </small>
          </div>
          <div className="pc-count">
            <strong>{paired.filter((d) => d.online).length} online</strong>
            <small>{paired.length} paired</small>
          </div>
        </div>
        {v.problem && <ErrorBox>{v.problem}</ErrorBox>}
        {noNetwork && !v.problem && (
          <div className="discovery-info">
            <Globe2 size={18} />
            <div>
              <strong>
                {onlyPublic
                  ? 'Discovery is paused on Public networks'
                  : v.networks.length
                    ? 'Waiting for the selected network'
                    : 'No supported local network detected'}
              </strong>
              <p>
                {onlyPublic
                  ? 'Windows marks this network as Public. If it’s a network you control, you can trust just this network inside NetScope.'
                  : 'Connect both PCs to the same trusted Wi-Fi or Ethernet network. Ordinary network monitoring works independently.'}
              </p>
            </div>
            {!network && (
              <button className="button" onClick={() => settings(true)}>
                Review network
              </button>
            )}
          </div>
        )}
        {network && <NetworkSettings v={v} busy={busy} act={act} />}
        {!v.enabled && !network && (
          <div className="spread">
            <span className="muted">Pairing and app sharing are paused.</span>
            <button className="button" disabled={busy} onClick={() => act({ action: 'enable' })}>
              Turn on discovery
            </button>
          </div>
        )}
        {pending.map((d) => (
          <PairReview key={d.id} d={d} act={act} busy={busy} />
        ))}
        {paired.length > 0 && (
          <>
            <div className="spread">
              <div className="eyebrow">Paired PCs</div>
              {(paired.length > 3 || query) && (
                <input
                  type="search"
                  placeholder="Find a device or group"
                  aria-label="Find a paired device or group"
                  value={query}
                  onChange={(e) => find(e.target.value)}
                />
              )}
            </div>
            {matches.length === 0 && <p className="muted">No matching PCs.</p>}
            <div className="device-groups">
              {matches.map((d, i) => (
                <div key={d.id} className="peer-item">
                  {(i === 0 || d.group !== matches[i - 1]?.group) && (
                    <div className="group-title">
                      <Folder size={15} />
                      {d.group || 'Ungrouped'}
                    </div>
                  )}
                  <div className="paired-summary">
                    <button
                      className="peer-open"
                      onClick={() => expand(active === d.id ? '' : d.id)}
                      aria-expanded={active === d.id}
                    >
                      <span className={'pc-dot' + (d.online ? ' connected' : '')} />
                      <div>
                        <strong>{pretty(d)}</strong>
                        <small>
                          {d.online
                            ? 'Connected · ' + d.address
                            : d.last
                              ? 'Last seen ' + dateTime(d.last)
                              : 'Offline'}{' '}
                          · {shortID(d.id)}
                        </small>
                      </div>
                      <span>
                        {d.role === 'member'
                          ? 'Manages your apps'
                          : d.online
                            ? count(d.apps?.length || 0) + (d.apps?.length === 1 ? ' app' : ' apps')
                            : 'Managed PC'}
                      </span>
                      {active === d.id ? <ChevronDown size={16} /> : <ChevronRight size={16} />}
                    </button>
                    <IconButton label={'Organize ' + pretty(d)} onClick={() => rename(d.id)}>
                      <Pencil size={15} />
                    </IconButton>
                  </div>
                  {active === d.id && (
                    <div className="paired-detail">
                      <PeerApps d={d} center={v} act={act} busy={busy} />
                      <div className="spread muted small">
                        <span>
                          Paired {dateTime(d.approvedAt || 0)} ·{' '}
                          {d.role === 'manager'
                            ? 'You manage this device'
                            : 'This device manages your shared apps'}
                        </span>
                        <button
                          className="inline-action"
                          disabled={busy}
                          onClick={() =>
                            act(
                              { action: 'forget', device: d.id },
                              {
                                title: 'Forget ' + pretty(d) + '?',
                                text: 'Stop local sharing and remove its permissions. Pauses expire on the other PC after a missed heartbeat. To pair again, forget this PC on the other screen and confirm a new code.',
                                button: 'Forget PC',
                                danger: true,
                              },
                            )
                          }
                        >
                          <Unlink size={15} />
                          Forget PC
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              ))}
            </div>
          </>
        )}
        {adapter && (
          <>
            <div className="spread">
              <div className="eyebrow">Nearby · {nearby.length}</div>
              <span className="muted small">Only verified PCs reconnect</span>
            </div>
            {nearby.length === 0 && !pending.length && (
              <div className="nearby-empty">
                <Radio size={18} />
                <span>
                  Looking for other NetScope PCs. Open and unlock NetScope on the other PC, then compare the
                  code on both screens.
                </span>
              </div>
            )}
            {nearby.map((d) => (
              <div key={d.id} className="nearby-pc">
                <HardDrive size={19} />
                <div>
                  <strong>{d.name}</strong>
                  <small>{d.address} · Unverified</small>
                </div>
                <button
                  className="button"
                  disabled={busy || !!v.local}
                  onClick={() => act({ action: 'pair', device: d.id, role: 'member' })}
                >
                  Share my apps
                </button>
                <button
                  className="button"
                  disabled={busy}
                  onClick={() => act({ action: 'pair', device: d.id, role: 'manager' })}
                >
                  <Link2 size={15} />
                  Manage this PC
                </button>
              </div>
            ))}
          </>
        )}
        {v.history.length > 0 && (
          <details className="device-audit">
            <summary>Device activity this session</summary>
            {[...v.history].reverse().map((row, i) => (
              <div key={i}>
                <time>{time(row.at)}</time>
                <span>{row.text}</span>
              </div>
            ))}
          </details>
        )}
      </div>
      <div className="panel-foot">
        <span>
          <ShieldCheck size={15} /> Both PCs must confirm before sharing. Local app permissions limit control.
        </span>
      </div>
      {edit && (edit === 'self' || selected) && (
        <EditDevice
          name={selected ? pretty(selected) : v.name}
          group={selected ? selected.group || '' : undefined}
          close={() => rename('')}
          save={async (name, group) =>
            send(selected ? { action: 'label', name, group, device: selected.id } : { action: 'name', name })
          }
        />
      )}
    </Panel>
  )
}
export function DeviceNotice() {
  const { system: s, page } = useApp()
  const pending = s.desktop.pairRequests || 0
  const shares = s.desktop.deviceMode === 'sharing' || s.desktop.deviceMode === 'both'
  if (page === 'devices' || (!pending && !shares)) return null
  return (
    <button className="device-notice" onClick={() => go('devices')}>
      <UsersRound size={16} />
      {pending ? 'Review a nearby PC pairing request' : 'Paired app sharing enabled · Review permissions'}
      <ArrowRight size={15} />
    </button>
  )
}
