import { useState, useEffect, type FormEvent } from 'react'
import {
  AlertCircle,
  CalendarClock,
  Check,
  ChevronRight,
  Clock3,
  Dices,
  Download,
  Gamepad2,
  GlobeLock,
  KeyRound,
  LockKeyhole,
  MessagesSquare,
  Monitor,
  Plus,
  Puzzle,
  Search,
  ShieldCheck,
  ShieldOff,
  Trash2,
  UsersRound,
  Video,
  type LucideIcon,
} from 'lucide-react'
import { ago, api, count, downloadCompanion, message, time, useApp, useData } from './data'
import { Badge, ErrorBox, IconButton, Modal, Panel, Select, Spinner, Toggle } from './ui'

type Category = { id: string; name: string; count: number; source: string }
type Period = { days: number[]; start: string; end: string }
type Policy = {
  webGuard: boolean
  enabled: boolean
  categories: string[]
  allow: string[]
  deny: string[]
  scheduled: boolean
  windows: Period[]
  version: number
}
type Status = {
  webGuard: boolean
  webReady: boolean
  webCurrent: boolean
  webCount: number
  configured: boolean
  enabled: boolean
  active: boolean
  categories: Category[]
  version: number
  lockedUntil: number
  lastSync: number
  applied: number
  problem: boolean
  paired: boolean
}
type Access = { session: string; expiry: number; policy: Policy; blocked: boolean; explanation: string }
type AccessProps = { update: (v: Access) => void }
const days = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday']
const icons: Record<string, LucideIcon> = {
  adult: ShieldOff,
  gambling: Dices,
  social: MessagesSquare,
  games: Gamepad2,
  video: Video,
}
const labels = (v: string) =>
  v
    .split(/\r?\n/)
    .map((i) => i.trim())
    .filter(Boolean)
function toggle<T>(values: T[], v: T) {
  return values.includes(v) ? values.filter((x) => x !== v) : [...values, v]
}
const parent = (v: unknown) => api<Access>('family', v)

function Categories({
  groups,
  policy,
  onChange,
}: {
  groups: Category[]
  policy?: Policy
  onChange?: (v: string[]) => void
}) {
  return (
    <Panel
      title="Website categories"
      aside={
        <span className="family-count">
          {policy
            ? policy.categories.length + ' selected'
            : count(groups.reduce((n, g) => n + g.count, 0)) + ' entries'}
        </span>
      }
    >
      <div className="family-categories">
        {groups.map((g) => {
          const Icon = icons[g.id] || GlobeLock
          return (
            <div key={g.id} className="family-category">
              <span className={'family-icon ' + g.id}>
                <Icon size={18} />
              </span>
              <div>
                <strong>{g.name}</strong>
                <small>{g.source}</small>
              </div>
              <span className="family-total">
                {count(g.count)} <span>sites</span>
              </span>
              {policy && onChange && (
                <Toggle
                  checked={policy.categories.includes(g.id)}
                  label={g.name}
                  onChange={() => onChange(toggle(policy.categories, g.id))}
                />
              )}
            </div>
          )
        })}
      </div>
      <p className="family-info">
        Lists match hostnames and their subdomains. Category coverage varies and some sites can be
        misclassified.
      </p>
    </Panel>
  )
}

export function ParentForm({
  mode,
  access,
  update,
  lockedUntil = 0,
}: { mode: 'sample' | 'setup' | 'pin' | 'unlock'; access?: Access; lockedUntil?: number } & AccessProps) {
  const [code, set] = useState('')
  const [repeat, again] = useState('')
  const [error, fail] = useState('')
  const [pending, wait] = useState(false)
  const { refresh } = useApp()
  const create = mode === 'setup' || mode === 'pin',
    sample = mode === 'sample'
  const locked = lockedUntil > Date.now()
  async function submit(e: FormEvent) {
    e.preventDefault()
    if (create && code !== repeat) {
      fail('Both PIN entries must match.')
      return
    }
    fail('')
    wait(true)
    try {
      const next = await parent(
        sample
          ? { action: 'unlock', pin: '246810' }
          : create
            ? { action: mode, session: access?.session, newPin: code }
            : { action: 'unlock', pin: code },
      )
      set('')
      again('')
      update(next)
      refresh()
    } catch (e) {
      fail(message(e))
      set('')
      again('')
      refresh()
    } finally {
      wait(false)
    }
  }
  const input = (label: string, value: string, write: (v: string) => void) => (
    <label>
      {label}
      <input
        autoComplete={create ? 'new-password' : 'current-password'}
        inputMode="numeric"
        minLength={6}
        maxLength={12}
        required
        pattern="[0-9]{6,12}"
        placeholder="6 to 12 digits"
        type="password"
        value={value}
        onChange={(e) => write(e.currentTarget.value.replace(/\D/g, ''))}
      />
    </label>
  )
  return (
    <form onSubmit={submit} className="form-stack family-pin">
      {sample ? (
        <p className="family-sample">
          Practice with the sample PIN <b>246810</b>. Changes last for this session and do not affect your
          browser. Use sample sites only.
        </p>
      ) : (
        <>
          {input(create ? 'New parent PIN' : 'Parent PIN', code, set)}
          {create && input('Confirm PIN', repeat, again)}
        </>
      )}
      {locked ? (
        <ErrorBox>Too many attempts. Try again at {time(lockedUntil, false)}.</ErrorBox>
      ) : (
        error && <ErrorBox>{error}</ErrorBox>
      )}
      <button className="button primary" disabled={locked || pending}>
        {pending ? <Spinner /> : <KeyRound size={16} />}
        {sample
          ? 'Try sample PIN'
          : create
            ? mode === 'pin'
              ? 'Update PIN'
              : 'Create PIN'
            : 'Unlock controls'}
        <ChevronRight size={15} />
      </button>
    </form>
  )
}

function BrowserSetup({ sample, session, close }: { sample: boolean; session: string; close: () => void }) {
  const [pending, wait] = useState(false)
  const [error, fail] = useState('')
  async function download() {
    wait(true)
    fail('')
    try {
      await downloadCompanion(session)
    } catch (e) {
      fail(message(e))
    } finally {
      wait(false)
    }
  }
  return (
    <Modal
      onClose={close}
      title="Connect a browser"
      eyebrow="NetScope Family"
      footer={
        <>
          <button className="button" onClick={close}>
            Close
          </button>
          {!sample && session && (
            <button className="button primary" onClick={download} disabled={pending}>
              {pending ? <Spinner /> : <Download size={16} />}Download companion
            </button>
          )}
        </>
      }
    >
      <div className="vertical family-guide">
        {!sample && !session && (
          <div className="callout">Unlock the parent panel first to download the companion.</div>
        )}
        {sample && (
          <div className="callout">
            Pairing is available in NetScope Monitor, Home Network or Protection. This sample session cannot
            change browser settings.
          </div>
        )}
        <ol>
          <li>
            <strong>Save your controls</strong>
            <p>
              Use a private local session. Check the Threat site blocking switch, then save. This independent
              option starts on when you pair. Download and unzip NetScope Family into a permanent folder on
              this computer. Keep its pairing key and site rules private.
            </p>
          </li>
          <li>
            <strong>Load the extension</strong>
            <p>
              In the Chrome or Edge profile you want to manage, open Extensions. If local extensions are
              permitted, enable Developer mode, choose Load unpacked and select the folder that contains
              manifest.json.
            </p>
          </li>
          <li>
            <strong>Check the connection</strong>
            <p>
              Open NetScope Family in that browser and refresh. Keep the monitor on the same local port.
              Changes normally sync within one minute. The last saved schedule still works offline. Protection
              mode refreshes the threat lists. Entries over 72 hours old expire.
            </p>
          </li>
        </ol>
        <p className="note">
          Requires a compatible Chromium browser, version 120 or later. Only the paired browser profile is
          covered. A device owner can remove the extension. It receives a read-only policy key and never sends
          browsing history.
        </p>
        {error && <ErrorBox>{error}</ErrorBox>}
      </div>
    </Modal>
  )
}

function Connection({ status: s, sample, open }: { status: Status; sample: boolean; open: () => void }) {
  const current = s.paired && Date.now() - s.lastSync < 150000
  const ready = current && !s.problem && s.applied === s.version
  const title = sample
    ? 'Practice mode'
    : !s.paired
      ? 'Browser not paired'
      : !current
        ? 'Browser offline'
        : s.problem
          ? 'Browser needs attention'
          : !ready
            ? 'Waiting for sync'
            : !s.enabled
              ? 'Restrictions off'
              : s.active
                ? 'Restrictions active'
                : 'Outside scheduled hours'
  return (
    <div className="panel family-browser">
      <span className="family-icon">
        <Puzzle size={20} />
      </span>
      <div>
        <strong>{title}</strong>
        <small>
          {sample
            ? 'Preview rules without affecting a browser.'
            : s.paired
              ? 'Last sync · ' + ago(s.lastSync) + ' · Policy ' + s.applied + ' of ' + s.version
              : 'Connect NetScope Family to apply saved rules.'}
        </small>
      </div>
      <button type="button" className="button" onClick={open}>
        <Monitor size={15} />
        {sample ? 'Setup guide' : 'Browser setup'}
      </button>
    </div>
  )
}

function Schedule({ policy, edit }: { policy: Policy; edit: (v: Partial<Policy>) => void }) {
  const windows = policy.windows
  const update = (idx: number, patch: Partial<Period>) =>
    edit({ windows: windows.map((v, i) => (idx === i ? { ...v, ...patch } : v)) })
  const add = () => [...windows, { days: [1, 2, 3, 4, 5], start: '21:00', end: '07:00' }]
  return (
    <Panel
      title="Restriction schedule"
      aside={
        <Toggle
          label="Use schedule"
          checked={policy.scheduled}
          onChange={(v) => edit({ scheduled: v, windows: windows.length ? windows : add() })}
        />
      }
    >
      <div className="family-body">
        <p className="note">
          {policy.scheduled
            ? 'Use the browser’s local time. Choose the days when each restriction starts.'
            : 'With scheduling off, enabled restrictions apply all day.'}
        </p>
        {policy.scheduled && (
          <>
            {windows.map((w, i) => (
              <div key={i} className="family-period">
                <div className="family-row">
                  <span className="family-period-title">
                    <Clock3 size={14} />
                    Window {i + 1}
                    {w.start > w.end && <span>Overnight</span>}
                  </span>
                  {windows.length > 1 && (
                    <IconButton
                      label={'Remove window ' + (i + 1)}
                      onClick={() => edit({ windows: windows.filter((_, j) => i !== j) })}
                    >
                      <Trash2 size={15} />
                    </IconButton>
                  )}
                </div>
                <div role="group" aria-label={'Weekdays for window ' + (i + 1)} className="family-week">
                  {days.map((d, j) => (
                    <button
                      key={d}
                      aria-label={d}
                      aria-pressed={w.days.includes(j)}
                      onClick={() => update(i, { days: toggle(w.days, j) })}
                    >
                      {d.slice(0, 2)}
                    </button>
                  ))}
                </div>
                <div className="family-times">
                  <label>
                    From
                    <input
                      type="time"
                      value={w.start}
                      onChange={(e) => update(i, { start: e.currentTarget.value })}
                    />
                  </label>
                  <label>
                    Until
                    <input
                      type="time"
                      value={w.end}
                      onChange={(e) => update(i, { end: e.currentTarget.value })}
                    />
                  </label>
                </div>
              </div>
            ))}
            {windows.length < 8 && (
              <button className="inline-action" onClick={() => edit({ windows: add() })}>
                <Plus size={16} /> Add time window
              </button>
            )}
          </>
        )}
      </div>
    </Panel>
  )
}
function Preview({ session, policy }: { session: string; policy: Policy }) {
  const [site, set] = useState('')
  const [day, choose] = useState(String(new Date().getDay()))
  const [at, hour] = useState(time(Date.now(), false))
  const [result, show] = useState<Access>()
  const [pending, wait] = useState(false)
  const [error, fail] = useState('')
  const state = JSON.stringify({ site, day, at, policy })
  useEffect(() => {
    show(undefined)
    fail('')
  }, [state])
  async function check(event: FormEvent) {
    event.preventDefault()
    wait(true)
    fail('')
    show(undefined)
    try {
      show(await parent({ action: 'test', session, site, policy, day: Number(day), at }))
    } catch (e) {
      fail(message(e))
    } finally {
      wait(false)
    }
  }
  return (
    <Panel title="Test a website" aside={<Badge value="idle">Offline check</Badge>}>
      <form className="family-body" onSubmit={check}>
        <p className="note">
          Check your current edits without visiting a site. Security rules are evaluated separately.
        </p>
        <input
          aria-label="Test hostname"
          required
          value={site}
          placeholder="school.example.org"
          autoCapitalize="none"
          spellCheck={false}
          maxLength={253}
          onChange={(e) => set(e.currentTarget.value)}
        />
        <div className="family-times">
          <label>
            Day
            <Select
              label="Test day"
              options={days.map((d, i) => [String(i), d])}
              value={day}
              onChange={choose}
            />
          </label>
          <label>
            Time
            <input type="time" value={at} required onChange={(e) => hour(e.currentTarget.value)} />
          </label>
        </div>
        <button className="button" disabled={pending}>
          {pending ? <Spinner /> : <Search size={15} />}Check family rules
        </button>
        {error && <ErrorBox>{error}</ErrorBox>}
        {result && (
          <div role="status" className={'lookup-result' + (result.blocked ? ' hit' : '')}>
            <strong>
              {result.blocked ? <GlobeLock size={16} /> : <Check size={16} />}
              {result.blocked ? 'Would restrict' : 'Would allow'}
            </strong>
            <p>{result.explanation}</p>
          </div>
        )}
      </form>
    </Panel>
  )
}

function Editor({
  status,
  access,
  sample,
  update,
  lock,
}: { status: Status; access: Access; sample: boolean; lock: () => void } & AccessProps) {
  const { notify, refresh } = useApp()
  const [draft, draftPolicy] = useState(access.policy)
  const [permit, allow] = useState(draft.allow.join('\n'))
  const [restrict, deny] = useState(draft.deny.join('\n'))
  const [pending, wait] = useState(false)
  const [error, fail] = useState('')
  const [modal, show] = useState<'pin' | 'setup'>()
  const [now, tick] = useState(Date.now)
  useEffect(() => {
    const id = setInterval(() => tick(Date.now()), 1000)
    return () => clearInterval(id)
  }, [])
  const left = Math.max(0, Math.ceil((access.expiry - now) / 1000))
  const edit = (v: Partial<Policy>) => {
    draftPolicy((d) => ({ ...d, ...v }))
    fail('')
  }
  const policy = { ...draft, allow: labels(permit), deny: labels(restrict) }
  const dirty = JSON.stringify(policy) !== JSON.stringify(access.policy)
  const discard = () => {
    draftPolicy(access.policy)
    allow(access.policy.allow.join('\n'))
    deny(access.policy.deny.join('\n'))
    fail('')
  }
  async function save() {
    wait(true)
    fail('')
    try {
      const saved = await parent({ action: 'save', session: access.session, policy })
      update(saved)
      draftPolicy(saved.policy)
      allow(saved.policy.allow.join('\n'))
      deny(saved.policy.deny.join('\n'))
      notify(
        sample
          ? 'Sample policy saved'
          : !status.paired
            ? 'Saved locally. Connect a browser to apply.'
            : 'Family policy saved. Waiting for browser sync.',
      )
      refresh()
    } catch (e) {
      fail(message(e))
    } finally {
      wait(false)
    }
  }
  return (
    <div className="vertical family-page">
      <div className="panel family-toolbar">
        <span className="family-icon">
          <UsersRound size={20} />
        </span>
        <div className="family-master">
          <strong>Website restrictions</strong>
          <small>
            {policy.enabled ? (policy.scheduled ? 'Scheduled' : 'All day') : 'Switched off'}
            {dirty ? ' · Unsaved edits' : ''}
          </small>
        </div>
        <Toggle
          label="Website restrictions"
          checked={policy.enabled}
          onChange={(enabled) => edit({ enabled })}
        />
        <div className="family-actions">
          {!sample && (
            <button className="text-btn" onClick={() => show('pin')}>
              Change PIN
            </button>
          )}
          <button className="button" onClick={lock}>
            <LockKeyhole size={15} />
            Lock
            <span className={'family-clock' + (left < 45 ? ' urgent' : '')}>
              {Math.floor(left / 60)}:{String(left % 60).padStart(2, '0')}
            </span>
          </button>
        </div>
      </div>
      <div className="family-grid">
        <div className="vertical">
          <Categories
            groups={status.categories}
            policy={policy}
            onChange={(categories) => edit({ categories })}
          />
          <Panel title="Custom websites">
            <div className="family-body">
              <p className="note">
                Enter one hostname per line, up to 100 per list. Allowed sites take priority over all family
                restrictions, including categories. Threat blocks still apply.
              </p>
              <div className="family-domains">
                <label>
                  Restricted sites
                  <textarea
                    rows={4}
                    spellCheck={false}
                    autoCapitalize="none"
                    value={restrict}
                    placeholder="example.org"
                    onChange={(e) => {
                      deny(e.currentTarget.value)
                      fail('')
                    }}
                  />
                </label>
                <label>
                  Always allowed
                  <textarea
                    rows={4}
                    spellCheck={false}
                    autoCapitalize="none"
                    value={permit}
                    placeholder="study.example.org"
                    onChange={(e) => {
                      allow(e.currentTarget.value)
                      fail('')
                    }}
                  />
                </label>
              </div>
            </div>
          </Panel>
        </div>
        <div className="vertical">
          <Connection sample={sample} status={status} open={() => show('setup')} />
          <div className="panel family-threat">
            <div className="control">
              <div>
                <span>Threat site blocking</span>
                <p>
                  {sample
                    ? 'Preview only · No browser changes'
                    : !policy.webGuard
                      ? 'Off in the paired browser'
                      : !status.paired
                        ? 'Starts when the browser connects'
                        : !status.webCurrent
                          ? 'Personal blacklist only · Refresh the threat lists'
                          : status.webReady && status.webGuard
                            ? 'Active · ' + count(status.webCount) + ' domain records'
                            : 'Waiting for browser sync'}
                </p>
              </div>
              <Toggle
                label="Threat site blocking"
                checked={policy.webGuard}
                onChange={(webGuard) => edit({ webGuard })}
              />
            </div>
            <p className="note">
              Blocks listed phishing and malware sites in this browser, even outside family hours. Use
              Decision lists for site corrections. Family permissions cannot override threat blocks.
            </p>
          </div>
          <Schedule policy={policy} edit={edit} />
          <Preview session={access.session} policy={policy} />
        </div>
      </div>
      <div className={'family-bottom panel' + (dirty ? ' dirty' : '')}>
        {error && <ErrorBox>{error}</ErrorBox>}
        <div className="family-row">
          <span className="family-footnote">
            {dirty ? <AlertCircle size={15} /> : <ShieldCheck size={15} />}
            {dirty
              ? 'Save before the panel locks.'
              : sample
                ? 'Sample policy · No live changes'
                : 'Family rules are separate from malware detection.'}
          </span>
          {dirty && (
            <button className="button" onClick={discard} disabled={pending}>
              Discard
            </button>
          )}
          <button className="button primary" onClick={save} disabled={pending || !dirty}>
            {pending ? <Spinner /> : <Check size={16} />}Save changes
          </button>
        </div>
      </div>
      {modal === 'pin' && (
        <Modal title="Change parent PIN" onClose={() => show(undefined)}>
          <ParentForm
            mode="pin"
            access={access}
            update={(next) => {
              update(next)
              show(undefined)
              notify('Parent PIN changed')
            }}
          />
        </Modal>
      )}
      {modal === 'setup' && (
        <BrowserSetup session={access.session} sample={sample} close={() => show(undefined)} />
      )}
    </div>
  )
}

export function FamilyPage() {
  const { system, revision, notify } = useApp()
  const sample = system.demo || system.replay
  const { value: s, error } = useData<Status>('family', revision, 5000)
  const [access, update] = useState<Access>()
  const [setup, show] = useState(false)
  const session = access?.session,
    expires = access?.expiry
  useEffect(() => {
    if (!session || !expires) return
    const expire = () => {
      update(undefined)
      notify('Parent panel locked')
    }
    const timeout = window.setTimeout(expire, Math.max(0, expires - Date.now()))
    const onVisibility = () => {
      if (Date.now() >= expires) expire()
    }
    document.addEventListener('visibilitychange', onVisibility)
    return () => {
      window.clearTimeout(timeout)
      document.removeEventListener('visibilitychange', onVisibility)
      void parent({ action: 'lock', session }).catch(() => {})
    }
  }, [session, expires])
  if (!s) return error ? <ErrorBox>{error}</ErrorBox> : <Spinner />
  if (access && Date.now() < access.expiry)
    return (
      <Editor status={s} sample={sample} access={access} update={update} lock={() => update(undefined)} />
    )
  return (
    <div className="vertical family-page">
      {error && <ErrorBox>{error}</ErrorBox>}
      <div className="family-grid family-entry">
        <div className="vertical">
          <section className="panel family-unlock">
            <div className="family-mark">
              <UsersRound size={29} />
              <span>
                <LockKeyhole size={13} />
              </span>
            </div>
            <div className="eyebrow">NetScope Family</div>
            <h2>{s.configured ? 'Parent access' : 'Set up a parent PIN'}</h2>
            <p className="note">
              Manage threat blocking, website categories and schedules in a paired browser. The parent panel
              locks after five minutes.
            </p>
            <ParentForm
              mode={sample ? 'sample' : s.configured ? 'unlock' : 'setup'}
              update={update}
              lockedUntil={s.lockedUntil}
            />
          </section>
          <Connection status={s} sample={sample} open={() => show(true)} />
        </div>
        <div className="vertical">
          <Categories groups={s.categories} />
          <div className="panel family-detail">
            <div>
              <ShieldCheck size={19} />
              <div>
                <strong>Threat site blocking</strong>
                <small>
                  {sample
                    ? 'Try the browser controls without changing settings.'
                    : !s.webGuard
                      ? 'Off for the paired browser.'
                      : !s.paired
                        ? 'Starts when you pair a browser. Works outside family hours.'
                        : !s.webCurrent
                          ? 'Only the personal blacklist is available until the threat list refreshes.'
                          : s.webReady
                            ? 'Active · ' + count(s.webCount) + ' domain records.'
                            : 'Waiting for the browser to confirm the site list.'}
                </small>
              </div>
            </div>
            <div>
              <CalendarClock size={19} />
              <div>
                <strong>Weekly schedules</strong>
                <small>Set up to eight time windows, including overnight hours.</small>
              </div>
            </div>
            <div>
              <GlobeLock size={19} />
              <div>
                <strong>Personal exceptions</strong>
                <small>
                  Allow learning sites and restrict specific hostnames without changing malware detection.
                </small>
              </div>
            </div>
          </div>
        </div>
      </div>
      {setup && <BrowserSetup sample={sample} session="" close={() => show(false)} />}
    </div>
  )
}
