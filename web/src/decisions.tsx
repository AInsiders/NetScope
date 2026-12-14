import { useState } from 'react'
import {
  ArrowLeftRight,
  ArrowRight,
  Ban,
  BrainCircuit,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Fingerprint,
  FlaskConical,
  Globe2,
  ListChecks,
  Monitor,
  Network,
  Plus,
  Search,
  ShieldCheck,
  Trash2,
} from 'lucide-react'
import {
  api,
  count,
  dateTime,
  go,
  message,
  useApp,
  useData,
  type Flow,
  type Params,
  type Report,
} from './data'
import { Badge, Empty, ErrorBox, IconButton, Modal, Spinner, Toggle } from './ui'
import { InfoCard } from './visuals'

type Entry = {
  key: string
  ts: number
  reason: string
  peer: string
  eventId: number
  choice: 'threat' | 'safe'
  trained: boolean
}
const tabs = [
  ['', 'All entries'],
  ['threat', 'Blacklist'],
  ['safe', 'Whitelist'],
] as const
const listName = (choice: string) => (choice === 'threat' ? 'Blacklist' : 'Whitelist')

function AddEntry({ close, mode }: { close: () => void; mode: string }) {
  const { system: s, notify, refresh } = useApp()
  const [choice, choose] = useState(mode || 'threat')
  const [target, type] = useState('')
  const [reason, why] = useState('')
  const [loading, wait] = useState(false)
  const [error, fail] = useState('')
  const save = async () => {
    wait(true)
    fail('')
    try {
      await api('list', { target, choice, reason })
      refresh()
      notify('Added to ' + listName(choice))
      close()
    } catch (e) {
      fail(message(e))
    } finally {
      wait(false)
    }
  }
  return (
    <Modal
      onClose={close}
      title="Add an entry"
      eyebrow="Decision lists"
      footer={
        <>
          <button className="button push" onClick={close}>
            Cancel
          </button>
          <button
            className={'button ' + (choice === 'threat' ? 'destructive' : 'primary')}
            disabled={loading || !target.trim()}
            onClick={save}
          >
            {loading ? <Spinner /> : <Plus size={16} />}Add to {listName(choice).toLowerCase()}
          </button>
        </>
      }
    >
      <div className="form-stack">
        <div className="review-options">
          <button
            className={'button ' + (choice === 'threat' ? 'destructive' : '')}
            aria-pressed={choice === 'threat'}
            onClick={() => choose('threat')}
          >
            <Ban size={15} />
            Blacklist
          </button>
          <button
            className={'button ' + (choice === 'safe' ? 'safe-review' : '')}
            aria-pressed={choice === 'safe'}
            onClick={() => choose('safe')}
          >
            <ShieldCheck size={15} />
            Whitelist
          </button>
        </div>
        <label>
          IP address, domain or SHA-256
          <input
            value={target}
            onChange={(e) => type(e.target.value)}
            autoComplete="off"
            spellCheck={false}
            placeholder="service.example.invalid"
            maxLength={253}
          />
        </label>
        <label>
          Reason (optional)
          <input
            value={reason}
            onChange={(e) => why(e.target.value)}
            maxLength={240}
            placeholder="Why does this entry belong here?"
          />
        </label>
        <div className="callout">
          <ListChecks size={17} />
          <span>
            {choice === 'safe'
              ? 'A matching decision prevents automatic blocks. Manual firewall rules stay in place.'
              : 'Future matches are flagged. Eligible new TCP connections can be blocked temporarily when auto-block is on. Local files are never deleted.'}{' '}
            Browser threat blocking also uses domain entries and covers subdomains. Family restrictions stay
            separate. Adding a manual entry does not train the model.
          </span>
        </div>
        {s.demo && (
          <p className="small muted">Demo session · Use sample data only. No system changes are made.</p>
        )}
        {error && <ErrorBox>{error}</ErrorBox>}
      </div>
    </Modal>
  )
}

export function ProtectionDrill() {
  const { system: s, refresh, inspect, notify } = useApp()
  const [events, set] = useState<Flow[]>()
  const [waiting, wait] = useState(false)
  if (!s.demo) return null
  const run = async () => {
    wait(true)
    try {
      const detected = await api<Flow[]>('drill', {})
      set(detected)
      refresh()
    } catch (e) {
      notify(message(e), true)
    } finally {
      wait(false)
    }
  }
  return (
    <section className="panel drill">
      <div className="drill-icon">
        <FlaskConical size={19} />
      </div>
      <div className="drill-copy">
        <h3>{events ? 'Simulation recorded' : 'Try a protection drill'}</h3>
        <p>
          {events
            ? events[0].list === 'safe'
              ? 'Your whitelist excluded this connection from automatic blocking.'
              : s.config.autoBlock
                ? 'Two critical test alerts were logged. Review one to teach NetScope, then check the simulated rule in Firewall.'
                : 'Auto-block is paused. The test alerts are available to review.'
            : 'Generate two test alerts and a harmless DNS lookup. All firewall actions stay inside the demo.'}
        </p>
        {events && (
          <div className="inline">
            <button className="text-btn" onClick={() => inspect(events[0])}>
              Review test alert <ArrowRight size={13} />
            </button>
            <button className="text-btn" onClick={() => go('firewall')}>
              View firewall <ArrowRight size={13} />
            </button>
          </div>
        )}
      </div>
      <button className="button" disabled={waiting} onClick={run}>
        {waiting ? <Spinner /> : <FlaskConical size={15} />}
        {events ? 'Run again' : 'Run simulation'}
      </button>
    </section>
  )
}

function identify(entry: Entry) {
  const [type, ...rest] = entry.key.split(' ')
  if (type === 'sha256') return { target: rest.join(' '), Icon: Fingerprint, scope: 'File hash' }
  if (type === 'ip') return { target: rest.join(' '), Icon: Network, scope: 'IP address' }
  if (type === 'domain') return { target: rest.join(' '), Icon: Globe2, scope: 'Hostname' }
  return { target: entry.key, Icon: Monitor, scope: 'Connection' }
}

export function DecisionPage({ initial }: { initial: Params }) {
  const { revision, system: s, notify, refresh, confirm, change, busy } = useApp()
  const { value: list, error } = useData<Entry[]>('lists', revision, 5000)
  const { value: report } = useData<Report>('learning', revision, 10000)
  const [mode, filter] = useState(initial.choice || '')
  const [query, search] = useState('')
  const [adding, add] = useState(false)
  const [offset, page] = useState(0)
  const rows =
    list?.filter(
      (d) =>
        (!mode || d.choice === mode) &&
        (d.key + ' ' + d.reason + ' ' + d.peer).toLowerCase().includes(query.trim().toLowerCase()),
    ) || []
  const visible = rows.slice(offset, offset + 10)
  const edit = (d: Entry, remove: boolean) => {
    const to = remove ? 'remove' : d.choice === 'threat' ? 'safe' : 'threat'
    let effect = remove
      ? 'The exact decision will stop applying.'
      : to === 'safe'
        ? 'Matching automatic blocks will be released. Manual firewall rules remain in effect.'
        : 'Future matches can trigger temporary blocks when auto-block is on.'
    if (d.trained)
      effect += remove
        ? ' Its feedback will be withdrawn and the review model recalculated.'
        : s.config.feedback
          ? ' The corrected choice will replace the original reward.'
          : ' Training is paused. The current model will be kept.'
    confirm({
      title: remove ? 'Remove decision?' : 'Move to ' + listName(to).toLowerCase() + '?',
      text: identify(d).target + ' · ' + effect,
      button: remove ? 'Remove decision' : 'Move to ' + listName(to).toLowerCase(),
      danger: remove || to === 'threat',
      action: async () => {
        await api('list', { key: d.key, ts: d.ts, choice: to })
        page(0)
        refresh()
        notify(remove ? 'Decision removed' : 'Moved to ' + listName(to))
      },
    })
  }
  return (
    <div className="vertical lists-page">
      <div className="summary three">
        <InfoCard
          title="Blacklist"
          number={count(s.blacklist)}
          icon={<Ban />}
          color="red"
          detail="Confirmed and manually listed threats"
        />
        <InfoCard
          title="Whitelist"
          number={count(s.whitelist)}
          icon={<ShieldCheck />}
          detail="Exempt from automatic blocking"
        />
        <InfoCard
          title="Scored reviews"
          number={count(report?.decisions || 0)}
          icon={<BrainCircuit />}
          color="blue"
          detail={s.config.feedback ? 'Reinforcement learning on' : 'Learning paused'}
        />
      </div>
      <section className="panel decision-panel">
        <div className="catalog-bar">
          <div className="choice-tabs">
            {tabs.map(([v, label]) => (
              <button
                key={v}
                aria-pressed={mode === v}
                onClick={() => {
                  filter(v)
                  page(0)
                }}
              >
                {label}{' '}
                <span>
                  {count(
                    v === 'threat' ? s.blacklist : v === 'safe' ? s.whitelist : s.blacklist + s.whitelist,
                  )}
                </span>
              </button>
            ))}
          </div>
          <div className="catalog-filters">
            <label className="search">
              <Search size={15} />
              <input
                placeholder="Search decisions…"
                aria-label="Search decisions"
                value={query}
                onChange={(e) => {
                  search(e.target.value)
                  page(0)
                }}
              />
            </label>
            <button className="button primary" onClick={() => add(true)}>
              <Plus size={16} /> Add entry
            </button>
          </div>
        </div>
        {error ? (
          <ErrorBox>{error}</ErrorBox>
        ) : !list ? (
          <Spinner />
        ) : !visible.length ? (
          <div className="decision-empty">
            <Empty
              icon={<ListChecks />}
              title={
                query
                  ? 'No matching entries'
                  : mode
                    ? 'Your ' + listName(mode).toLowerCase() + ' is empty'
                    : 'No decisions yet'
              }
            >
              {query
                ? 'Search by name, address, hash or reason.'
                : 'Mark an alert safe to whitelist it, or confirm a threat to blacklist it.'}
            </Empty>
            <button className="button" onClick={() => go('alerts')}>
              Review threats <ArrowRight size={15} />
            </button>
          </div>
        ) : (
          <>
            <div className="decision-line catalog-head">
              <span>Target &amp; scope</span>
              <span>Decision</span>
              <span>Reason</span>
              <span>Updated</span>
              <span>Actions</span>
            </div>
            {visible.map((d) => {
              const { Icon, target, scope } = identify(d)
              return (
                <div className="decision-line decision-entry" key={d.key}>
                  <div className="decision-target">
                    <Icon size={17} />
                    <span>
                      <b title={target}>{target}</b>
                      <small>{scope}</small>
                    </span>
                  </div>
                  <div>
                    <Badge value={d.choice}>{listName(d.choice)}</Badge>
                  </div>
                  <div className="decision-reason">
                    <span>{d.reason}</span>
                    {d.trained && (
                      <small>
                        <CheckCircle2 size={12} />
                        Learned from review
                      </small>
                    )}
                  </div>
                  <span className="decision-time">{dateTime(d.ts)}</span>
                  <div className="decision-actions">
                    <button className="text-btn" onClick={() => edit(d, false)}>
                      <ArrowLeftRight size={14} /> Move to {d.choice === 'threat' ? 'whitelist' : 'blacklist'}
                    </button>
                    <IconButton label={'Remove ' + target} onClick={() => edit(d, true)}>
                      <Trash2 size={15} />
                    </IconButton>
                  </div>
                </div>
              )
            })}
            <div className="panel-foot catalog-pages">
              <span>
                {count(offset + 1)}–{count(Math.min(offset + 10, rows.length))} of {count(rows.length)}{' '}
                decisions
              </span>
              <span className="inline">
                <IconButton label="Previous decisions" disabled={!offset} onClick={() => page(offset - 10)}>
                  <ChevronLeft size={16} />
                </IconButton>
                <IconButton
                  label="Next decisions"
                  disabled={offset + 10 >= rows.length}
                  onClick={() => page(offset + 10)}
                >
                  <ChevronRight size={16} />
                </IconButton>
              </span>
            </div>
          </>
        )}
        <div className="panel-foot decision-policy">
          <div className="inline">
            <BrainCircuit size={16} />
            Learn from reviews{' '}
            <Toggle
              checked={s.config.feedback}
              label="Learn from reviews"
              disabled={busy}
              onChange={(feedback) => change({ feedback })}
            />
          </div>
          <button className="inline-action" onClick={() => go('ai')}>
            Learning history <ArrowRight size={14} />
          </button>
        </div>
      </section>
      <ProtectionDrill />
      <div className="callout">
        <ShieldCheck size={17} />
        <span>
          Whitelist decisions take priority. Automatic protection limits qualifying new TCP connections for 10
          minutes. Paired browsers also use domain decisions when Threat site blocking is on. Files remain
          untouched.{' '}
          {s.demo || s.replay
            ? 'Decisions in this session are temporary.'
            : 'Your decisions are stored on this device.'}
        </span>
      </div>
      {adding && (
        <AddEntry
          mode={mode}
          close={() => {
            add(false)
            filter('')
            page(0)
            search('')
          }}
        />
      )}
    </div>
  )
}
