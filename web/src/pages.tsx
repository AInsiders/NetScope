import { useState, type ReactNode } from 'react'
import {
  Activity,
  ArrowRight,
  Ban,
  BrainCircuit,
  Check,
  ChevronRight,
  Database,
  FileUp,
  Filter,
  History,
  Info as InfoIcon,
  Lightbulb,
  ListChecks,
  Network,
  Plus,
  RadioTower,
  RefreshCcw,
  ScanLine,
  Search,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Target,
  Trash2,
  Upload,
  Wifi,
  X,
} from 'lucide-react'
import {
  ago,
  api,
  capitalize,
  count,
  dateTime,
  go,
  message,
  stateName,
  titles,
  useApp,
  useData,
  type Actions,
  type Config,
  type Report,
  type Rule,
} from './data'
import { Badge, Control, Empty, ErrorBox, IconButton, Info, Modal, Panel, Select, Spinner } from './ui'
import { InfoCard } from './visuals'
import { RuleEditor, Traffic } from './records'
import { ProtectionDrill } from './decisions'

function Sensitivity() {
  const { system: s, change, busy } = useApp()
  return (
    <div className="control">
      <div>
        <span>Detection sensitivity</span>
        <p>Higher sensitivity flags less pronounced changes for review.</p>
      </div>
      <Select
        label="Detection sensitivity"
        value={s.config.sensitivity}
        disabled={busy}
        options={['low', 'balanced', 'high'].map((v) => [v, capitalize(v)])}
        onChange={(sensitivity) => change({ sensitivity })}
      />
    </div>
  )
}
function Rewind() {
  const { confirm, refresh, notify } = useApp()
  return (
    <button
      className="button"
      onClick={() =>
        confirm({
          title: 'Reset learning history?',
          text: 'This removes the baseline, training examples, preferences, model weights and rewards. It keeps your blacklist, whitelist, traffic, review statuses, rules and settings.',
          button: 'Reset learning',
          danger: true,
          action: async () => {
            await api('reset-learning', { confirm: true })
            refresh()
            notify('Learning history reset')
          },
        })
      }
    >
      <RefreshCcw size={15} />
      Reset learning
    </button>
  )
}
function Scorecard({ report: r }: { report: Report }) {
  const samples = r.recent.slice(-40)
  const group = (list: Report['recent']) =>
    list.length ? Math.round((list.filter((x) => x.reward === 1).length / list.length) * 100) + '%' : '—'
  return (
    <Panel
      className="rewards"
      title="Review agreement"
      aside={<span className="small muted">{count(r.decisions)} scored</span>}
    >
      <div className="section-body">
        <p className="note">
          Each prediction is recorded before your decision. A match earns +1 and a mismatch earns −1. Setting
          changes are scored separately.
        </p>
        <div className="reward-track">
          {Array.from({ length: 40 }, (_, i) => {
            const reward = samples[i]
            return (
              <span
                key={i}
                className={!reward ? '' : reward.reward === 1 ? 'match' : 'miss'}
                title={
                  reward
                    ? dateTime(reward.ts) +
                      ' · ' +
                      reward.predicted +
                      ' → ' +
                      reward.choice +
                      ' · ' +
                      (reward.reward === 1 ? '+1' : '−1')
                    : 'Waiting for a review'
                }
              />
            )
          })}
        </div>
        <div className="reward-legend">
          <span>
            <i />
            Match
          </span>
          <span>
            <i />
            Mismatch
          </span>
          <span>Most recent →</span>
        </div>
        <div className="score-columns">
          <div>
            <span>Last 20 reviews</span>
            <strong>{group(samples.slice(-20))}</strong>
          </div>
          <div>
            <span>Previous 20</span>
            <strong>{group(samples.slice(-40, -20))}</strong>
          </div>
          <div>
            <span>Total reward</span>
            <strong>{2 * r.correct - r.decisions}</strong>
          </div>
        </div>
        <button className="inline-action" onClick={() => go('alerts')}>
          Review pending threats <ArrowRight size={14} />
        </button>
      </div>
    </Panel>
  )
}
const preferenceValue = (config: Config, k: keyof Config) =>
  typeof config[k] === 'boolean' ? (config[k] ? 'on' : 'off') : String(config[k])
export function EnginePage() {
  const { system: s, revision, confirm, refresh, notify, overview: o, change } = useApp()
  const { value: r, error } = useData<Report>('learning', revision, 10000)
  const decisions = r?.decisions || 0
  const [allLabels, setAll] = useState(false)
  const forget = (key: string) =>
    confirm({
      title: 'Remove this exact label?',
      text:
        'The exact exception for ' +
        key +
        ' will be removed from your decision lists. Past rewards and weights are kept. To retract the training example too, remove it through Decision lists.',
      button: 'Remove label',
      action: async () => {
        await api('forget', { key })
        notify('Label removed')
        refresh()
      },
    })
  return (
    <div className="vertical">
      <div className="summary">
        <InfoCard
          title="Baseline samples"
          number={count(s.samples)}
          icon={<Activity />}
          detail={s.config.learning && s.config.ai ? 'Learning from local flows' : 'Baseline paused'}
        />
        <InfoCard
          title="Known patterns"
          number={count(s.peers)}
          icon={<Network />}
          color="blue"
          detail={count(s.services) + (s.services === 1 ? ' service profile' : ' service profiles')}
        />
        <InfoCard
          title="Review agreement"
          number={decisions ? Math.round((100 * r!.correct) / decisions) + '%' : '—'}
          icon={<Target />}
          color="purple"
          detail={
            decisions
              ? count(r!.correct) + ' of ' + count(decisions) + (decisions === 1 ? ' decision' : ' decisions')
              : 'Awaiting first decision'
          }
        />
        <InfoCard
          title="Pending reviews"
          number={count(o.pending)}
          icon={<ListChecks />}
          color="orange"
          detail="All detection sources"
        />
      </div>
      {error && <ErrorBox>{error}</ErrorBox>}
      <div className="split">
        <Panel
          title="Detection & learning"
          className="settings-block"
          aside={<BrainCircuit size={19} className="accent" />}
        >
          <Control name="ai" description="Score new traffic and recommend review priorities." />
          <Control name="learning" description="Adapt the normal traffic baseline using unflagged flows." />
          <Control
            name="feedback"
            description="Learn from safe and threat labels and your control preferences."
          />
          <Control name="phishing" description="Check visible hostnames for suspicious sign-in patterns." />
          <Sensitivity />
        </Panel>
        {r && <Scorecard report={r} />}
      </div>
      <Panel title="Learned preferences" aside={<SlidersHorizontal className="muted" size={18} />}>
        {!r?.preferences.length ? (
          <Empty icon={<Lightbulb />} title="No preferences learned yet">
            When you change options, NetScope learns which settings you favor in similar contexts. Suggestions
            require your approval.
          </Empty>
        ) : (
          <div className="list-body">
            {r.preferences.map((p) => {
              const match = preferenceValue(s.config, p.option) === p.value
              return (
                <div className="list-row" key={p.option}>
                  <div>
                    <strong>
                      {titles[p.option]} · {capitalize(p.value)}
                    </strong>
                    <p>
                      Based on {p.count} {p.count === 1 ? 'change' : 'changes'} · {ago(p.last)}
                    </p>
                  </div>
                  {match ? (
                    <span className="inline accent small">
                      <Check size={15} />
                      In use
                    </span>
                  ) : (
                    <button
                      className="button"
                      onClick={() =>
                        change({ [p.option]: p.option === 'sensitivity' ? p.value : p.value === 'on' })
                      }
                    >
                      Apply
                    </button>
                  )}
                </div>
              )
            })}
            <div className="panel-foot">
              Recommendations only. Changes are learned separately from alert decisions.
            </div>
          </div>
        )}
      </Panel>
      <Panel title="Learned labels" aside={<Rewind />}>
        <div className="panel-foot">
          <span>Correct a review or withdraw its reward in Decision lists.</span>
          <button className="inline-action" onClick={() => go('lists')}>
            View decisions <ArrowRight size={14} />
          </button>
        </div>
        {!r?.labels.length ? (
          <Empty icon={<ShieldCheck />} title="No labeled traffic">
            Choose Mark safe or Confirm threat on a traffic record to teach the model.
          </Empty>
        ) : (
          <div className="list-body">
            {r.labels.slice(0, allLabels ? r.labels.length : 8).map((l) => (
              <div className="list-row" key={l.key}>
                <div>
                  <strong>{l.key}</strong>
                  <p>{dateTime(l.ts)}</p>
                </div>
                <div className="inline">
                  <Badge value={l.choice} />
                  <IconButton label="Remove label" onClick={() => forget(l.key)}>
                    <Trash2 size={15} />
                  </IconButton>
                </div>
              </div>
            ))}
            {r.labels.length > 8 && (
              <button className="text-btn inset" onClick={() => setAll(!allLabels)}>
                {allLabels ? 'Show fewer' : 'Show all labels'}
              </button>
            )}
          </div>
        )}
      </Panel>
      <div className="callout">
        <InfoIcon size={18} />
        <span>
          The contextual bandit learns which records to prioritize. It never opens ports or changes firewall
          rules. Agreement measures alignment with the reviews you score. It cannot measure every missed
          threat. Scores can fall as traffic changes.{' '}
          <button className="inline-action" onClick={() => go('help')}>
            How it works <ChevronRight size={13} />
          </button>
        </span>
      </div>
      <Traffic scope="ai" />
    </div>
  )
}
function AuditLog() {
  const { revision } = useApp()
  const { value, error } = useData<Actions>('actions', revision, 10000)
  return (
    <Panel title="Activity log" aside={<History size={18} className="muted" />}>
      {error && <ErrorBox>{error}</ErrorBox>}
      {!value?.activity.length ? (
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
      )}
    </Panel>
  )
}
export function FirewallPage() {
  const { system: s, revision } = useApp()
  const { value: data, error } = useData<Actions>('actions', revision, 5000)
  const [editor, edit] = useState<Rule | 'add'>()
  const [query, setQuery] = useState('')
  const [action, filter] = useState('')
  const rows =
    data?.rules.filter(
      (r) =>
        (r.ip + ' ' + r.reason).toLowerCase().includes(query.toLowerCase()) &&
        (!action || r.action === action),
    ) || []
  return (
    <div className="vertical">
      <div className="summary three">
        <InfoCard
          title="Host firewall"
          number={s.config.autoBlock ? s.protection : s.firewallName}
          icon={<ShieldCheck />}
          detail={
            s.demo
              ? 'No host changes'
              : s.config.autoBlock
                ? 'Protection enabled'
                : s.firewall
                  ? 'Manual controls enabled'
                  : 'Host changes disabled'
          }
        />
        <InfoCard
          title="Blocked peers"
          number={count(s.blocked)}
          icon={<Ban />}
          color="red"
          detail={count(s.activeAuto) + ' temporary TCP rules'}
        />
        <InfoCard
          title="Trusted IPs"
          number={count(s.trusted)}
          icon={<ShieldCheck />}
          color="blue"
          detail="Excluded from automatic blocks"
        />
      </div>
      <Panel
        title="Protection policy"
        className="settings-block"
        aside={
          <button className="inline-action" onClick={() => go('lists')}>
            Decision lists <ArrowRight size={14} />
          </button>
        }
      >
        <Control
          name="autoBlock"
          description="Limit new TCP connections to a matching public peer and service for 10 minutes. A blacklist match, qualifying file transfer, corroborated indicator or repeated critical alert can trigger protection. Pausing releases automatic blocks."
        />
        <Control
          name="intel"
          description="Compare observed addresses, hostnames and file hashes with the local threat library."
        />
        {s.protection && !s.demo && (
          <div className="panel-foot auto-policy">
            <span>{count(s.startupProtected)} existing peers protected</span> · Additional exclusions ·{' '}
            {[...s.ips, ...s.protected].join(', ') || 'No management ranges specified'}
          </div>
        )}
        {!s.protection && (
          <div className="panel-foot">
            <span>
              Open NetScope Protection with administrator rights or start with <code>--autopilot</code> to
              enable temporary TCP blocks.
            </span>
            <button className="inline-action" onClick={() => go('help')}>
              Setup guide <ArrowRight size={14} />
            </button>
          </div>
        )}
      </Panel>
      <ProtectionDrill />
      <section className="panel records">
        <div className="record-tools">
          <h2>Address rules</h2>
          <div className="record-options">
            <label className="search">
              <Search size={16} />
              <input
                aria-label="Search rules"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search rules…"
              />
            </label>
            <Select
              label="Rule type"
              value={action}
              onChange={filter}
              options={[
                ['', 'All rules'],
                ['block', 'Blocked'],
                ['trust', 'Trusted'],
              ]}
            />
            <button className="button primary" onClick={() => edit('add')}>
              <Plus size={16} />
              Add rule
            </button>
          </div>
        </div>
        {error && <ErrorBox>{error}</ErrorBox>}
        {!rows.length ? (
          <Empty icon={<Filter />} title="No matching rules">
            Add an address rule or adjust your filters.
          </Empty>
        ) : (
          <div className="table-scroll">
            <table className="rules">
              <thead>
                <tr>
                  <th>IP address</th>
                  <th>Policy</th>
                  <th>Reason</th>
                  <th>Created by</th>
                  <th>Added</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.ip}>
                    <td className="address">{r.ip}</td>
                    <td>
                      <Badge value={r.action === 'block' ? 'blocked' : 'trusted'} />
                    </td>
                    <td className="reason">
                      {r.reason || '—'}
                      {data?.temporary
                        .filter((t) => t.peer === r.ip)
                        .map((t) => (
                          <small className="rule-expiry" key={t.peer}>
                            {capitalize(t.direction)} TCP/{t.port} · Ends {dateTime(t.expires)}
                          </small>
                        ))}
                    </td>
                    <td>{r.source}</td>
                    <td>{dateTime(r.created)}</td>
                    <td>
                      <button className="text-btn" onClick={() => edit(r)}>
                        {r.action === 'block' ? 'Unblock' : 'Remove'} <X size={13} />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="panel-foot">
          {s.demo
            ? 'All rules are simulated.'
            : 'The list shows NetScope-managed rules. Verify system enforcement in the host firewall.'}{' '}
          A trust exception never overrides external rules.
        </div>
      </section>
      <AuditLog />
      {editor && (
        <RuleEditor remove={editor === 'add' ? undefined : editor} onClose={() => edit(undefined)} />
      )}
    </div>
  )
}

function ImportLog({ close }: { close: () => void }) {
  const { refresh, system } = useApp()
  const [text, write] = useState('')
  const [file, setFile] = useState<File>()
  const [error, warn] = useState('')
  const [saving, wait] = useState(false)
  const [result, done] = useState<{ added: number; invalid: number; skipped: number }>()
  const submit = async () => {
    wait(true)
    warn('')
    try {
      if (file && file.size > 8 * 1024 * 1024) throw Error('Choose a file smaller than 8 MB.')
      const body = file ? await file.text() : text
      const result = await api<{ added: number; invalid: number; skipped: number }>('ids/import', body)
      done(result)
      refresh()
    } catch (e) {
      warn(message(e))
    } finally {
      wait(false)
    }
  }
  return (
    <Modal
      title="Import IDS log"
      onClose={close}
      footer={
        <>
          <button className="button" onClick={close}>
            {result ? 'Done' : 'Cancel'}
          </button>
          {!result && (
            <button className="button primary" onClick={submit} disabled={saving || (!file && !text.trim())}>
              {saving ? <Spinner /> : <Upload size={16} />}Import alerts
            </button>
          )}
        </>
      }
    >
      {result ? (
        <div className="vertical">
          <div className="callout">
            {count(result.added)} {result.added === 1 ? 'alert' : 'alerts'} imported · {count(result.skipped)}{' '}
            {result.skipped === 1 ? 'non-alert' : 'non-alerts'} skipped · {count(result.invalid)} invalid
            lines
          </div>
          <p className="note">
            Imported events keep their original time. Check the IDS alerts table with All time selected.
          </p>
        </div>
      ) : (
        <div className="vertical form-stack">
          {system.demo && (
            <div className="callout warning">
              Use sample data only. A hosted demo processes imports in the preview workspace.
            </div>
          )}
          <p className="note">
            Choose a Snort JSON, Snort fast or Suricata EVE file. Each line should contain one event. Imports
            never trigger automatic firewall actions.
          </p>
          <label className="file-drop">
            <FileUp size={24} />
            {file ? file.name : 'Choose a log file (up to 8 MB)'}
            <input aria-label="Log file" type="file" onChange={(e) => setFile(e.target.files?.[0])} />
          </label>
          {file ? (
            <button className="text-btn" onClick={() => setFile(undefined)}>
              <X size={14} />
              Remove file
            </button>
          ) : (
            <label>
              Or paste log entries
              <textarea
                aria-label="Log entries"
                rows={6}
                value={text}
                placeholder="One alert per line"
                onChange={(e) => write(e.target.value)}
              />
            </label>
          )}
          {error && <ErrorBox>{error}</ErrorBox>}
        </div>
      )}
    </Modal>
  )
}

export function IDSPage() {
  const { system: s, refresh, notify } = useApp()
  const [open, show] = useState(false)
  const [picking, wait] = useState(false)
  const watch = async () => {
    wait(true)
    try {
      const r = await api<{ connected: boolean }>('ids/choose', {})
      if (r.connected) {
        refresh()
        notify('Local log connected for this session')
      }
    } catch (e) {
      notify(message(e), true)
    } finally {
      wait(false)
    }
  }
  return (
    <div className="vertical">
      <Panel
        title="Intrusion detection"
        className="settings-block"
        aside={
          <button className="button primary" onClick={() => show(true)}>
            <Upload size={16} />
            Import log
          </button>
        }
      >
        <div className="source-banner">
          <span>
            <RadioTower size={22} />
          </span>
          <div>
            <strong>{s.idsInput || 'No live IDS connected'}</strong>
            <p>{s.ids.message}</p>
          </div>
          <Badge value={s.ids.state}>{stateName[s.ids.state]}</Badge>
        </div>
        {s.canChooseLog && (
          <div className="control">
            <div>
              <span>Watch a Windows log</span>
              <p>
                {picking
                  ? 'Choose a local file in the Windows dialog.'
                  : 'Read new Snort or Suricata alerts until you close NetScope. Import earlier alerts separately.'}
              </p>
            </div>
            <button className="button" disabled={picking} onClick={watch}>
              {picking ? <Spinner /> : <FileUp size={15} />}Choose log
            </button>
          </div>
        )}
        <Control
          name="ids"
          description={
            s.replay
              ? 'Offline sessions can run Snort once at startup. Use Import log to add earlier alerts.'
              : 'Follow your configured alert log or run the managed Snort 3 process. Turning this off does not stop an external IDS.'
          }
        />
        <div className="panel-foot">
          <span>
            {count(s.invalid)} invalid {s.invalid === 1 ? 'line' : 'lines'} this session
          </span>
          <button className="inline-action" onClick={() => go('help')}>
            Connect Snort or Suricata <ArrowRight size={15} />
          </button>
        </div>
      </Panel>
      <Traffic scope="ids" />
      {open && <ImportLog close={() => show(false)} />}
    </div>
  )
}
function SelfCheck() {
  const [results, set] = useState<{ platform: string; passed: string[]; time: string; failure?: string }>()
  const [error, warn] = useState('')
  const [busy, wait] = useState(false)
  const check = async () => {
    wait(true)
    warn('')
    try {
      set(await api('self-test', {}))
    } catch (e) {
      warn(message(e))
    } finally {
      wait(false)
    }
  }
  return (
    <Panel
      title="Offline self-test"
      aside={
        <button className="button" onClick={check} disabled={busy}>
          {busy ? <Spinner /> : <ListChecks size={16} />}Run checks
        </button>
      }
    >
      <div className="section-body">
        <p className="note">
          Verify decoding, alerts, filters and learning with isolated samples. No live traffic, driver or
          system firewall is used.
        </p>
        {error && <ErrorBox>{error}</ErrorBox>}
        {results && (
          <div className="check-list">
            {results.passed.map((check) => (
              <div key={check}>
                <Check size={15} />
                {check}
              </div>
            ))}
            {results.failure && <ErrorBox>{results.failure}</ErrorBox>}
            <span className="muted small">
              {results.platform} · {results.passed.length} passed · {dateTime(Date.parse(results.time))}
            </span>
          </div>
        )}
      </div>
    </Panel>
  )
}
function Requirements() {
  const { system: s } = useApp()
  const [tick, bump] = useState(0)
  const {
    value: r,
    error,
    loading,
  } = useData<{
    version: string
    platform: string
    items: { feature: string; state: string; details: string }[]
  }>('dependencies', tick)
  const general = s.demo || s.replay
  return (
    <Panel
      title={general ? 'System requirements' : 'System check'}
      className="settings-block requirements"
      aside={
        <button className="inline-action" onClick={() => bump((v) => v + 1)} disabled={loading}>
          {loading ? <Spinner /> : <RefreshCcw size={14} />}Recheck
        </button>
      }
    >
      {error && (
        <div className="section-body">
          <ErrorBox>{error}</ErrorBox>
        </div>
      )}
      {r && (
        <>
          <div className="section-body note">
            NetScope {r.version} · {r.platform} ·{' '}
            {general
              ? 'Run the installed System Check for device-specific results.'
              : 'Read-only inspection. Live access is checked when you start the feature.'}
          </div>
          {r.items.map((v) => (
            <div className="control" key={v.feature}>
              <div>
                <span>{v.feature}</span>
                <p>{v.details}</p>
              </div>
              <Badge
                value={
                  v.state === 'Failed'
                    ? 'error'
                    : v.state === 'Check'
                      ? 'waiting'
                      : v.state === 'Optional'
                        ? 'idle'
                        : 'running'
                }
              >
                {v.state}
              </Badge>
            </div>
          ))}
        </>
      )}
    </Panel>
  )
}
export function SettingsPage() {
  const { system: s, change, busy, device } = useApp()
  return (
    <div className="vertical">
      <div className="split">
        <Panel
          title="Capture & storage"
          className="settings-block"
          aside={<Database size={19} className="muted" />}
        >
          <Control
            name="capture"
            description={
              s.passive
                ? 'Read adapter byte totals and new TCP connections.'
                : 'Record inbound and outbound IP flow summaries.'
            }
          />
          {s.passive && s.os === 'Windows' && (
            <Control
              name="programs"
              description="Record the app name and process ID for new TCP connections when Windows permits it. File paths and arguments stay private."
            />
          )}
          <Control
            name="dns"
            description={
              s.passive
                ? 'Used only for packet capture. Adapter statistics do not contain names.'
                : 'Read visible DNS names and TLS server names. No payloads are stored.'
            }
          />
          <div className="control">
            <div>
              <span>Log retention</span>
              <p>Remove older traffic and activity log entries.</p>
            </div>
            <Select
              label="Log retention"
              value={String(s.config.retention)}
              disabled={busy}
              options={[1, 3, 7, 14, 30].map((n) => [String(n), n + ' day' + (n === 1 ? '' : 's')])}
              onChange={(v) => change({ retention: +v })}
            />
          </div>
          <div className="control">
            <div>
              <span>{s.host}</span>
              <p>
                {s.iface} · {s.os}
              </p>
            </div>
            <button className="button" onClick={device}>
              Device details
            </button>
          </div>
        </Panel>
        <Panel
          title="Protection"
          className="settings-block"
          aside={<ShieldCheck size={19} className="muted" />}
        >
          <Control name="ids" description="Read events from a connected IDS." />
          <Control name="ai" description="Score traffic and assign review priorities." />
          <Control
            name="autoBlock"
            description={
              s.demo
                ? 'Simulation only. No host changes.'
                : s.protection
                  ? 'Apply temporary blocks to qualifying TCP connections.'
                  : 'Start Protection mode with administrator rights to enable.'
            }
          />
          <Sensitivity />
        </Panel>
      </div>
      <Panel
        title="Threat database"
        className="settings-block"
        aside={
          <button className="inline-action" onClick={() => go('library')}>
            Open library <ArrowRight size={14} />
          </button>
        }
      >
        <Control
          name="intel"
          description="Match observed IPs, visible hostnames and SHA-256 fingerprints. User decisions and connected IDS alerts remain independent."
        />
        <Control
          name="downloads"
          description={
            s.demo || s.replay
              ? 'Available during live monitoring. Uses the local Downloads folder.'
              : s.config.downloads
                ? s.watch.message +
                  ' ' +
                  count(s.checked) +
                  ' checked · ' +
                  count(s.skippedFiles) +
                  ' skipped.'
                : 'Hash newly completed local downloads, up to 256 MiB. No file is uploaded, executed or removed.'
          }
        />
        <Control
          name="refresh"
          description={
            s.autopilot
              ? 'Retrieve complete network lists over HTTPS from HaGeZi on GitHub. No traffic data is sent. ' +
                s.feedStatus.message
              : 'Protection mode can refresh the network lists over HTTPS every eight hours.'
          }
        />
        <div className="panel-foot">
          <span>
            Network lists · {dateTime(s.feedTime)} · {s.feedFresh ? 'Current' : 'Stale, review only'}
          </span>
          <button className="inline-action" onClick={() => go('traffic', { matched: 'any', window: '0' })}>
            View matches <ArrowRight size={13} />
          </button>
        </div>
      </Panel>
      <Panel
        title="Local learning"
        className="settings-block"
        aside={
          <button className="inline-action" onClick={() => go('ai')}>
            View model <ArrowRight size={14} />
          </button>
        }
      >
        <Control
          name="learning"
          description="Learn normal connection frequency and traffic volume from unflagged flows."
        />
        <Control
          name="feedback"
          description="Teach alert ranking from reviews and learn preferences from settings changes. Pausing keeps the current model."
        />
        <Control
          name="phishing"
          description="Check visible domain names for suspicious language and brand impersonation."
        />
      </Panel>
      <Panel title="System health" aside={<Wifi size={18} className="muted" />}>
        <div className="section-body info-group">
          <Info label="Session started">{dateTime(s.start)}</Info>
          <Info label="Packet capture">{s.capture.message}</Info>
          <Info label="Reported capture drops">{count(s.dropped)}</Info>
          <Info label="IDS connection">{s.ids.message}</Info>
          <Info label="Additional local indicators">{count(s.indicators)}</Info>
          <Info label="Automatic protection">
            {s.config.autoBlock
              ? s.protection + ' · ' + count(s.activeAuto) + ' active'
              : s.guardIssue || 'Off'}
          </Info>
          <Info label="Downloaded files">
            {count(s.checked)} checked · {count(s.skippedFiles)} skipped
          </Info>
          <Info label="Firewall backend">{s.firewallName}</Info>
          <Info label="Data storage">
            {s.demo || s.replay ? 'In memory for this session' : 'Local SQLite database'}
          </Info>
        </div>
      </Panel>
      <Requirements />
      <SelfCheck />
      <AuditLog />
    </div>
  )
}

function Guide({ title, icon, children }: { title: string; icon: ReactNode; children: ReactNode }) {
  return (
    <Panel
      title={
        <span className="inline">
          {icon}
          {title}
        </span>
      }
      className="guide"
    >
      <div className="section-body">{children}</div>
    </Panel>
  )
}
export function HelpPage() {
  return (
    <div className="vertical">
      <div className="callout">
        <InfoIcon size={18} />
        NetScope monitors traffic visible to the local host. It cannot guarantee detection of zero-days,
        phishing or encrypted content. Keep your operating system, browser, endpoint protection and IDS
        signatures up to date.
      </div>
      <Guide title="Connect your device" icon={<Network />}>
        <p>
          Run the downloaded NetScope executable on the device you own or administer. Open the private URL
          printed in the terminal. Each session uses a new access key. Keep that link private.
        </p>
        <p>
          Run NetScope System Check or use <code>--doctor</code> to see which local components are available.
          No setup file installs network drivers, changes firewall rules or enables startup tasks.
        </p>
        <h3>Linux</h3>
        <p>
          Start with read-only adapter counters and TCP snapshots using <code>netscope --observe --open</code>
          . In the portable folder use <code>./netscope</code> instead. Packet capture requires CAP_NET_RAW.
          For automatic blocking, nftables needs CAP_NET_ADMIN. Use the terminal link in your regular browser
          when running a privileged session.
        </p>
        <h3>Windows 10 and 11</h3>
        <p>
          Use the NetScope Monitor shortcut or the command below. Observation mode reads adapter byte totals
          and TCP snapshots without loading a packet driver or enabling firewall changes.
        </p>
        <pre>.\netscope.exe --observe --open</pre>
        <p>
          For full packet metadata, use the next command if Npcap is already available and your account has
          permission. When no adapter is specified and capture is unavailable, NetScope falls back to OS
          statistics.
        </p>
        <pre>.\netscope.exe --live</pre>
        <p>
          Leave out <code>--iface</code> to use all available adapters. Traffic is grouped into short IP flow
          summaries. Local loopback is excluded. Packet loss, VPNs, offload and interface changes can affect
          visibility.
        </p>
      </Guide>
      <Guide title="Find your home router" icon={<Network />}>
        <p>
          Open NetScope Home Network from your desktop menu or run <code>netscope --home --open</code>. Choose
          Router setup. If you don’t know the model, leave “I’m not sure” selected and choose Show me how. The
          guide helps you find the Wi-Fi box, open its settings or use your provider’s app.
        </p>
        <p>
          Device watch flags unfamiliar devices. Compare the hardware address in Details with the one shown in
          your router or device settings. Mark your devices as known and turn on Keep connected for equipment
          you depend on. These labels never disable threat detection.
        </p>
        <p>
          This computer’s list can be incomplete. Direct pairing requires a trusted local HTTPS connection and
          the parent PIN. Compatible UniFi gateways report clients, and OpenWrt reports address leases.
          Supported FRITZ!Box models also allow confirmed internet pauses. Resume before ending a pairing, as
          router changes can persist. Use the router’s own controls if NetScope is unavailable.
        </p>
        <button className="inline-action" onClick={() => go('devices')}>
          Home network <ArrowRight size={15} />
        </button>
      </Guide>
      <Guide title="Read Snort and Suricata" icon={<RadioTower />}>
        <p>
          Watch new lines in a Snort JSON, Snort fast or Suricata EVE log. Use Import log for earlier entries.
        </p>
        <p>
          On Windows, open NetScope Monitor and use Choose log on the Snort IDS page. For a fixed path, stop
          the running monitor with Ctrl+C and substitute the path in this PowerShell command.
        </p>
        <pre>{String.raw`& "$env:LOCALAPPDATA\NetScope\NetScope.exe" --observe --open --ids-log "C:\Snort\log\alert.ids"`}</pre>
        <p>On Linux, substitute the path to your alert log.</p>
        <pre>./netscope --observe --ids-log /var/log/snort/alert_json.txt</pre>
        <p>
          To start an installed Snort 3 process with a trusted configuration and loaded rules, provide its
          config and interface. Stop or restart the managed process with the IDS monitoring switch.
        </p>
        <pre>./netscope --live --iface eth0 --snort-config /etc/snort/snort.lua</pre>
        <p>
          For an offline Snort 3 check, use <code>--pcap</code> with <code>--local-ip</code>,{' '}
          <code>--snort-config</code> and an optional <code>--snort-rules</code> file. This reads a capture
          file without starting a live sensor.
        </p>
      </Guide>
      <Guide title="Protection mode" icon={<ShieldCheck />}>
        <p>
          Open NetScope Protection with administrator rights, or use <code>--autopilot --open</code>. Keep the
          console open. The dashboard will report any missing permissions. Without a packet driver on Windows,
          NetScope falls back to adapter counters and new TCP connections.
        </p>
        <p>
          Threat library checks visible domains, peer addresses and supplied file hashes. Download checks
          watch the top level of your local Downloads folder. A new or changed file is hashed after its size
          and time stabilize. Existing files can be checked manually in the library. No files are changed.
        </p>
        <p>
          Only the network lists refresh over HTTPS. They stop qualifying for automatic blocking after 72
          hours. Fingerprints match exact files and cannot identify every new variant. Keep antivirus and OS
          updates enabled.
        </p>
      </Guide>
      <Guide title="Parental controls" icon={<ShieldCheck />}>
        <p>
          Open the parent panel from a private Monitor, Home Network or Protection session. Set a parent PIN,
          choose categories or custom websites and save. You can preview the result for a specific weekday and
          local time without contacting the site.
        </p>
        <p>
          Choose Setup guide and install the paired NetScope Family companion in each supported Chrome or Edge
          profile you manage. Refresh the extension after saving and verify the last sync. Rules apply to
          website navigation in that profile. They do not control other apps or other people’s browsers.
        </p>
        <p>
          Threat site blocking is on by default when you pair. It blocks listed phishing and malware domains
          and their subdomains before navigation. It uses a fresh local network list and your domain
          decisions. Protection mode can refresh the list. Family hours are separate, and a family exception
          cannot override a threat block. Turn off Threat site blocking in the parent panel and save to
          disable it.
        </p>
        <button className="inline-action" onClick={() => go('family')}>
          Parental controls <ArrowRight size={15} />
        </button>
      </Guide>
      <Guide title="Review and teach" icon={<BrainCircuit />}>
        <p>
          Start in observation mode. The baseline learns typical peer, service and volume patterns. After 64
          samples, it can flag novel combinations. Port bursts, domain signals and IDS rules work
          independently of that warm-up.
        </p>
        <p>
          Choose Mark safe or Confirm threat on a record to teach the peer and service or hostname. A local
          classifier adjusts related scores. A contextual bandit receives +1 if its initial review priority
          agreed with your label and −1 otherwise. It uses this feedback to prioritize new records. Mark
          reviewed closes an alert without teaching it.
        </p>
        <p>
          Mark safe adds a whitelist entry. Confirm threat adds a blacklist entry. Use Decision lists to
          correct an entry or withdraw its reward. A whitelist takes priority over an automatic block. The AI
          engine can suggest settings, but never enables blocking on its own.
        </p>
      </Guide>
      <Guide title="Control access safely" icon={<ShieldAlert />}>
        <p>
          Keep blocking off while you rely on a remote session. OS rule changes require administrator
          privileges. Protect management, gateway and DNS addresses through <code>--protect</code>. Replace
          the example addresses with your own.
        </p>
        <pre>./netscope --live --firewall --protect 192.168.1.1,192.168.1.10</pre>
        <p>
          In Protection mode, automatic blocking starts enabled unless you previously paused it. Temporary
          rules restrict only new connections to an observed TCP service for 10 minutes. Established peers at
          startup, DNS, common management services and private addresses are excluded. A manual IP block
          applies in both directions and persists until removed. Imported records cannot trigger enforcement.
        </p>
        <p>
          Use Firewall to remove individual blocks. To remove all tracked NetScope blocks, first stop the
          running instance and run the following under the same user account with the same database.
        </p>
        <pre>./netscope --live --firewall --unblock-all</pre>
      </Guide>
      <Guide title="Optional data sources" icon={<ScanLine />}>
        <p>
          Use <code>--geo-db</code> with a local GeoIP City MMDB and <code>--location</code> with your
          approximate latitude and longitude. Use <code>--indicators</code> with a trusted text file
          containing one exact domain or IP per line.
        </p>
        <p>
          To analyze a local capture offline, specify the IP of the device in the capture. Timestamps are
          preserved. Choose All time in the traffic log.
        </p>
        <pre>./netscope --pcap traffic.pcap --local-ip 192.168.1.24</pre>
      </Guide>
    </div>
  )
}
