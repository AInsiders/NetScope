import { HistoryControl } from './insights'
import { useState, type ReactNode } from 'react'
import {
  Activity,
  ArrowRight,
  BrainCircuit,
  Check,
  ChevronRight,
  FileUp,
  History,
  Info as InfoIcon,
  Lightbulb,
  ListChecks,
  Network,
  RadioTower,
  RefreshCcw,
  ShieldCheck,
  SlidersHorizontal,
  Target,
  Trash2,
  Upload,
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
} from './data'
import { Badge, Control, Empty, ErrorBox, IconButton, Modal, Panel, Select, Spinner } from './ui'
import { InfoCard } from './visuals'
import { Traffic } from './records'

function Sensitivity() {
  const { system: s, change, busy } = useApp()
  return (
    <div className="control">
      <div>
        <span>Detection sensitivity</span>
        <p>
          High sensitivity also flags weaker patterns in unfamiliar Windows programs. Expect more false
          alarms.
        </p>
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
          text: 'This removes the baseline, pattern lessons, training examples, preferences, model weights and rewards. It keeps your blacklist, whitelist, traffic, review statuses, rules and settings.',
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
          Each list review compares your decision to the original prediction. A match earns +1 and a mismatch
          earns −1. Setting changes are scored separately.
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
function ContinuousLearning({ report }: { report: Report }) {
  const { confirm, refresh, notify, system: s } = useApp()
  const [rows, show] = useState(5)
  const h = report.adaptive
  const undo = (id: number, name: string) =>
    confirm({
      title: 'Undo this pattern lesson?',
      text:
        name +
        ' will be recalculated without this rating. Your access rules and the original alert stay unchanged.',
      button: 'Undo lesson',
      action: async () => {
        await api('coach', { action: 'undo', id })
        refresh()
        notify('Pattern lesson withdrawn')
      },
    })
  const on = s.config.ai && s.config.learning && s.config.capture
  return (
    <Panel
      title="Continuous learning"
      aside={
        <span className={on ? 'accent small' : 'muted small'}>
          {on ? 'Learning on this PC' : 'Baseline paused'}
        </span>
      }
    >
      <div className="continuous-learning">
        <div className="learning-counters">
          <div>
            <strong>{count(h.learned)}</strong>
            <span>Flows summarized by the new baseline</span>
          </div>
          <div>
            <strong>{count(h.trainedRates)}</strong>
            <span>Connection rates learned</span>
          </div>
          <div>
            <strong>{count(h.retired + h.replaced)}</strong>
            <span>Old entries rotated out</span>
          </div>
          <div>
            <strong>{count(h.lessons)}</strong>
            <span>Pattern lessons</span>
          </div>
        </div>
        <p>
          NetScope checks for sudden bursts, regular check-ins and apps reaching several devices at once. A
          pattern alone can raise an alert. Only your protection rules and verified evidence can trigger a
          block.
        </p>
        <details>
          <summary>How learning continues</summary>
          <p>
            Recent connections update the baseline. Older details make room for new ones while summary counts
            and learned rates remain. NetScope learns a rate after 25 active minutes for that type of traffic.
            Unusual bursts are kept out of the rate baseline.
          </p>
          <p>
            Open a connection and choose <b>Teach the AI without changing access</b>. Matching your rating
            earns +1 and a mismatch earns −1. Later feedback gradually outweighs older feedback. Automated
            actions never count as your approval.
          </p>
          <p>
            The latest 100 pattern lessons can be undone individually. Older lessons become summary counts and
            weights without app names or addresses. Reset learning clears both. Mark safe and Confirm threat
            create separate decisions you can change in Decision lists.
          </p>
        </details>
        {!h.lessons && (
          <button className="inline-action" onClick={() => go('traffic')}>
            Review a connection <ArrowRight size={14} />
          </button>
        )}
      </div>
      {h.recent.length > 0 && (
        <div className="list-body">
          {h.recent.slice(0, rows).map((l) => (
            <div className="list-row" key={l.id}>
              <div>
                <strong>{l.name}</strong>
                <p>
                  {dateTime(l.ts)} · {l.choice === 'safe' ? 'Looks normal' : 'Looks suspicious'} ·{' '}
                  {l.reward > 0 ? '+1' : '−1'} reward
                </p>
              </div>
              <button className="button" onClick={() => undo(l.id, l.name)}>
                Undo lesson
              </button>
            </div>
          ))}
          {h.recent.length > 5 && (
            <button className="text-btn inset" onClick={() => show(rows >= h.recent.length ? 5 : rows + 10)}>
              {rows >= h.recent.length ? 'Show fewer' : 'Show more lessons'}
            </button>
          )}
        </div>
      )}
    </Panel>
  )
}

export function EnginePage() {
  const { system: s, revision, confirm, refresh, notify, overview: o, change } = useApp()
  const { value: r, error } = useData<Report>('learning', revision, 10000)
  const decisions = r?.decisions || 0
  const [allLabels, setAll] = useState(false)
  const forget = (key: string, ts: number) =>
    confirm({
      title: 'Withdraw this decision and its lesson?',
      text:
        'Remove ' +
        key +
        ' from your decision lists and recalculate learning without this example. Alerts and temporary blocks that depended on it will close.',
      button: 'Withdraw decision',
      action: async () => {
        await api('list', { key, choice: 'remove', ts })
        notify('Decision and lesson withdrawn')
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
          detail={
            s.config.learning && s.config.ai && s.config.capture
              ? 'Learning from local flows'
              : 'Baseline paused'
          }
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
          <Control
            name="appChecks"
            description={
              <>
                {s.config.capture && s.config.programs && s.config.ai && s.config.intel
                  ? 'Check verified local programs as they connect, up to 256 MiB each. Review only.'
                  : 'Requires monitoring, app identification, database matching and AI detection.'}
                {(s.config.appChecks || s.desktop.filesChecked > 0 || s.desktop.filesSkipped > 0) && (
                  <span className="app-check-counts">
                    {count(s.desktop.filesChecked)} checked · {count(s.desktop.fileWarnings)} warnings ·{' '}
                    {count(s.desktop.filesSkipped)} skipped this session
                  </span>
                )}
              </>
            }
          />
          <Sensitivity />
        </Panel>
        {r && <Scorecard report={r} />}
      </div>
      {r?.adaptive && <ContinuousLearning report={r} />}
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
                  <IconButton label="Withdraw decision and lesson" onClick={() => forget(l.key, l.ts)}>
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
          Your reviews help prioritize similar alerts. The agreement score measures how often NetScope
          predicted your decision. It can't measure threats the app missed.{' '}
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
function ImportLog({ close }: { close: () => void }) {
  const { refresh } = useApp()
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
          description="Follow new alerts in the selected local file. Log records alone cannot trigger automatic blocks."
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
export function SettingsPage() {
  const { system: s } = useApp()
  return (
    <div className="vertical">
      <div className="split">
        <Panel
          title="Network activity"
          className="settings-block"
          aside={<Activity size={18} className="accent" />}
        >
          <Control
            name="capture"
            description={
              s.config.autoBlock
                ? 'Turn off protection before pausing this PC’s monitoring.'
                : 'Check this PC’s Windows network activity.'
            }
          />
          <Control
            name="programs"
            description="Show the app, process ID and local executable path with each connection. Paths are kept in encrypted history and omitted from CSV exports."
          />
          <Control
            name="ids"
            description={
              s.idsInput ? 'Read new alerts from your selected log.' : 'Choose a file in IDS logs to begin.'
            }
          />
          <Control
            name="dns"
            description="Match addresses with possible names from the Windows DNS cache. No new lookups are sent."
          />
          <HistoryControl />
        </Panel>
        <Panel
          title="Threat detection"
          className="settings-block"
          aside={<ShieldCheck size={18} className="accent" />}
        >
          <Control
            name="autoBlock"
            description="Use Windows events and temporary rules. Pausing releases NetScope restrictions."
          />
          <Control name="intel" description="Check activity against the local threat database." />
          <Control
            name="refresh"
            description="Download complete IP and domain lists over HTTPS. Your traffic is never included."
          />
          <div className="panel-foot">
            <span>{s.feedStatus.message}</span>
            <button className="inline-action" onClick={() => go('library')}>
              Library <ArrowRight size={14} />
            </button>
          </div>
        </Panel>
      </div>
      <Panel title="Local learning" className="settings-block" aside={<Rewind />}>
        <Control name="ai" description="Look for unusual patterns and rank alerts for review." />
        <Control
          name="learning"
          description="Learn which apps, services and peers usually appear together."
        />
        <Control
          name="feedback"
          description="Adapt predictions from the alerts you mark safe or confirm as threats."
        />
        <Sensitivity />
        <div className="panel-foot">
          <span>Your NetScope lock and Windows account protect saved data.</span>
          <button className="inline-action" onClick={() => go('ai')}>
            Learning details <ArrowRight size={14} />
          </button>
        </div>
      </Panel>
      <AuditLog />
      <div className="desktop-version">NetScope Desktop · 1.2.3 · Windows x64</div>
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
      <Guide title="Start here" icon={<Activity />}>
        <p>
          Unlock NetScope to open the network overview. Select a connection to see the app, endpoints and
          evidence. In Applications, search by name or folder and select the folder icon for file details.
          Some short-lived or protected processes have no available path.
        </p>
        <p>
          Enable protection to ask Windows for temporary filtering and connection events. You may see a
          Windows approval prompt each time you open NetScope with protection enabled. If you decline,
          monitoring continues with TCP snapshots.
        </p>
        <button className="inline-action" onClick={() => go('firewall')}>
          Open protection <ArrowRight size={14} />
        </button>
      </Guide>
      <Guide title="Locking and access" icon={<ShieldCheck />}>
        <p>
          Use the padlock by Settings to lock the window. After the first unlock, monitoring and approved
          sharing continue while locked. Closing the app stops them. Opening it again requires your PIN or
          password.
        </p>
        <p>
          There’s no recovery code. Windows administrators control installation and removal. This app cannot
          prevent a user from stopping their own process. Each Windows account keeps its own encrypted
          records.
        </p>
      </Guide>
      <Guide title="Pair Windows PCs" icon={<Network />}>
        <p>
          Open Devices on each PC. On a trusted Wi-Fi or Ethernet network, find the other PC by its short
          NetScope ID. Choose which PC will manage the other. Compare all eight digits and confirm the roles
          on both screens. Never approve an unexpected request.
        </p>
        <p>
          After pairing, the manager sees app names and counts. Select Grant beside an app on the sharing PC
          before its manager can pause new connections. Turn on Windows protection there for pauses. Allow
          releases only that paired restriction.
        </p>
        <p>
          Windows Public networks stay excluded unless you trust that specific network in Discovery settings.
          Keep both PCs open after unlocking. Firewalls or guest isolation may prevent pairing. NetScope does
          not change these settings.
        </p>
        <button className="inline-action" onClick={() => go('devices')}>
          Review paired devices <ArrowRight size={14} />
        </button>
      </Guide>
      <Guide title="What gets checked" icon={<Network />}>
        <p>
          Windows events cover TCP connects and accepts plus UDP activity over IPv4 and IPv6. A UDP flow is
          grouped by app process, endpoints and direction until 30 seconds of inactivity. Adapter counters
          provide total volume. No packet content is read.
        </p>
        <p>
          Snapshots every two seconds fill in active TCP connections and estimate direction. Brief connections
          can escape snapshots. Windows can delay or drop events. The Protection page shows available sources
          and loss counters. No monitor can guarantee that every attempt is reported.
        </p>
        <p>
          Open threats shows pending and confirmed alerts in the selected time range. Active blocks shows
          automatic rules NetScope is enforcing now, regardless of that range. Choose either number to inspect
          it. Windows denial reports can come from any firewall policy.
        </p>
        <p>
          Mark safe closes matching alerts and releases matching automatic blocks. Closing a report alone
          removes it from open counts without changing protection. History keeps what happened at the time. A
          rule can expire while an alert still needs review.
        </p>
      </Guide>
      <Guide title="Automatic protection" icon={<ShieldCheck />}>
        <p>
          A confirmed threat or two distinct connections from the same app to a listed public IP and TCP
          service within two minutes can start a ten-minute block. A list over 72 hours old cannot authorize
          automatic list-based blocks. New or unusual behavior alone goes to review.
        </p>
        <p>
          Windows blocks new matching opens. An already connected session may continue. Automatic protection
          excludes local addresses, startup peers, missing app identities, Windows system locations and common
          management, tunnel and DNS services. UDP remains alert-only in automatic mode.
        </p>
        <p>
          NetScope remembers corroborated threats for up to 24 hours while the listing remains valid. Undo
          releases the rule and stops it from returning for this session. Mark safe prevents future automatic
          blocks for that decision. Edit or remove entries under Decision lists.
        </p>
      </Guide>
      <Guide title="Only allow approved connections" icon={<ListChecks />}>
        <p>
          In Traffic log, check one or more rows. The checkbox by Time selects the page. You can extend the
          selection across pages, up to 500 records. New traffic keeps arriving while the table is paused.
          Choose Approve connections or Approve entire apps, review the matches and confirm.
        </p>
        <p>
          A connection approval covers the same remote IP, direction, TCP or UDP and service port across apps.
          For incoming requests this is the port on this PC. An entire app covers all addresses and ports at
          that exact file path, including any replacement at that location. You can also check several rows in
          Applications or use Choose app for an installed executable.
        </p>
        <p>
          In Protection, search the saved list and remove any selections you no longer want. Up to 256
          approvals are saved on this PC. They apply automatically in the directions you restrict. Changes
          take effect immediately after a trial has been confirmed. Saving an approval leaves an inactive
          switch off. Threat blocks, device pauses and other Windows policies still apply.
        </p>
        <p>
          Use Preview impact to compare the current TCP table with your approvals without changing access.
          Select an app group to review its traffic. Unverified connections need a closer look. The preview
          cannot predict new activity, UDP, or the effect of other Windows policies.
        </p>
        <p>
          Unapproved connections can stop immediately, including DNS, VPNs, remote access and Internet access.
          Loopback stays available. Test from the local PC. Press Keep on within 30 seconds or the restriction
          is released. Turn off or close NetScope at any time to release it. Restrictions never restart
          automatically.
        </p>
      </Guide>
      <Guide title="Learning and privacy" icon={<BrainCircuit />}>
        <p>
          Typical activity builds a baseline. Your reviews adjust which alerts get highlighted. Possible UDP
          replies are checked without adding temporary reply ports as new services. A trusted decision does
          not override approved-only restrictions.
        </p>
        <p>
          NetScope encrypts connection and IDS history on this PC. It keeps up to 30 days, 100,000 records or
          64 MiB. Use Clear history in Settings to erase these records. It saves aggregate patterns, reviewed
          examples, settings, remembered threats and approvals under your Windows account. Use AI learning to
          reset the model. Use Protection and Decision lists to remove saved rules separately.
        </p>
        <p>
          When enabled, network updates retrieve the full HaGeZi lists from GitHub. The file library and known
          issue catalog are bundled snapshots. Keep your antivirus and system updates enabled.
        </p>
      </Guide>
      <Guide title="IDS logs" icon={<RadioTower />}>
        <p>
          Choose a local Snort or Suricata file to follow new alerts, or import an earlier log. Imported
          entries do not run commands, start scans or authorize automatic firewall rules.
        </p>
        <button className="inline-action" onClick={() => go('ids')}>
          Open IDS logs <ArrowRight size={14} />
        </button>
      </Guide>
    </div>
  )
}
