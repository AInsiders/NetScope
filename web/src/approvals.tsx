import { useEffect, useState } from 'react'
import { createPortal } from 'react-dom'
import { AppWindow, Check, Info, ListChecks, RadioTower, ShieldCheck, Trash2, X } from 'lucide-react'
import { api, count, message, useApp, type Approval, type Flow } from './data'
import { ErrorBox, IconButton, Modal, Spinner } from './ui'
import './approvals.css'

type Request =
  | { kind: 'file'; picker: string }
  | { kind: 'apps' | 'connections'; events: number[] }
  | { kind: 'remove'; remove: string[] }
type Summary = {
  kind: Request['kind']
  mode: string
  selected: number
  count: number
  capacity: number
  changes: number
  existing: number
  duplicate: number
  skipped: number
  live: number
  rows: (Approval & { count: number; existing: boolean; flagged: number; live: boolean })[]
  omissions: { reason: string; count: number }[]
  problem?: string
  token: string
  saved: boolean
}

export const approvalLimit = 500
export function selectable(e: Flow) {
  return (
    e.id > 0 &&
    ['Windows events', 'TCP table', 'Windows firewall'].includes(e.iface) &&
    ['inbound', 'outbound'].includes(e.direction) &&
    ['TCP', 'UDP'].includes(e.transport) &&
    !!e.remote &&
    !e.remote.startsWith('127.') &&
    e.remote !== '::1' &&
    e.remote !== '0.0.0.0' &&
    e.remote !== '::' &&
    e.network?.area !== 'device' &&
    e.port > 0 &&
    e.port <= 65535
  )
}

export function selectableApp(e: Flow) {
  return e.id > 0 && e.pid > 4 && !!e.program && ['Windows events', 'TCP table'].includes(e.iface)
}
export function useSelection<T>(key: (row: T) => string, onStart?: () => void) {
  const [selection, set] = useState<Map<string, T>>(new Map())
  const { notify } = useApp()
  const selected = Array.from(selection.values())
  function toggle(rows: T[], checked: boolean) {
    const next = new Map(selection)
    for (const row of rows) {
      if (checked) next.set(key(row), row)
      else next.delete(key(row))
    }
    if (next.size > approvalLimit) {
      notify('Choose up to 500 records at a time. Narrow the list using search or filters.', true)
      return
    }
    if (!selection.size && next.size) onStart?.()
    set(next)
  }
  return {
    selected,
    has: (row: T) => selection.has(key(row)),
    marked: (rows: T[]) => rows.reduce((n, r) => n + Number(selection.has(key(r))), 0),
    clear: () => set(new Map()),
    toggle,
  }
}
export function SelectBox({
  label,
  onChange,
  checked,
  partial = false,
  disabled = false,
  hint,
}: {
  label: string
  onChange: (value: boolean) => void
  checked: boolean
  partial?: boolean
  disabled?: boolean
  hint?: string
}) {
  return (
    <label
      className={'select-check' + (disabled ? ' unavailable' : '')}
      title={hint || label}
      onClick={(e) => e.stopPropagation()}
      onKeyDown={(e) => e.stopPropagation()}
    >
      <input
        aria-label={label}
        type="checkbox"
        checked={checked}
        disabled={disabled}
        ref={(el) => {
          if (el) el.indeterminate = partial && !checked
        }}
        onChange={(e) => onChange(e.currentTarget.checked)}
      />
    </label>
  )
}

export function ApprovalReview({
  request,
  close,
  done,
}: {
  request: Request
  close: () => void
  done: () => void
}) {
  const { notify, refresh } = useApp()
  const [summary, setSummary] = useState<Summary>()
  const [error, fail] = useState('')
  const [busy, wait] = useState(false)
  const [retry, reload] = useState(0)
  const remove = request.kind === 'remove'
  const apps = request.kind === 'apps' || request.kind === 'file'
  const one = request.kind === 'file' || (request.kind === 'apps' && request.events.length === 1)
  const title = remove
    ? 'Remove saved approvals?'
    : apps
      ? one
        ? 'Approve entire app?'
        : 'Approve entire apps?'
      : 'Approve connections?'
  const size = summary?.changes || 0
  const subject = apps ? 'app' : remove ? 'approval' : 'connection'
  const saveText = (remove ? 'Remove ' : 'Approve ') + count(size) + ' ' + subject + (size === 1 ? '' : 's')
  useEffect(() => {
    const cancel = new AbortController()
    fail('')
    setSummary(undefined)
    api<Summary>('approvals', request, cancel.signal)
      .then((v) => {
        if (!cancel.signal.aborted) setSummary(v)
      })
      .catch((e) => {
        if (!cancel.signal.aborted) fail(message(e))
      })
    return () => cancel.abort()
  }, [request, retry])
  async function save() {
    if (!summary?.changes || summary.problem || busy || error) return
    wait(true)
    try {
      const result = await api<Summary>('approvals', { ...request, confirm: true, token: summary.token })
      if (!result.saved) throw new Error('The change was not confirmed. Check Protection.')
      notify(
        (remove ? 'Removed ' : 'Saved ') +
          count(result.changes) +
          (result.changes === 1 ? ' approval' : ' approvals') +
          (result.live
            ? ' · ' + count(result.live) + (remove ? ' revoked now' : ' applied now')
            : remove
              ? ''
              : ' · Ready for approved-only mode'),
      )
      refresh()
      done()
    } catch (e) {
      fail(message(e))
      refresh()
    } finally {
      wait(false)
    }
  }
  return createPortal(
    <Modal
      wide
      title={title}
      eyebrow="Approved-only access"
      onClose={() => {
        if (!busy) close()
      }}
      footer={
        <>
          <button className="button push" onClick={close} disabled={busy}>
            {summary && !size ? 'Done' : 'Cancel'}
          </button>
          {error ? (
            request.kind === 'file' ? null : (
              <button className="button" disabled={busy} onClick={() => reload(retry + 1)}>
                Review again
              </button>
            )
          ) : (
            !!size && (
              <button
                className={'button ' + (remove ? 'destructive' : 'primary')}
                disabled={!!summary?.problem || busy}
                onClick={save}
              >
                {busy ? <Spinner /> : remove ? <Trash2 size={15} /> : <Check size={15} />}
                {saveText}
              </button>
            )
          )}
        </>
      }
    >
      <div className="approval-review">
        {error && <ErrorBox>{error}</ErrorBox>}
        {!summary && !error && (
          <div className="approval-loading" role="status">
            <Spinner />
            Checking the selected records…
          </div>
        )}
        {summary && (
          <>
            <div className="scope-intro">
              {remove ? <Trash2 size={20} /> : apps ? <AppWindow size={20} /> : <RadioTower size={20} />}
              <div>
                <strong>
                  {remove
                    ? 'Stop automatically approving these matches'
                    : apps
                      ? 'Any address and port for each verified app'
                      : 'Only the connection patterns below'}
                </strong>
                <p>
                  {remove
                    ? 'This removes the saved permissions. Other matching permissions still apply.'
                    : apps
                      ? 'Covers the executable at the exact path shown, including local network and Internet requests. A replacement file at this path also inherits access.'
                      : 'Matches the same remote IP, direction, protocol and service port for any app. For incoming requests the service port is on this PC. A different source port still matches.'}
                </p>
              </div>
            </div>
            <div className="approval-numbers">
              <span>
                <b>{count(summary.selected)}</b>selected
              </span>
              <span className="positive">
                <b>{count(size)}</b>
                {remove ? 'to remove' : 'new approvals'}
              </span>
              {!remove && (
                <>
                  <span>
                    <b>{count(summary.existing)}</b>already saved
                  </span>
                  <span>
                    <b>{count(summary.duplicate)}</b>duplicates
                  </span>
                  <span className={summary.skipped ? 'attention' : ''}>
                    <b>{count(summary.skipped)}</b>skipped
                  </span>
                </>
              )}
            </div>
            {summary.problem && <ErrorBox>{summary.problem}</ErrorBox>}
            {summary.omissions.map((o) => (
              <p key={o.reason} className="approval-skip">
                {count(o.count)} skipped · {o.reason}
              </p>
            ))}
            {summary.rows.length > 0 && (
              <div className="approval-matches" tabIndex={0} aria-label="Permissions in this review">
                {summary.rows.map((v) => (
                  <div className="permission-preview" key={v.id}>
                    {v.app ? <AppWindow size={17} /> : <RadioTower size={17} />}
                    <div>
                      <strong>
                        <bdi>{v.title}</bdi>
                      </strong>
                      <small dir="ltr">
                        <bdi>{v.description}</bdi>
                        {v.app ? ' · all ports' : ''}
                      </small>
                      {v.flagged > 0 && (
                        <small className="attention">
                          {count(v.flagged)} open alert{v.flagged === 1 ? '' : 's'} · approving access leaves
                          the alert open
                        </small>
                      )}
                    </div>
                    <div className="match-count">
                      <span>
                        {v.existing
                          ? 'Saved'
                          : remove
                            ? 'Remove'
                            : v.live && !summary.problem
                              ? 'Apply now'
                              : 'New'}
                      </span>
                      {v.count > 1 && <small>{count(v.count)} records</small>}
                    </div>
                  </div>
                ))}
              </div>
            )}
            {!size && (
              <strong className="approval-empty">
                {summary.existing ? 'No new permissions needed.' : 'No eligible matches in this selection.'}
              </strong>
            )}
            {!!size && !summary.problem && (
              <div className="approval-usage">
                <ShieldCheck size={16} />
                <div>
                  {summary.mode ? (
                    <strong>
                      {summary.mode === 'both' ? 'Incoming and outgoing' : 'Incoming only'} ·{' '}
                      {count(summary.live)}{' '}
                      {remove ? 'will be removed immediately' : 'will apply immediately'}
                    </strong>
                  ) : (
                    <strong>Approved-only mode is off</strong>
                  )}
                  <p>
                    {summary.mode
                      ? remove
                        ? 'New connections may be denied as soon as you confirm.'
                        : summary.mode === 'inbound'
                          ? 'Outgoing permissions are saved for Both directions.'
                          : 'Matching future connections will pass the approved-only check automatically.'
                      : remove
                        ? 'This removes the selected permissions from your saved list.'
                        : 'These permissions apply automatically when you use approved-only mode. Saving them leaves the switch off.'}{' '}
                    Threat blocks, device pauses and Windows policies still apply.
                  </p>
                </div>
              </div>
            )}
            <div className="approval-capacity">
              {count(summary.count)} of {count(summary.capacity)} saved permissions in use
            </div>
          </>
        )}
      </div>
    </Modal>,
    document.body,
  )
}
export function ApprovalSelection({
  ids,
  apps,
  clear,
  canApproveApps = true,
  canApproveConnections = true,
  expand,
  expanding = false,
}: {
  ids: number[]
  apps?: boolean
  clear: () => void
  canApproveApps?: boolean
  canApproveConnections?: boolean
  expand?: { label: string; run: () => void }
  expanding?: boolean
}) {
  const { system: s } = useApp()
  const [request, review] = useState<Request>()
  const disabled = s.desktop.starting || !!s.desktop.trialUntil
  if (!ids.length) return null
  return (
    <div className="approval-selection" role="region" aria-label="Selected records">
      <div>
        <strong aria-live="polite">{count(ids.length)} selected</strong>
        {expand && (
          <button className="extend-selection" disabled={expanding} onClick={expand.run}>
            {expanding ? <Spinner /> : null}
            {expand.label}
          </button>
        )}
        <button className="text-btn" onClick={clear}>
          <X size={14} />
          Clear selection
        </button>
      </div>
      <div>
        {expanding ? (
          <span role="status" className="muted small">
            Selecting records…
          </span>
        ) : disabled ? (
          <span className="muted small">Finish the protection request or trial to edit approvals.</span>
        ) : (
          <>
            {!apps && canApproveConnections && (
              <button className="button primary" onClick={() => review({ kind: 'connections', events: ids })}>
                <ListChecks size={16} />
                Approve connections
              </button>
            )}
            {canApproveApps && s.config.programs && (
              <button
                className={'button' + (apps || !canApproveConnections ? ' primary' : '')}
                onClick={() => review({ kind: 'apps', events: ids })}
              >
                <AppWindow size={16} />
                Approve entire {ids.length === 1 ? 'app' : 'apps'}
              </button>
            )}
          </>
        )}
      </div>
      {request && (
        <ApprovalReview
          request={request}
          close={() => review(undefined)}
          done={() => {
            review(undefined)
            clear()
          }}
        />
      )}
    </div>
  )
}

export function ChooseApp({ disabled = false, inline = false }: { disabled?: boolean; inline?: boolean }) {
  const { system: s, notify } = useApp()
  const [request, review] = useState<Request>()
  const [opening, set] = useState(false)
  async function choose() {
    if (opening || disabled) return
    set(true)
    try {
      const picked = await api<{ kind: string; picker?: string }>('desktop', {
        action: 'choose-app',
        confirm: true,
      })
      if (picked.kind === 'file' && picked.picker) review({ kind: 'file', picker: picked.picker })
    } catch (e) {
      notify(message(e), true)
    } finally {
      set(false)
    }
  }
  return (
    <>
      <button
        className={inline ? 'inline-action' : 'button'}
        onClick={choose}
        disabled={opening || disabled || s.desktop.starting || !!s.desktop.trialUntil}
      >
        {opening ? <Spinner /> : <AppWindow size={15} />}
        {inline ? 'Choose an installed app' : 'Choose app'}
      </button>
      {request && (
        <ApprovalReview request={request} close={() => review(undefined)} done={() => review(undefined)} />
      )}
    </>
  )
}

export function ApproveApp({
  id,
  name,
  iconOnly = false,
  approved = false,
}: {
  id: number
  name: string
  iconOnly?: boolean
  approved?: boolean
}) {
  const [request, review] = useState<Request>()
  const { system: s } = useApp()
  const disabled = s.desktop.starting || !!s.desktop.trialUntil || !id
  return (
    <span className="app-grant" onClick={(e) => e.stopPropagation()} onKeyDown={(e) => e.stopPropagation()}>
      {iconOnly ? (
        <IconButton
          label={(approved ? 'Already approved · ' : 'Approve entire app · ') + name}
          disabled={disabled}
          onClick={(e) => {
            e.stopPropagation()
            review({ kind: 'apps', events: [id] })
          }}
        >
          {approved ? <Check size={17} className="positive" /> : <ShieldCheck size={17} />}
        </IconButton>
      ) : (
        <button className="button" disabled={disabled} onClick={() => review({ kind: 'apps', events: [id] })}>
          {approved ? <Check size={16} /> : <ShieldCheck size={16} />}
          {approved ? 'Already approved' : 'Approve entire app'}
        </button>
      )}
      {request && (
        <ApprovalReview request={request} close={() => review(undefined)} done={() => review(undefined)} />
      )}
    </span>
  )
}

export function ApprovalButtons({ e }: { e: Flow }) {
  const { system: s } = useApp()
  const [request, review] = useState<Request>()
  if (e.id <= 0 || !['Windows events', 'TCP table', 'Windows firewall'].includes(e.iface)) return null
  const disabled = s.desktop.starting || !!s.desktop.trialUntil
  const eligible = selectable(e)
  const app = selectableApp(e) && s.config.programs
  if (!eligible && !app) return null
  return (
    <section className="approval-drawer">
      <h3>Automatic approvals</h3>
      <p>
        {disabled
          ? 'Finish the current protection request or trial to edit approvals.'
          : 'Allow future matches in approved-only mode. You can review the exact scope before saving.'}
      </p>
      <div className="button-group">
        {eligible && (
          <button
            className="button"
            disabled={disabled}
            onClick={() => review({ kind: 'connections', events: [e.id] })}
          >
            <ListChecks size={15} />
            Approve connection
          </button>
        )}
        {app ? <ApproveApp id={e.id} name={e.program} /> : <ChooseApp disabled={disabled} inline />}
      </div>
      {request && (
        <ApprovalReview request={request} close={() => review(undefined)} done={() => review(undefined)} />
      )}
    </section>
  )
}

export function SavedApprovals({ pending }: { pending: boolean }) {
  const { system: s } = useApp()
  const [search, filter] = useState('')
  const [request, review] = useState<Request>()
  const items = s.desktop.approvals
  const disabled = pending || s.desktop.starting || !!s.desktop.trialUntil
  const pick = useSelection<Approval>((x) => x.id)
  const shown = items.filter((x) =>
    (x.title + ' ' + x.description).toLowerCase().includes(search.trim().toLowerCase()),
  )
  const n = pick.marked(shown)
  const countPicked = pick.selected.length
  return (
    <>
      <div className="approval-title" id="approval-list">
        <strong>Approved · {count(items.length)}</strong>
        <ChooseApp disabled={disabled} />
      </div>
      <p className="approval-picker-scope">
        Choose an app to review access for all addresses and ports. You can also select connections in the
        Traffic log.
      </p>
      {items.length > 0 && (
        <div className="manage-approvals">
          <SelectBox
            label="Select all visible approvals"
            disabled={!shown.length || disabled}
            checked={!!shown.length && n === shown.length}
            partial={n > 0}
            onChange={(v) => pick.toggle(shown, v)}
          />
          <input
            aria-label="Search approvals"
            placeholder="Search saved permissions"
            value={search}
            onChange={(e) => {
              filter(e.currentTarget.value)
              pick.clear()
            }}
          />
          {countPicked > 0 && (
            <button
              disabled={disabled}
              className="button"
              onClick={() => review({ kind: 'remove', remove: pick.selected.map((x) => x.id) })}
            >
              <Trash2 size={14} />
              Remove {countPicked}
            </button>
          )}
        </div>
      )}
      <div className="approval-list">
        {!shown.length ? (
          <div className="empty-approved">
            <Info size={19} />
            <span>
              {items.length
                ? 'No matching approvals.'
                : 'Choose an installed app or select connections in the traffic log.'}
            </span>
          </div>
        ) : (
          shown.map((a) => (
            <div className="approval-row" key={a.id}>
              <SelectBox
                label={'Select approval for ' + a.title + ' · ' + a.description}
                checked={pick.has(a)}
                disabled={disabled}
                onChange={(v) => pick.toggle([a], v)}
              />
              {a.app ? <AppWindow size={17} /> : <RadioTower size={17} />}
              <div>
                <strong>
                  <bdi>{a.title}</bdi>
                  {a.app && <span className="whole-app-label">Entire app</span>}
                </strong>
                <small dir="ltr" title={a.description}>
                  {a.description}
                </small>
              </div>
              <IconButton
                label={'Remove approval for ' + a.title + ' · ' + a.description}
                disabled={disabled}
                onClick={() => review({ kind: 'remove', remove: [a.id] })}
              >
                <Trash2 size={16} />
              </IconButton>
            </div>
          ))
        )}
      </div>
      {request && (
        <ApprovalReview
          request={request}
          close={() => review(undefined)}
          done={() => {
            review(undefined)
            pick.clear()
          }}
        />
      )}
    </>
  )
}
