import { useState } from 'react'
import { AppWindow, Check, Clipboard, FileSearch, FolderOpen, RefreshCw } from 'lucide-react'
import { api, bytes, dateTime, message, useApp, useData } from './data'
import { ErrorBox, IconButton, Info, Spinner } from './ui'

type AppFileCheck = {
  title: string
  detail: string
  found: boolean
  test: boolean
  sha256: string
  limited: boolean
  assessment?: { title: string; detail: string; review: boolean }
}
type Source = {
  program: string
  pid: number
  started?: number
  path?: string
  folder?: string
  state: string
  reason?: string
  direction: string
  iface: string
  observed: number
  services?: string[]
  file?: {
    product?: string
    description?: string
    company?: string
    version?: string
    size: number
    modified: number
  }
}

function contextFor(program: string) {
  const name = program.toLowerCase()
  if (/^(chrome|msedge|msedgewebview2|firefox|opera|brave|vivaldi|arc|zen|waterfox|browser)\.exe$/.test(name))
    return 'A browser can share one process across tabs, extensions and background tasks. Windows identifies the process only.'
  if (name === 'svchost.exe')
    return 'A service host can run several Windows services. The connection alone cannot identify the individual service.'
  if (
    /^(pwsh|powershell|python[\d.]*w?|node|javaw?|dotnet|rundll32|wscript|cscript|cmd|dllhost)\.exe$/.test(
      name,
    )
  )
    return 'This program can run other code. The connection alone cannot identify the script, document or library that requested it.'
  return ''
}

export function ConnectionSource({ id }: { id: number }) {
  const { revision, system } = useApp()
  const [retry, reload] = useState(0)
  const [busy, wait] = useState(false)
  const [copied, copiedPath] = useState(false)
  const [issue, report] = useState('')
  const [checked, result] = useState<AppFileCheck>()
  const inspect = async () => {
    wait(true)
    report('')
    result(undefined)
    try {
      result(await api<AppFileCheck>('app-check', { id, confirm: true }))
    } catch (err) {
      report(message(err))
      reload((n) => n + 1)
    } finally {
      wait(false)
    }
  }
  const enabled = system.config.programs
  const {
    value: v,
    error,
    loading,
  } = useData<Source>(enabled ? 'app-source?id=' + id : null, revision + retry)
  if (!enabled) return <p className="muted">Application identification is off in Settings.</p>
  if (error) return <ErrorBox>{error}</ErrorBox>
  if (!v)
    return (
      <div className="inline">
        <Spinner /> Looking up the local app…
      </div>
    )
  const role =
    v.iface === 'Windows firewall'
      ? 'Local app in denial report'
      : v.iface === 'TCP table'
        ? 'Local app · inferred ' + v.direction
        : v.direction === 'inbound'
          ? 'Receiving app on this PC'
          : 'Sending app on this PC'
  const context = contextFor(v.program)
  const f = v.file
  const refresh = () => {
    result(undefined)
    report('')
    reload((n) => n + 1)
  }
  const showFile = async () => {
    wait(true)
    report('')
    try {
      await api('app-folder', { id, confirm: true })
    } catch (e) {
      report(message(e))
      reload((n) => n + 1)
    } finally {
      wait(false)
    }
  }
  const copyPath = async () => {
    if (!v.path) return
    try {
      await navigator.clipboard.writeText(v.path)
      report('')
      copiedPath(true)
      setTimeout(() => copiedPath(false), 1800)
    } catch {
      report('Select the file path above and press Ctrl+C to copy it.')
    }
  }
  return (
    <section className="source-card" aria-label="Application details">
      <div className="source-heading">
        <span className="source-glyph">
          <AppWindow size={20} />
        </span>
        <div>
          <div className="eyebrow">{role}</div>
          <h3>
            <bdi>{v.program || 'App unidentified'}</bdi>
          </h3>
        </div>
        <IconButton label="Refresh app details" onClick={refresh} disabled={busy || loading}>
          <RefreshCw size={15} />
        </IconButton>
      </div>
      <div className="source-status">
        {v.pid > 0 && <span>PID {v.pid}</span>}
        {v.path && <span className={v.state === 'Running' ? 'live-source' : ''}>{v.state}</span>}
        {f?.product && <bdi>{f.product}</bdi>}
      </div>
      {v.path && (
        <>
          <code dir="ltr" aria-label="Executable path">
            {v.path}
          </code>
          <div className="source-actions">
            {f && (
              <button className="button" onClick={showFile} disabled={busy}>
                {busy ? <Spinner /> : <FolderOpen size={16} />} Show in folder
              </button>
            )}
            {f &&
              id > 0 &&
              v.pid > 4 &&
              v.iface !== 'Windows firewall' &&
              f.size > 0 &&
              f.size <= 256 * 1024 * 1024 && (
                <button className="button" onClick={inspect} disabled={busy}>
                  <FileSearch size={16} /> Check app
                </button>
              )}
            <button className="button" onClick={copyPath}>
              {copied ? <Check size={15} /> : <Clipboard size={15} />} {copied ? 'Copied' : 'Copy path'}
            </button>
          </div>
        </>
      )}
      {issue && <ErrorBox>{issue}</ErrorBox>}
      {checked && (
        <div
          className={
            'app-check-feedback ' +
            ((checked.found && !checked.test) || checked.assessment?.review ? 'warning' : '')
          }
          role="status"
        >
          <strong>{checked.assessment?.title || checked.title}</strong>
          <p>{checked.assessment?.detail || checked.detail}</p>
          <p>
            {checked.limited ? 'Fingerprint only. ' : ''}Checked the file on disk. No app was started or
            blocked.
          </p>
          <details>
            <summary>SHA-256 fingerprint</summary>
            <code>{checked.sha256}</code>
          </details>
        </div>
      )}
      {f && f.size > 256 * 1024 * 1024 && <p>This file exceeds the 256 MiB limit for local app checks.</p>}
      {v.reason && <p>{v.reason}</p>}
      {context && <p>{context}</p>}
      {!!v.services?.length && (
        <details>
          <summary>Services currently in this process ({v.services.length})</summary>
          <ul>
            {v.services.map((name) => (
              <li key={name}>
                <bdi>{name}</bdi>
              </li>
            ))}
          </ul>
        </details>
      )}
      {(v.path || !!v.started) && (
        <details>
          <summary>Process and file details</summary>
          <div className="info-group">
            <Info label="Observed">{dateTime(v.observed)}</Info>
            {v.started && <Info label="Process started">{dateTime(v.started)}</Info>}
            {v.folder && (
              <Info label="Folder">
                <bdi>{v.folder}</bdi>
              </Info>
            )}
            {f?.description && (
              <Info label="Description">
                <bdi>{f.description}</bdi>
              </Info>
            )}
            {f?.company && (
              <Info label="Company">
                <bdi>{f.company}</bdi>
              </Info>
            )}
            {f?.version && (
              <Info label="File version">
                <bdi>{f.version}</bdi>
              </Info>
            )}
            {f && <Info label="File size">{bytes(f.size, true)}</Info>}
            {f && f.modified > 0 && <Info label="File modified">{dateTime(f.modified)}</Info>}
          </div>
          {f && (
            <p>
              The file supplies its own product and company information. NetScope hasn’t verified a publisher
              signature.
            </p>
          )}
        </details>
      )}
    </section>
  )
}
