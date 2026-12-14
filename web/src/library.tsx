import { useEffect, useRef, useState, type FormEvent } from 'react'
import {
  ArrowRight,
  BookOpen,
  ChevronLeft,
  ChevronRight,
  ChevronDown,
  Database,
  FileSearch,
  Fingerprint,
  GlobeLock,
  Info as InfoIcon,
  Network,
  Search,
  ShieldAlert,
  ShieldCheck,
  CircleAlert,
  LoaderCircle,
  Bug,
  FileLock2,
  X,
} from 'lucide-react'
import { api, count, dateTime, go, message, useApp, useData, type Params } from './data'
import { Badge, Copy, Empty, ErrorBox, IconButton, Info, Modal, Panel, Select, Spinner, Toggle } from './ui'
import { InfoCard } from './visuals'

type Snapshot = {
  snapshot: string
  files: number
  domains: number
  addresses: number
  families: number
  malware: number
  issues: number
  kinds: Record<string, number>
  cisaVersion: string
  updated: number
  fresh: boolean
  sampleHash: string
  sampleHost: string
}
type Lookup = {
  key: string
  found: boolean
  title: string
  source: string
  detail: string
  test: boolean
  choice: string
}
type Item = {
  name: string
  id?: string
  source: string
  count?: number
  platforms?: string[]
  aliases?: string[]
  tags?: string[]
  vendor?: string
  product?: string
  updated?: string
  ransomware?: boolean
}
type Section = 'families' | 'malware' | 'issues'
type Results = { records: Item[]; total: number }
const sections: [Section, string][] = [
  ['families', 'File families'],
  ['malware', 'Malware profiles'],
  ['issues', 'Known issues'],
]
const colors = ['var(--teal)', 'var(--blue)', 'var(--purple)', 'var(--orange)', 'var(--red)', '#56cced']
const formats = ['Win32', 'Win64', '.NET', 'APK', 'PDF', 'ELF']
const digest = async (f: File) => {
  if (f.size > 256 * 1024 * 1024)
    throw new Error('Choose a file up to 256 MiB. For larger files, enter the SHA-256 digest.')
  if (!window.crypto.subtle)
    throw new Error('Local hashing is unavailable in this browser. Enter a SHA-256 digest instead.')
  const b = await window.crypto.subtle.digest('SHA-256', await f.arrayBuffer())
  return Array.from(new Uint8Array(b), (v) => v.toString(16).padStart(2, '0')).join('')
}

function LookupForm({ db, initial }: { db: Snapshot; initial: string }) {
  const { system: s, change, busy } = useApp()
  const [entry, write] = useState(initial)
  const [result, show] = useState<Lookup>()
  const [error, failed] = useState('')
  const [pending, wait] = useState(false)
  const [filename, name] = useState('')
  const file = useRef<HTMLInputElement>(null)
  const check = async (target: string, f?: File) => {
    wait(true)
    failed('')
    show(undefined)
    name(f?.name || '')
    try {
      const value = f ? await digest(f) : target.trim()
      write(value)
      show(await api<Lookup>('lookup', { target: value }))
    } catch (e) {
      failed(message(e))
    } finally {
      wait(false)
    }
  }
  const submit = (e: FormEvent) => {
    e.preventDefault()
    void check(entry)
  }
  return (
    <Panel
      className="lookup-panel"
      title="Indicator lookup"
      aside={
        <span className="lookup-switch">
          Auto-detect{' '}
          <Toggle
            checked={s.config.intel}
            label="Database matching"
            disabled={busy}
            onChange={(intel) => change({ intel })}
          />
        </span>
      }
    >
      <div className="lookup-content">
        <form onSubmit={submit} className="lookup-form">
          <label className="search">
            <Search size={16} />
            <input
              value={entry}
              aria-label="IP, domain or SHA-256"
              placeholder="IP, domain or SHA-256…"
              autoComplete="off"
              spellCheck={false}
              onChange={(e) => {
                write(e.target.value)
                show(undefined)
                name('')
                failed('')
              }}
              maxLength={300}
              disabled={pending}
            />
          </label>
          <button className="button primary" disabled={pending || !entry.trim()}>
            {pending && <LoaderCircle className="spin" size={14} />}Check
          </button>
        </form>
        <div className="lookup-actions">
          {!s.demo && (
            <>
              <input
                type="file"
                ref={file}
                hidden
                aria-label="Select a local file"
                onChange={(e) => {
                  const f = e.currentTarget.files?.[0]
                  if (f) void check('', f)
                  e.currentTarget.value = ''
                }}
              />
              <button className="button" disabled={pending} onClick={() => file.current?.click()}>
                <FileSearch size={15} /> Check file
              </button>
            </>
          )}
          <button className="inline-action" disabled={pending} onClick={() => check(db.sampleHash)}>
            Try a test hash <ArrowRight size={14} />
          </button>
        </div>
        <p className="scope-hint">
          {s.demo
            ? 'Use sample data in this demo. Local file checks are available in the installed app.'
            : 'Your browser computes SHA-256 locally. Only the digest goes to your private monitor.'}
        </p>
        {error && <ErrorBox>{error}</ErrorBox>}
        {result && (
          <div className={'lookup-result ' + (result.found && !result.test ? 'hit' : '')} role="status">
            <div className="spread">
              <strong>
                {result.found ? <ShieldAlert size={16} /> : <InfoIcon size={16} />}
                {result.title}
              </strong>
              <IconButton label="Close result" onClick={() => show(undefined)}>
                <X size={15} />
              </IconButton>
            </div>
            <p>
              {filename && <b>{filename} · </b>}
              {result.source && <b>{result.source} · </b>}
              {result.detail}
            </p>
            {result.choice && (
              <div className="inline">
                <Badge value={result.choice}>
                  {result.choice === 'safe' ? 'Whitelisted' : 'Blacklisted'}
                </Badge>
                <button className="text-btn" onClick={() => go('lists')}>
                  Open decision lists
                </button>
              </div>
            )}
          </div>
        )}
      </div>
    </Panel>
  )
}

function Sources({ db, close }: { db: Snapshot; close: () => void }) {
  const { system: s } = useApp()
  return (
    <Modal
      title="Sources & updates"
      eyebrow="THREAT LIBRARY"
      onClose={close}
      footer={
        <button className="button primary" onClick={close}>
          Done
        </button>
      }
    >
      <div className="vertical detail">
        <p className="explanation">
          The built-in snapshot is dated {db.snapshot}. Matching runs on this computer. A match can be a false
          alarm. A missing entry cannot prove safety.
        </p>
        <div className="info-group">
          <Info label="File fingerprints">EMBER2024 · SHA-256</Info>
          <Info label="Domains & IPs">HaGeZi TIF</Info>
          <Info label="Network list date">{dateTime(db.updated)}</Info>
          <Info label="Last update status">{s.feedStatus.message}</Info>
          <Info label="Names & aliases">MITRE ATT&amp;CK and MISP Galaxy</Info>
          <Info label="Known exploited issues">CISA KEV · {db.cisaVersion}</Info>
        </div>
        <p className="small muted">
          In Protection mode, network lists can refresh from the publisher over HTTPS. Lists over 72 hours old
          are limited to review. File fingerprints and reference catalogs ship with each release.
        </p>
        <p className="small muted">
          Only confirmed visibility of a domain, address or file fingerprint can trigger a database match.
          Encrypted connections can hide hostnames. These records cannot identify every new variant.
        </p>
        <button
          className="inline-action"
          onClick={() => {
            close()
            go('settings')
          }}
        >
          Detection settings <ArrowRight size={15} />
        </button>
      </div>
    </Modal>
  )
}

function CatalogDetail({ item: r, close }: { item: Item; close: () => void }) {
  const issue = r.source === 'CISA KEV'
  return (
    <Modal
      title={r.name}
      eyebrow={r.source}
      onClose={close}
      footer={
        <>
          <button className="button push" onClick={close}>
            Close
          </button>
          <button
            className="button primary"
            onClick={() => go('traffic', { q: (issue ? r.id : r.name) || r.name, window: '0' })}
          >
            <Search size={15} />
            Find in activity
          </button>
        </>
      }
    >
      <div className="vertical detail">
        <div className="info-group">
          {r.id && (
            <Info label="Reference">
              <span className="address">{r.id}</span>
              <Copy text={r.id} />
            </Info>
          )}
          {r.vendor && <Info label="Vendor">{r.vendor}</Info>}
          {r.product && <Info label="Product">{r.product}</Info>}
          {r.updated && <Info label={issue ? 'In catalog since' : 'Profile updated'}>{r.updated}</Info>}
          {r.count && <Info label="File fingerprints">{count(r.count)}</Info>}
          {!!r.platforms?.length && <Info label="Platforms">{r.platforms.join(', ')}</Info>}
          {!!r.aliases?.length && <Info label="Also known as">{r.aliases.join(', ')}</Info>}
          {!!r.tags?.length && <Info label="Reported behavior">{r.tags.join(', ')}</Info>}
          {issue && <Info label="Used in ransomware">{r.ransomware ? 'Reported' : 'Unknown'}</Info>}
        </div>
        <div className="callout">
          <InfoIcon size={17} />
          {issue
            ? 'A catalog entry does not establish exposure on your device. Check the installed version and the vendor’s security updates.'
            : 'A family name helps interpret detections. Only an exact file hash identifies a matching file in this library. Confirm suspected malware with your antivirus before opening the file.'}
        </div>
      </div>
    </Modal>
  )
}
function Reader({ db }: { db: Snapshot }) {
  const [section, setSection] = useState<Section>('families')
  const [filter, choose] = useState('')
  const [input, write] = useState('')
  const [q, search] = useState('')
  const [offset, skip] = useState(0)
  const [item, select] = useState<Item>()
  const limit = 10
  useEffect(() => {
    const t = setTimeout(() => {
      search(input)
      skip(0)
    }, 200)
    return () => clearTimeout(t)
  }, [input])
  const {
    value: r,
    error,
    loading,
  } = useData<Results>(
    'catalog?' + new URLSearchParams({ section, filter, q, offset: String(offset), limit: String(limit) }),
    0,
  )
  const filters =
    section === 'families'
      ? [['', 'All formats'], ...formats.map((s) => [s, s])]
      : section === 'malware'
        ? [
            ['', 'All sources'],
            ['MITRE ATT&CK', 'MITRE ATT&CK'],
            ['MISP Galaxy', 'MISP Galaxy'],
          ]
        : [
            ['', 'All issues'],
            ['ransomware', 'Ransomware use'],
          ]
  const total = r?.total || 0
  const issue = section === 'issues'
  return (
    <section className="panel reference-panel">
      <div className="catalog-bar">
        <div className="choice-tabs" aria-label="Reference collections">
          {sections.map(([id, label]) => (
            <button
              key={id}
              aria-pressed={section === id}
              onClick={() => {
                setSection(id)
                write('')
                search('')
                skip(0)
                choose('')
              }}
            >
              {label} <span>{count(db[id])}</span>
            </button>
          ))}
        </div>
        <div className="catalog-filters">
          <label className="search">
            <Search size={15} />
            <input
              aria-label="Search catalog"
              placeholder={issue ? 'CVE, product or vendor…' : 'Search names or tags…'}
              value={input}
              maxLength={130}
              onChange={(e) => write(e.target.value)}
            />
          </label>
          <Select
            label="Filter catalog"
            value={filter}
            onChange={(value) => {
              skip(0)
              choose(value)
            }}
            options={filters}
          />
        </div>
      </div>
      {error ? (
        <ErrorBox>{error}</ErrorBox>
      ) : loading || !r ? (
        <Spinner />
      ) : !total ? (
        <Empty icon={<BookOpen />} title="No matching records">
          Try another name or change the collection.
        </Empty>
      ) : (
        <>
          <div className="catalog-head ref-line">
            <span>{issue ? 'Reference' : 'Name'}</span>
            <span>
              {section === 'families' ? 'File formats' : issue ? 'Vendor & product' : 'Also known as'}
            </span>
            <span>{section === 'families' ? 'Common behaviors' : issue ? 'Ransomware use' : 'Source'}</span>
            <span>{section === 'families' ? 'Hashes' : issue ? 'Date added' : 'Platforms'}</span>
            <span />
          </div>
          {r.records.map((v, i) => (
            <button className="ref-line ref-item" key={v.id || v.name + i} onClick={() => select(v)}>
              <span className="ref-name">
                {section === 'families' ? (
                  <Bug size={16} />
                ) : issue ? (
                  <ShieldAlert size={16} />
                ) : (
                  <BookOpen size={16} />
                )}
                <strong title={v.name}>{issue ? v.id : v.name}</strong>
              </span>
              <span className="ref-extra">
                {section === 'families'
                  ? v.platforms?.join(' · ')
                  : issue
                    ? v.vendor + ' · ' + v.product
                    : v.aliases?.join(', ') || '—'}
              </span>
              <span className="ref-tags">
                {section === 'families' ? (
                  v.tags?.slice(0, 2).map((t) => (
                    <span className="ref-tag" key={t}>
                      {t}
                    </span>
                  )) || '—'
                ) : issue ? (
                  v.ransomware ? (
                    <Badge value="high">Reported</Badge>
                  ) : (
                    'Unknown'
                  )
                ) : (
                  v.source
                )}
              </span>
              <span className={section === 'families' ? 'ref-values' : ''}>
                {v.count ? count(v.count) : issue ? v.updated : v.platforms?.join(', ') || '—'}
              </span>
              <ChevronRight size={15} />
            </button>
          ))}
        </>
      )}
      <div className="panel-foot catalog-pages">
        <span>
          {count(total ? offset + 1 : 0)}–{count(Math.min(offset + limit, total))} of {count(total)} records
        </span>
        <span className="inline">
          <IconButton
            label="Previous catalog page"
            disabled={offset === 0}
            onClick={() => skip(offset - limit)}
          >
            <ChevronLeft size={16} />
          </IconButton>
          <IconButton
            label="Next catalog page"
            disabled={offset + limit >= total}
            onClick={() => skip(offset + limit)}
          >
            <ChevronRight size={16} />
          </IconButton>
        </span>
      </div>
      {item && <CatalogDetail item={item} close={() => select(undefined)} />}
    </section>
  )
}

export function LibraryPage({ initial }: { initial: Params }) {
  const { revision, system: s } = useApp()
  const { value: db, error } = useData<Snapshot>('library', revision, 60000)
  const [sources, open] = useState(false)
  if (error) return <ErrorBox>{error}</ErrorBox>
  if (!db) return <Spinner />
  return (
    <div className="vertical library-page">
      <div className="summary">
        <InfoCard
          title="Malware hashes"
          number={count(db.files)}
          icon={<Fingerprint />}
          detail="SHA-256 fingerprints"
        />
        <InfoCard
          title="Risky domains"
          number={count(db.domains)}
          icon={<GlobeLock />}
          color="blue"
          detail="Malware, scams & phishing"
        />
        <InfoCard
          title="Flagged IPs"
          number={count(db.addresses)}
          icon={<Network />}
          color="orange"
          detail="Network indicators"
        />
        <InfoCard
          title="Known issues"
          number={count(db.issues)}
          icon={<ShieldAlert />}
          color="red"
          detail="CISA exploited vulnerabilities"
        />
      </div>
      <div className="lookup-grid">
        <LookupForm db={db} initial={initial.target || ''} />
        <Panel
          className="coverage-panel"
          title="File coverage"
          aside={
            <button className="inline-action" onClick={() => open(true)}>
              Sources &amp; updates <ChevronDown size={14} />
            </button>
          }
        >
          <div className="coverage-body">
            <div className="coverage-rail" aria-hidden>
              {formats.map((f, i) => (
                <span key={f} style={{ background: colors[i], flex: db.kinds[f] || 0 }} />
              ))}
            </div>
            <div className="coverage-numbers">
              {formats.map((f, i) => (
                <span key={f}>
                  <i style={{ background: colors[i] }} />
                  {f}
                  <b>{count(db.kinds[f] || 0)}</b>
                </span>
              ))}
            </div>
            <div className="coverage-status">
              {!s.config.intel ? (
                <>
                  <CircleAlert size={14} />
                  Matching paused
                </>
              ) : db.fresh ? (
                <>
                  <ShieldCheck size={15} />
                  Network lists · {dateTime(db.updated)}
                </>
              ) : (
                <>
                  <CircleAlert size={14} />
                  Network lists stale · review only
                </>
              )}
              <button className="text-btn" onClick={() => go('traffic', { matched: 'any', window: '0' })}>
                Matches <ArrowRight size={13} />
              </button>
            </div>
          </div>
        </Panel>
      </div>
      <Reader db={db} />
      <div className="library-foot">
        <Database size={14} /> Snapshot {db.snapshot} · File and name catalogs are reference data.{' '}
        <FileLock2 size={14} /> Lookups use the local index.
      </div>
      {sources && <Sources db={db} close={() => open(false)} />}
    </div>
  )
}
