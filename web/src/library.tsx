import { summarizeFile } from './fileFeatures'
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
  ransomware: number
  research: {
    snapshot: string
    indicators: number
    links: number
    behavior: number
    extensions: number
    notes: number
  }
  fileModel?: {
    training: number
    test: number
    malicious: number
    detected: number
    benign: number
    falseAlerts: number
    challenge: number
    challengeDetected: number
    high?: { detected: number; falseAlerts: number; challengeDetected: number }
  }
  kinds: Record<string, number>
  cisaVersion: string
  updated: number
  fresh: boolean
}
type Lookup = {
  key: string
  found: boolean
  title: string
  source: string
  detail: string
  test: boolean
  choice: string
  assessment?: { review: boolean; title: string; detail: string }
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
  notes?: string[]
  extensions?: string[]
  techniques?: string[]
}
type Section = 'families' | 'ransomware' | 'malware' | 'issues'
type Results = { records: Item[]; total: number }
const sections: [Section, string][] = [
  ['families', 'File families'],
  ['ransomware', 'Ransomware'],
  ['malware', 'Malware profiles'],
  ['issues', 'Known issues'],
]
const colors = [
  'var(--teal)',
  'var(--blue)',
  'var(--purple)',
  'var(--orange)',
  'var(--red)',
  '#56cced',
  '#a5aece',
]
const formats = ['Win32', 'Win64', '.NET', 'APK', 'PDF', 'ELF', 'Research']
function LookupForm({ initial }: { initial: string }) {
  const { system: s, change, busy } = useApp()
  const [entry, write] = useState(initial)
  const [result, show] = useState<Lookup>()
  const [error, failed] = useState('')
  const [pending, wait] = useState(false)
  const [filename, name] = useState('')
  const file = useRef<HTMLInputElement>(null)
  const [coverage, describe] = useState('')
  const check = async (target: string, f?: File) => {
    wait(true)
    failed('')
    show(undefined)
    name(f?.name || '')
    describe('')
    try {
      const input = f ? await summarizeFile(f, s.config.ai) : { target: target.trim(), shape: undefined }
      write(input.target)
      const response = await api<Lookup>('lookup', input)
      show(response)
      if (f && !response.assessment && !response.found) {
        describe(
          !s.config.ai
            ? 'Only the fingerprint was checked because AI analysis is off.'
            : !input.shape
              ? 'Only the fingerprint was checked. This file is outside the supported Windows formats.'
              : 'Only the fingerprint was checked. The local model is unavailable.',
        )
      }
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
        </div>
        <p className="scope-hint">
          {s.config.ai
            ? 'Check a file to compare its fingerprint and, for unfamiliar Windows programs, its structure. The file stays on this PC.'
            : 'Fingerprint lookup only. Turn on AI to assess unfamiliar Windows programs.'}
        </p>
        {error && <ErrorBox>{error}</ErrorBox>}
        {result && (
          <div
            className={
              'lookup-result ' + ((result.found && !result.test) || result.assessment?.review ? 'hit' : '')
            }
            role="status"
          >
            <div className="spread">
              <strong>
                {(result.found && !result.test) || result.assessment?.review ? (
                  <ShieldAlert size={16} />
                ) : (
                  <InfoIcon size={16} />
                )}
                {result.assessment?.title || result.title}
              </strong>
              <IconButton label="Close result" onClick={() => show(undefined)}>
                <X size={15} />
              </IconButton>
            </div>
            <p>
              {filename && <b>{filename} · </b>}
              {result.source && <b>{result.source} · </b>}
              {result.assessment?.detail || result.detail}
            </p>
            {coverage && <p>{coverage}</p>}
            {result.assessment && (
              <p className="small">
                No exact fingerprint match. This assessment is for review only. No permission or block
                changed.
              </p>
            )}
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
          The base snapshot is dated {db.snapshot}. The research update is dated {db.research.snapshot}.
          Matching runs on this PC. A match can be a false alarm and an unfamiliar file may still be harmful.
        </p>
        <div className="info-group">
          <Info label="File fingerprints">
            EMBER2024 and {count(db.research.indicators)} additional ESET indicators
          </Info>
          <Info label="Ransomware">
            {count(db.ransomware)} profiles · {count(db.research.extensions)} extension and{' '}
            {count(db.research.notes)} note filename entries
          </Info>
          <Info label="Behavior links">
            {count(db.research.links)} across {count(db.research.behavior)} MITRE profiles
          </Info>
          <Info label="Domains & IPs">HaGeZi TIF</Info>
          <Info label="Network list date">{dateTime(db.updated)}</Info>
          <Info label="Last update status">{s.feedStatus.message}</Info>
          <Info label="Names & aliases">MITRE ATT&amp;CK and MISP Galaxy</Info>
          <Info label="Known exploited issues">CISA KEV · {db.cisaVersion}</Info>
        </div>
        <p className="small muted">
          In Protection mode, the network lists can refresh from the publisher over HTTPS. Lists over 72 hours
          old are limited to review. File fingerprints and reference catalogs ship with each release.
        </p>
        <p className="small muted">
          Only confirmed visibility of a domain, address or file fingerprint can trigger a database match.
          Encrypted connections can hide hostnames. These records cannot identify every new variant.
        </p>
        {db.fileModel && (
          <div className="model-evaluation">
            <strong>How the Windows file check was tested</strong>
            <p>
              Trained on {count(db.fileModel.training)} file records from EMBER2024. The test used a later
              period and excluded training fingerprints.
            </p>
            <p>
              At standard sensitivity the model flagged {count(db.fileModel.detected)} of{' '}
              {count(db.fileModel.malicious)} malicious files. It also flagged{' '}
              {count(db.fileModel.falseAlerts)} of {count(db.fileModel.benign)} benign files. On a separate
              set of especially difficult cases it caught {count(db.fileModel.challengeDetected)} of{' '}
              {count(db.fileModel.challenge)}.
            </p>
            {db.fileModel.high && (
              <p>
                High sensitivity flagged {count(db.fileModel.high.detected)} malicious files,{' '}
                {count(db.fileModel.high.falseAlerts)} benign files and{' '}
                {count(db.fileModel.high.challengeDetected)} of the especially difficult cases. Your current
                setting is <b>{s.config.sensitivity}</b>.
              </p>
            )}
            <p>
              These are results on historical records. New files and files on this PC may behave differently.
              A low score cannot establish safety.
            </p>
          </div>
        )}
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
  const encryption = r.tags?.includes('File encryption for impact')
  const sensitive = r.tags?.some((t) =>
    [
      'Information theft',
      'Credential theft',
      'Input capture',
      'stealer',
      'passwordstealer',
      'Banking threats',
    ].includes(t),
  )
  const impact = r.tags?.some((t) => ['Data destruction', 'Recovery disruption'].includes(t))
  const ransom = r.ransomware && !issue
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
          {!!r.extensions?.length && <Info label="Reported extensions">{r.extensions.join(' · ')}</Info>}
          {!!r.notes?.length && <Info label="Reported note filenames">{r.notes.join(' · ')}</Info>}
          {issue && <Info label="Used in ransomware">{r.ransomware ? 'Reported' : 'Unknown'}</Info>}
        </div>
        <div className="callout">
          <InfoIcon size={17} />
          {ransom
            ? 'A name, note or extension alone cannot confirm ransomware. If files are unexpectedly changing or becoming unreadable, isolate the affected device from the network, notify your support team and keep backups disconnected.'
            : encryption || impact
              ? 'Reports link this family to damage or disruption. If files suddenly change, disconnect the affected device from the network and contact your support team. Keep backups separate.'
              : sensitive
                ? 'This family may collect private information. If you suspect exposure, contact support and secure affected accounts from a trusted device.'
                : issue
                  ? 'A catalog entry does not establish exposure on your device. Check the installed version and the vendor’s security updates.'
                  : 'A name alone cannot identify an infection. Some tools also have legitimate uses. Check the source of the program and verify unexpected activity with your security team or antivirus.'}
        </div>
        {!!r.techniques?.length && (
          <details className="linked-behaviors">
            <summary>{count(r.techniques.length)} reported MITRE ATT&amp;CK behaviors</summary>
            <p className="small muted">
              Researchers have observed these behaviors in this malware family. This list does not describe
              activity on your PC.
            </p>
            <ul>
              {r.techniques.map((v) => (
                <li key={v}>{v}</li>
              ))}
            </ul>
          </details>
        )}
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
      ? [
          ['', 'All files'],
          ['ransomware', 'Ransomware tags'],
          ['worm', 'Worms'],
          ['virus', 'Viruses'],
          ['spyware', 'Spyware'],
          ['backdoor', 'Backdoors'],
          ['passwordstealer', 'Password theft'],
          ['coinminer', 'Mining'],
          ...formats.filter((x) => x !== 'Research').map((s) => [s, s]),
        ]
      : section === 'ransomware'
        ? [
            ['', 'All ransomware'],
            ['with notes', 'With note filenames'],
            ['with extensions', 'With extensions'],
          ]
        : section === 'malware'
          ? [
              ['', 'All profiles'],
              ['mapped', 'Documented behavior'],
              ['File encryption for impact', 'File encryption'],
              ['Recovery disruption', 'Recovery disruption'],
              ['Information theft', 'Information theft'],
              ['Credential theft', 'Credential theft'],
              ['Data destruction', 'Data destruction'],
              ['Banking threats', 'Banking threats'],
              ['Remote access', 'Remote access'],
              ['Botnet', 'Botnets'],
              ['Android threats', 'Android threats'],
              ['Backdoor', 'Backdoors'],
              ['Phishing', 'Phishing'],
              ['Resource abuse', 'Resource abuse'],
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
              placeholder={
                issue
                  ? 'CVE, product or vendor…'
                  : section === 'ransomware'
                    ? 'Name, note or extension…'
                    : section === 'malware'
                      ? 'Name, behavior or ID…'
                      : 'Search names or tags…'
              }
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
            <span>
              {section === 'families'
                ? 'Common behaviors'
                : issue
                  ? 'Ransomware use'
                  : section === 'ransomware'
                    ? 'Note filenames'
                    : 'Source'}
            </span>
            <span>
              {section === 'families'
                ? 'Hashes'
                : issue
                  ? 'Date added'
                  : section === 'ransomware'
                    ? 'Extensions'
                    : 'Platforms'}
            </span>
            <span />
          </div>
          {r.records.map((v, i) => (
            <button
              className="ref-line ref-item"
              key={v.source + (v.id || v.name) + i}
              onClick={() => select(v)}
            >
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
                ) : section === 'ransomware' ? (
                  v.notes?.join(', ') || '—'
                ) : (
                  v.source
                )}
              </span>
              <span className={section === 'families' ? 'ref-values' : ''}>
                {v.count
                  ? count(v.count)
                  : issue
                    ? v.updated
                    : section === 'ransomware'
                      ? v.extensions?.join(', ') || '—'
                      : v.platforms?.join(' · ') || '—'}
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
          title="File fingerprints"
          number={count(db.files)}
          icon={<Fingerprint />}
          detail="Malware & research indicators"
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
        <LookupForm initial={initial.target || ''} />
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
        <Database size={14} /> Base {db.snapshot} · Research {db.research.snapshot} · Names are reference
        data. <FileLock2 size={14} /> Lookups use the local index.
      </div>
      {sources && <Sources db={db} close={() => open(false)} />}
    </div>
  )
}
