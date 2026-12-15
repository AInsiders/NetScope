import {
  useEffect,
  useRef,
  useState,
  type ReactNode,
  type ButtonHTMLAttributes,
  type CSSProperties,
} from 'react'
import {
  ArrowDownLeft,
  ArrowUpRight,
  Check,
  ChevronDown,
  ChevronRight,
  Clipboard,
  Globe2,
  LoaderCircle,
  Monitor,
  ShieldAlert,
  X,
} from 'lucide-react'
import { capitalize, country, message, titles, useApp, type ToggleKey } from './data'

const flags = import.meta.glob<string>('../node_modules/flag-icons/flags/4x3/*.svg', {
  eager: true,
  query: '?url',
  import: 'default',
})
export function Flag({ code }: { code: string }) {
  const img = flags['../node_modules/flag-icons/flags/4x3/' + code.toLowerCase() + '.svg']
  return img ? (
    <img className="flag" src={img} alt={code} title={country(code)} />
  ) : (
    <Globe2 size={15} className="monitor" aria-label="Remote endpoint" />
  )
}
export function Endpoint({ ip, code, local }: { ip: string; code: string; local: boolean }) {
  return (
    <span className="endpoint" title={ip}>
      {local ? <Monitor size={16} className="monitor" aria-label="Local device" /> : <Flag code={code} />}
      <span>{ip}</span>
    </span>
  )
}
export function Direction({ value }: { value: string }) {
  return (
    <span className={'direction ' + value}>
      {value === 'inbound' ? <ArrowDownLeft /> : value === 'outbound' ? <ArrowUpRight /> : <ChevronRight />}
      {capitalize(value)}
    </span>
  )
}
export function Badge({ value, children }: { value: string; children?: ReactNode }) {
  const names: Record<string, string> = {
    matched: 'Rule match',
    ai: 'AI',
    safe: 'Safe',
    threat: 'Threat',
    reviewed: 'Reviewed',
    resolved: 'Resolved',
  }
  return (
    <span className={'badge ' + value}>
      <i />
      {children || names[value] || capitalize(value)}
    </span>
  )
}
export function IconButton({
  label,
  children,
  className = '',
  ...rest
}: { label: string; children: ReactNode } & ButtonHTMLAttributes<HTMLButtonElement>) {
  return (
    <button type="button" aria-label={label} title={label} className={'icon-button ' + className} {...rest}>
      {children}
    </button>
  )
}
export function Toggle({
  checked,
  onChange,
  label,
  disabled = false,
}: {
  checked: boolean
  onChange: (value: boolean) => void
  label: string
  disabled?: boolean
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      title={label + (checked ? ' on' : ' off')}
      disabled={disabled}
      className="switch"
      onClick={() => onChange(!checked)}
    >
      <span />
    </button>
  )
}
export function Control({
  name,
  description,
  short,
}: {
  name: ToggleKey
  description?: ReactNode
  short?: boolean
}) {
  const { system: s, change, busy } = useApp()
  return (
    <div className={'control' + (short ? ' quick' : '')}>
      <div>
        <span>{titles[name]}</span>
        {description && <p>{description}</p>}
      </div>
      <Toggle
        label={titles[name]}
        checked={s.config[name]}
        disabled={
          busy ||
          s.desktop.starting ||
          ((name === 'capture' || name === 'programs') && s.config.autoBlock) ||
          (name === 'appChecks' &&
            !s.config.appChecks &&
            !(s.config.capture && s.config.programs && s.config.ai && s.config.intel)) ||
          (name === 'autoBlock' &&
            !s.config.autoBlock &&
            (!s.config.capture || !s.config.programs || !!s.desktop.saveIssue)) ||
          (name === 'ids' && !s.idsInput)
        }
        onChange={(v) => change({ [name]: v })}
      />
    </div>
  )
}
export function Select({
  value,
  onChange,
  options,
  label,
  icon,
  className = '',
  disabled,
}: {
  value: string
  onChange: (s: string) => void
  options: string[][]
  label: string
  icon?: ReactNode
  className?: string
  disabled?: boolean
}) {
  return (
    <span className={'select ' + className + (icon ? ' has-icon' : '')}>
      {icon}
      <select
        aria-label={label}
        disabled={disabled}
        value={value}
        onChange={(e) => onChange(e.currentTarget.value)}
      >
        {options.map(([key, text]) => (
          <option key={key} value={key}>
            {text}
          </option>
        ))}
      </select>
      <ChevronDown size={14} className="select-chevron" />
    </span>
  )
}
export function Modal({
  children,
  title,
  onClose,
  eyebrow,
  wide,
  drawer,
  footer,
}: {
  children: ReactNode
  title: string
  onClose: () => void
  eyebrow?: string
  wide?: boolean
  drawer?: boolean
  footer?: ReactNode
}) {
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const node = ref.current!
    node.showModal()
    return () => node.close()
  }, [])
  return (
    <dialog
      ref={ref}
      aria-label={title}
      className={(wide ? 'wide ' : '') + (drawer ? 'drawer' : '')}
      onCancel={(e) => {
        e.preventDefault()
        onClose()
      }}
      onClick={(e) => {
        if (e.target === ref.current) onClose()
      }}
    >
      <div className="modal-base">
        <header className="modal-top">
          <div>
            {eyebrow && <div className="eyebrow">{eyebrow}</div>}
            <h2>{title}</h2>
          </div>
          <IconButton label="Close" onClick={onClose}>
            <X size={18} />
          </IconButton>
        </header>
        <div className="modal-content">{children}</div>
        {footer && <footer className="modal-footer">{footer}</footer>}
      </div>
    </dialog>
  )
}
export function ErrorBox({ children }: { children: ReactNode }) {
  return (
    <div className="error-box" role="alert">
      <ShieldAlert size={17} />
      <span>{children}</span>
    </div>
  )
}
export function Empty({ icon, title, children }: { icon: ReactNode; title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <span>{icon}</span>
      <h3>{title}</h3>
      {children && <div>{children}</div>}
    </div>
  )
}
export function Spinner() {
  return <LoaderCircle className="spin" size={17} />
}
export function Info({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="info-row">
      <span>{label}</span>
      <div>{children}</div>
    </div>
  )
}
export function Copy({ text }: { text: string }) {
  const [ok, setOK] = useState(false)
  const { notify } = useApp()
  return (
    <IconButton
      label={ok ? 'Copied' : 'Copy ' + text}
      className="copy"
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text)
          setOK(true)
          setTimeout(() => setOK(false), 1500)
        } catch (e) {
          notify(message(e), true)
        }
      }}
    >
      {ok ? <Check size={14} /> : <Clipboard size={14} />}
    </IconButton>
  )
}
export function Panel({
  title,
  children,
  aside,
  className = '',
  style,
}: {
  title: ReactNode
  children: ReactNode
  aside?: ReactNode
  className?: string
  style?: CSSProperties
}) {
  return (
    <section style={style} className={'panel ' + className}>
      <div className="panel-heading">
        <h2>{title}</h2>
        {aside}
      </div>
      {children}
    </section>
  )
}
