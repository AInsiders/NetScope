import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { ArrowRight, LockKeyhole, ShieldCheck, ShieldAlert } from 'lucide-react'
import { api, message, setSessionToken, clearNavigation } from './data'
import { ErrorBox, IconButton, Spinner } from './ui'

type Session = { setup: boolean; locked: boolean; wait: number; token?: string }

export function LockButton() {
  return (
    <IconButton
      label="Lock NetScope"
      onClick={() => {
        void api('lock', {}).catch(() => undefined)
        window.dispatchEvent(new Event('netscope-locked'))
      }}
    >
      <LockKeyhole size={17} />
    </IconButton>
  )
}

// Mount no dashboard components until the in-process server has authenticated
// this renderer. The session is intentionally absent from cookies and storage.
export function AccessGate({ children }: { children: ReactNode }) {
  const [session, set] = useState<Session>()
  const [problem, report] = useState('')
  const [busy, wait] = useState(false)
  const [pin, choosePin] = useState(true)
  const [caps, warn] = useState(false)
  const secret = useRef<HTMLInputElement>(null),
    repeat = useRef<HTMLInputElement>(null)
  const version = useRef(0)
  const reload = async (clear = true) => {
    const generation = ++version.current
    if (clear) report('')
    try {
      const res = await api<Session>('session')
      if (generation === version.current) set(res)
    } catch (err) {
      if (generation === version.current) report(message(err))
    }
  }
  useEffect(() => {
    const lock = () => {
      ++version.current
      setSessionToken('')
      set({ setup: false, locked: true, wait: 0 })
      report('')
      warn(false)
      wait(false)
      clearNavigation()
      void reload()
    }
    clearNavigation()
    window.addEventListener('netscope-locked', lock)
    void reload()
    return () => {
      ++version.current
      window.removeEventListener('netscope-locked', lock)
    }
  }, [])
  const open = session?.locked === false
  useEffect(() => {
    if (!open) return
    let disposed = false,
      checking = false
    const verify = async () => {
      if (checking || disposed) return
      checking = true
      let locked = true
      try {
        locked = (await api<Session>('session')).locked
      } catch {
        /* fail closed */
      } finally {
        checking = false
      }
      if (!disposed && locked) window.dispatchEvent(new Event('netscope-locked'))
    }
    const tick = setInterval(verify, 3500)
    window.addEventListener('focus', verify)
    return () => {
      disposed = true
      clearInterval(tick)
      window.removeEventListener('focus', verify)
    }
  }, [open])
  useEffect(() => {
    if (!session?.wait) return
    const tick = setTimeout(() => set((v) => (v ? { ...v, wait: Math.max(0, v.wait - 1) } : v)), 1000)
    return () => clearTimeout(tick)
  }, [session])
  const setup = !!session?.setup
  const digits = setup && pin
  if (open) return <>{children}</>
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (busy || !session || session.wait > 0 || !secret.current) return
    const first = secret.current.value
    const confirm = repeat.current?.value || ''
    if (setup) {
      if (digits && !/^[0-9]{12}$/.test(first)) {
        report('Enter exactly 12 digits.')
        return
      }
      if (!digits && (Array.from(first).length < 13 || Array.from(first).length > 256 || !first.trim())) {
        report('Enter a password with 13 to 256 characters.')
        return
      }
      if (first !== confirm) {
        report('The two entries don’t match. Try again.')
        repeat.current?.select()
        return
      }
    }
    wait(true)
    report('')
    const generation = ++version.current
    secret.current.value = ''
    if (repeat.current) repeat.current.value = ''
    try {
      const res = await api<Session>('unlock', { setup, secret: first, confirm })
      if (generation !== version.current) return
      if (!res.token || res.locked) throw new Error('NetScope could not verify the session.')
      setSessionToken(res.token)
      set({ setup: false, locked: false, wait: 0 })
    } catch (err) {
      if (generation === version.current) {
        report(message(err))
        await reload(false)
        setTimeout(() => secret.current?.focus(), 0)
      }
    } finally {
      wait(false)
    }
  }
  const field = (again: boolean) => (
    <label className="lock-field">
      {again ? 'Confirm ' : ''}
      {setup ? (digits ? '12-digit PIN' : 'Password') : 'PIN or password'}
      <input
        key={String(digits) + String(again)}
        type="password"
        ref={again ? repeat : secret}
        required
        inputMode={digits ? 'numeric' : 'text'}
        maxLength={digits ? 12 : 512}
        autoComplete="off"
        spellCheck={false}
        autoCorrect="off"
        autoCapitalize="none"
        disabled={busy}
        autoFocus={!again}
        onKeyUp={(e) => warn(e.getModifierState('CapsLock'))}
        onChange={() => {
          if (problem) report('')
        }}
      />
    </label>
  )
  return (
    <main className="lock-stage">
      <section className="access-card" aria-labelledby="lock-heading">
        <div className="lock-identity">
          <img src="/netscope.svg" alt="" />
          NetScope
          <span>
            <LockKeyhole size={13} />
            {setup ? 'Setup' : 'Locked'}
          </span>
        </div>
        <h1 id="lock-heading">
          {!session ? 'Checking access' : setup ? 'Protect this PC' : 'Unlock NetScope'}
        </h1>
        {!session ? (
          problem ? (
            <>
              <ErrorBox>{problem}</ErrorBox>
              <button className="button" onClick={() => void reload()}>
                Try again
              </button>
            </>
          ) : (
            <Spinner />
          )
        ) : (
          <>
            <p className="access-description">
              {setup
                ? 'An administrator sets one lock for this PC. You’ll need it every time you open NetScope.'
                : 'Enter this PC’s NetScope PIN or password to view activity and manage protection.'}
            </p>
            {setup && (
              <div className="segmented lock-choice" aria-label="Lock type">
                {['12-digit PIN', 'Password'].map((s, i) => (
                  <button
                    key={s}
                    type="button"
                    disabled={busy}
                    aria-pressed={pin === (i === 0)}
                    className={pin === (i === 0) ? 'chosen' : ''}
                    onClick={() => {
                      choosePin(i === 0)
                      report('')
                    }}
                  >
                    {s}
                  </button>
                ))}
              </div>
            )}
            <form className="lock-form" autoComplete="off" onSubmit={submit}>
              {field(false)}
              {setup && (
                <>
                  {!pin && <small>Use 13 to 256 characters. Spaces are allowed.</small>}
                  {field(true)}
                  <div className="lock-advice">
                    <ShieldAlert size={17} />
                    <span>
                      <b>No recovery option.</b> If you forget this secret, you lose access to your saved
                      data. Windows will ask the administrator to approve setup.
                    </span>
                  </div>
                </>
              )}
              {caps && <small role="status">Caps Lock is on</small>}
              {problem && <ErrorBox>{problem}</ErrorBox>}
              <button
                className="button primary lock-submit"
                type="submit"
                disabled={busy || session.wait > 0}
              >
                {session.wait > 0
                  ? 'Try again in ' + session.wait + 's'
                  : busy
                    ? setup
                      ? 'Waiting for Windows…'
                      : 'Checking…'
                    : setup
                      ? 'Set lock and continue'
                      : 'Unlock'}
                {!busy && !session.wait && <ArrowRight size={17} />}
              </button>
            </form>
          </>
        )}
        <div className="lock-privacy">
          <ShieldCheck size={15} />
          Verified locally on this PC
        </div>
      </section>
    </main>
  )
}
