import { useEffect, useState, type ReactNode } from 'react'
import { RecoveryKeyExplainer, RecoveryKeyPicker, type RecoveryKeyChoice } from '../../components/RecoveryKey'
import { ErrorNotice, Field, Loading, Notice, PageHead, Panel, Spinner } from '../../components/ui'
import { useAction, useLoad, useSession } from '../../lib/hooks'
import { acall } from '../../lib/xrpc'

type PlcData = { rotationKeys: string[]; serverKeys: string[]; recoveryKey: string | null }

const here = location.host

/** Whether a key the account's owner holds ranks ahead of this server's own
 * (its rotation key and its operator's recovery key). */
function hasOwnKey(d: PlcData): boolean {
  const first = d.rotationKeys[0]
  return first !== undefined && !d.serverKeys.includes(first) && first !== d.recoveryKey
}

// Set when a sign-in completes on this page (not an OAuth sign-in for an app,
// which goes back to the app): the next view offers a recovery key first.
const JUST_SIGNED_IN = 'vlpds.justSignedIn'
// "Not now" there: not asked again at sign-in in this browser for a while
const SNOOZE = 'vlpds.recoveryKeyPrompt'
const SNOOZE_MS = 30 * 86_400_000

export function markSignedIn() {
  try {
    sessionStorage.setItem(JUST_SIGNED_IN, '1')
  } catch {
    /* no storage: no step */
  }
}

function justSignedIn(): boolean {
  try {
    return sessionStorage.getItem(JUST_SIGNED_IN) === '1'
  } catch {
    return false
  }
}

function clearSignedIn() {
  try {
    sessionStorage.removeItem(JUST_SIGNED_IN)
  } catch {
    /* nothing to clear */
  }
}

function snoozed(did: string): boolean {
  try {
    const at = Number(localStorage.getItem(`${SNOOZE}:${did}`))
    return !!at && Date.now() - at < SNOOZE_MS
  } catch {
    return false
  }
}

function snooze(did: string) {
  try {
    localStorage.setItem(`${SNOOZE}:${did}`, String(Date.now()))
  } catch {
    /* it asks again next time */
  }
}

/**
 * Right after signing in on the account page: with no key of the account's
 * own ahead of this server's, "Protect your identity" before the page asked
 * for; otherwise (or after "Not now", or once added) `children`. Keys are
 * managed later in the Security page's Recovery key section.
 */
export function AfterSignIn({ children }: { children: ReactNode }) {
  const [pending, setPending] = useState(justSignedIn)
  if (!pending) return <>{children}</>
  const finish = () => {
    clearSignedIn()
    setPending(false)
  }
  return <ProtectIdentity onFinish={finish} />
}

function ProtectIdentity({ onFinish }: { onFinish: () => void }) {
  const s = useSession()!
  const data = useLoad<PlcData>(() => acall('vlpds.identity.getPlcData'), [])
  const d = data.data
  const [choice, setChoice] = useState<RecoveryKeyChoice>({ status: 'empty' })
  const [rotationKeys, setRotationKeys] = useState<string[]>()
  const [code, setCode] = useState('')
  const [added, setAdded] = useState(false)

  // nothing to ask (a key already, snoozed, or not on PLC here): carry on
  const skip = !!data.error || (!!d && (hasOwnKey(d) || snoozed(s.did)))
  useEffect(() => {
    if (skip) onFinish()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [skip])

  const request = useAction(async () => {
    if (!d || choice.status !== 'ready') return
    const key = choice.didKey
    await acall('com.atproto.identity.requestPlcOperationSignature', { method: 'POST' })
    setRotationKeys([key, ...d.rotationKeys.filter((k) => k !== key)])
  })
  const apply = useAction(async () => {
    if (!rotationKeys) return
    const { operation } = await acall('com.atproto.identity.signPlcOperation', { body: { token: code.trim(), rotationKeys } })
    await acall('com.atproto.identity.submitPlcOperation', { body: { operation } })
    setAdded(true)
  })
  const notNow = () => {
    snooze(s.did)
    onFinish()
  }

  if (!d || skip) return <Loading />
  return (
    <>
      <PageHead
        title="Protect your identity"
        desc={
          <>
            You're signed in as @{s.handle}. Your account has no recovery key of its own yet, so today only {here} can change your identity.{' '}
            <RecoveryKeyExplainer server={here} />
          </>
        }
      />
      <Panel title="Add a recovery key">
        {added ? (
          <>
            <Notice kind="ok">Your recovery key is added. It is now first in line.</Notice>
            <button type="button" className="btn primary" onClick={onFinish}>
              Continue
            </button>
          </>
        ) : rotationKeys ? (
          <form
            onSubmit={(e) => {
              e.preventDefault()
              apply.run()
            }}
          >
            <Notice>To add your key, enter the code we just emailed you.</Notice>
            <ErrorNotice error={apply.error} />
            <Field label="Code from your email" hint="It looks like ABCDE-12345.">
              <input type="text" name="plc-token" value={code} onChange={(e) => setCode(e.target.value)} autoComplete="one-time-code" spellCheck={false} required autoFocus />
            </Field>
            <div className="row end">
              <button type="button" className="btn" onClick={notNow}>
                Not now
              </button>
              <button className="btn primary" disabled={apply.busy}>
                {apply.busy && <Spinner />}
                Add recovery key
              </button>
            </div>
          </form>
        ) : (
          <>
            <RecoveryKeyPicker onChange={setChoice} />
            <ErrorNotice error={request.error} />
            <div className="row end">
              <button type="button" className="btn" onClick={notNow}>
                Not now
              </button>
              <button type="button" className="btn primary" disabled={choice.status !== 'ready' || request.busy} onClick={() => request.run()}>
                {request.busy && <Spinner />}
                Continue
              </button>
            </div>
          </>
        )}
      </Panel>
    </>
  )
}
