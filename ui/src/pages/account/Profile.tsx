import { useEffect, useState, type FormEvent } from 'react'
import { ErrorNotice, Field, Loading, Notice, PageHead, Panel, Spinner } from '../../components/ui'
import { useAction, useLoad, useSession } from '../../lib/hooks'
import { selfCaller, XrpcError, type Caller } from '../../lib/xrpc'

// app.bsky.actor.profile: the profile every atproto app shows. Its limits.
const COLLECTION = 'app.bsky.actor.profile'
const NAME_GRAPHEMES = 64
const BIO_GRAPHEMES = 256
const IMAGE_MAX_BYTES = 1_000_000
const IMAGE_TYPES = ['image/png', 'image/jpeg']

type BlobRef = { $type: 'blob'; ref: { $link: string }; mimeType: string; size: number }
type ProfileRecord = { displayName?: string; description?: string; avatar?: BlobRef; banner?: BlobRef; [k: string]: unknown }
type Loaded = { value: ProfileRecord; cid?: string }

// The lexicon counts graphemes; code points are the fallback where Intl.Segmenter is missing.
type Segmenter = { segment: (s: string) => Iterable<unknown> }
const segmenter: Segmenter | undefined =
  'Segmenter' in Intl ? new (Intl as unknown as { Segmenter: new () => Segmenter }).Segmenter() : undefined
const graphemes = (s: string) => (segmenter ? [...segmenter.segment(s)] : [...s]).length

const blobUrl = (did: string, ref: BlobRef) =>
  `/xrpc/com.atproto.sync.getBlob?did=${encodeURIComponent(did)}&cid=${encodeURIComponent(ref.ref.$link)}`

async function loadProfile(caller: Caller, did: string): Promise<Loaded> {
  try {
    const r = await caller.call('com.atproto.repo.getRecord', { params: { repo: did, collection: COLLECTION, rkey: 'self' } })
    return { value: r.value ?? {}, cid: r.cid }
  } catch (e) {
    if (e instanceof XrpcError && e.error === 'RecordNotFound') return { value: {} }
    throw e
  }
}

/**
 * A picked image as the profile can hold it: PNG or JPEG under 1 MB. Anything else is drawn
 * onto a canvas no larger than `maxW` x `maxH` and saved as JPEG, stepping the quality down
 * until it fits.
 */
async function fitImage(file: File, maxW: number, maxH: number): Promise<Blob> {
  if (IMAGE_TYPES.includes(file.type) && file.size <= IMAGE_MAX_BYTES) return file
  const bmp = await createImageBitmap(file)
  const scale = Math.min(1, maxW / bmp.width, maxH / bmp.height)
  const canvas = document.createElement('canvas')
  canvas.width = Math.round(bmp.width * scale)
  canvas.height = Math.round(bmp.height * scale)
  canvas.getContext('2d')!.drawImage(bmp, 0, 0, canvas.width, canvas.height)
  bmp.close()
  for (const q of [0.9, 0.8, 0.7, 0.6, 0.5]) {
    const out = await new Promise<Blob | null>((res) => canvas.toBlob(res, 'image/jpeg', q))
    if (out && out.size <= IMAGE_MAX_BYTES) return out
  }
  throw new Error("That image is too large even after shrinking it. Try a smaller one.")
}

/** An image choice: unchanged, removed, or a new file (with a preview URL). */
type ImageEdit = { kind: 'keep' } | { kind: 'remove' } | { kind: 'new'; blob: Blob; preview: string }

export function Profile() {
  const s = useSession()!
  return (
    <>
      <PageHead title="Profile" desc="Your name, bio and pictures. Every app on the network shows these, not just this one." />
      <ProfileEditor did={s.did} caller={selfCaller} />
    </>
  )
}

/** The profile of `did`, read and written through `caller` (a character's, on the Characters page). */
export function ProfileEditor({ did, caller }: { did: string; caller: Caller }) {
  const load = useLoad(() => loadProfile(caller, did), [did, caller])
  return (
    <>
      <ErrorNotice error={load.error} />
      {load.data ? <ProfileForm did={did} caller={caller} loaded={load.data} onSaved={load.reload} /> : !load.error && <Loading />}
    </>
  )
}

function ProfileForm({ did, caller, loaded, onSaved }: { did: string; caller: Caller; loaded: Loaded; onSaved: () => void }) {
  const v = loaded.value
  const [name, setName] = useState(v.displayName ?? '')
  const [bio, setBio] = useState(v.description ?? '')
  const [avatar, setAvatar] = useState<ImageEdit>({ kind: 'keep' })
  const [banner, setBanner] = useState<ImageEdit>({ kind: 'keep' })
  const [saved, setSaved] = useState(false)

  // the previews' object URLs go when they're replaced or the form goes
  useEffect(() => () => void (avatar.kind === 'new' && URL.revokeObjectURL(avatar.preview)), [avatar])
  useEffect(() => () => void (banner.kind === 'new' && URL.revokeObjectURL(banner.preview)), [banner])

  const nameLen = graphemes(name)
  const bioLen = graphemes(bio)
  const tooLong = nameLen > NAME_GRAPHEMES || bioLen > BIO_GRAPHEMES

  const save = useAction(async () => {
    const image = async (edit: ImageEdit, current?: BlobRef) => {
      if (edit.kind === 'keep') return current
      if (edit.kind === 'remove') return undefined
      return (await caller.upload(edit.blob)).blob as BlobRef
    }
    // everything else on the record (pronouns, website, pinned post, labels...) stays as it was
    const record: ProfileRecord = { ...v, $type: COLLECTION }
    const set = (k: keyof ProfileRecord, val: unknown) => {
      if (val === undefined || val === '') delete record[k]
      else record[k] = val
    }
    set('displayName', name.trim())
    set('description', bio.trim())
    set('avatar', await image(avatar, v.avatar))
    set('banner', await image(banner, v.banner))
    if (!record.createdAt) record.createdAt = new Date().toISOString()
    // swapRecord: refuse to overwrite a change made elsewhere since this page loaded
    await caller.call('com.atproto.repo.putRecord', {
      body: { repo: did, collection: COLLECTION, rkey: 'self', record, swapRecord: loaded.cid },
    })
    setAvatar({ kind: 'keep' })
    setBanner({ kind: 'keep' })
    setSaved(true)
    onSaved()
  })

  const submit = (e: FormEvent) => {
    e.preventDefault()
    setSaved(false)
    void save.run()
  }

  return (
    <form onSubmit={submit} className="stack">
      {saved && <Notice kind="ok">Profile saved.</Notice>}
      {save.error instanceof XrpcError && save.error.error === 'InvalidSwap' ? (
        <Notice kind="warn">Your profile changed somewhere else while this page was open. Reload to see it, then make your changes again.</Notice>
      ) : (
        <ErrorNotice error={save.error} />
      )}
      <Panel title="Pictures" id="pictures">
        <ImagePicker
          label="Profile photo"
          hint="Shown as a circle. PNG or JPEG; larger pictures are shrunk to fit."
          current={v.avatar && blobUrl(did, v.avatar)}
          edit={avatar}
          onChange={setAvatar}
          round
          max={[1000, 1000]}
        />
        <ImagePicker
          label="Banner"
          hint="Shown wide across the top of your profile, about 3 to 1."
          current={v.banner && blobUrl(did, v.banner)}
          edit={banner}
          onChange={setBanner}
          max={[3000, 1000]}
        />
      </Panel>
      <Panel title="About you" id="about">
        <Field label="Display name" hint={`${nameLen} of ${NAME_GRAPHEMES}`}>
          <input type="text" value={name} onChange={(e) => setName(e.target.value)} aria-invalid={nameLen > NAME_GRAPHEMES || undefined} />
        </Field>
        <Field label="Bio" hint={`${bioLen} of ${BIO_GRAPHEMES}`}>
          <textarea rows={4} value={bio} onChange={(e) => setBio(e.target.value)} aria-invalid={bioLen > BIO_GRAPHEMES || undefined} />
        </Field>
      </Panel>
      <div className="row">
        <button type="submit" className="btn primary" disabled={save.busy || tooLong}>
          {save.busy && <Spinner />}
          Save profile
        </button>
      </div>
    </form>
  )
}

function ImagePicker({
  label,
  hint,
  current,
  edit,
  onChange,
  round,
  max,
}: {
  label: string
  hint: string
  current?: string
  edit: ImageEdit
  onChange: (e: ImageEdit) => void
  round?: boolean
  max: [number, number]
}) {
  const [error, setError] = useState<unknown>()
  const shown = edit.kind === 'new' ? edit.preview : edit.kind === 'remove' ? undefined : current
  const pick = async (file?: File) => {
    setError(undefined)
    if (!file) return
    try {
      const blob = await fitImage(file, ...max)
      onChange({ kind: 'new', blob, preview: URL.createObjectURL(blob) })
    } catch (e) {
      setError(e)
    }
  }
  return (
    <Field label={label} hint={hint}>
      <div className="row" style={{ alignItems: 'center', gap: 14 }}>
        {shown ? (
          <img
            src={shown}
            alt=""
            style={{
              width: round ? 72 : 216,
              height: 72,
              objectFit: 'cover',
              borderRadius: round ? '50%' : 8,
              background: 'var(--bg-2, #eee)',
            }}
          />
        ) : (
          <span className="muted small">None</span>
        )}
        <input type="file" accept="image/*" onChange={(e) => void pick(e.target.files?.[0])} />
        {shown && (
          <button type="button" className="btn sm" onClick={() => onChange({ kind: 'remove' })}>
            Remove
          </button>
        )}
        {edit.kind !== 'keep' && (
          <button type="button" className="btn sm" onClick={() => onChange({ kind: 'keep' })}>
            Undo
          </button>
        )}
      </div>
      <ErrorNotice error={error} />
    </Field>
  )
}
