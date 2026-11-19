'use client'

import { useEffect, useState } from 'react'

type Supplement = { scan_id: string; domain: string; observed_at: string; status: string; findings: unknown[] }

export function EvidenceSupplement({ scanId }: { scanId: string }) {
  const endpoint = '/api/scan/' + encodeURIComponent(scanId) + '/evidence'
  const [saved, setSaved] = useState<Supplement | null>(null)
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState(true)
  const [file, setFile] = useState<File | null>(null)
  useEffect(() => {
    const abort = new AbortController()
    fetch(endpoint, { cache: 'no-store', signal: abort.signal }).then(async response => {
      if (response.status === 404) return
      if (!response.ok) throw Error()
      const data = await response.json()
      if (!abort.signal.aborted) setSaved(data)
    }).catch(() => {
      if (!abort.signal.aborted) setMessage('Unable to retrieve imported evidence.')
    }).finally(() => { if (!abort.signal.aborted) setBusy(false) })
    return () => abort.abort()
  }, [endpoint])

  async function submit() {
    if (!file || busy) return
    if (file.size > 16384) { setMessage('Choose a JSON capture of 16 KiB or less.'); return }
    setBusy(true)
    try {
      const response = await fetch(endpoint, { method: 'PUT', body: file, headers: { 'Content-Type': 'application/json' } })
      if (!response.ok) {
        setMessage(response.status === 409 ? 'A different capture is already attached.' :
          response.status === 403 ? 'The target requires explicit import approval.' : 'Capture import failed.')
        return
      }
      setSaved(await response.json())
      setMessage('')
    } catch { setMessage('Capture upload failed.') }
    finally { setBusy(false) }
  }

  return <details className="mb-5 rounded-md border border-line p-4">
    <summary>Imported evidence supplement</summary>
    {saved ? <p className="mt-3">
      {saved.domain} · captured {saved.observed_at} · {saved.status} coverage · {saved.findings.length} findings.
      {' '}<a href={endpoint + '?pdf=true'} download>Download supplement PDF</a>
    </p> : <div className="mt-3 grid gap-2">
      <label>Authorized JSON capture (16 KiB maximum)
        <input type="file" accept="application/json,.json" onChange={e => setFile(e.target.files?.[0] ?? null)} />
      </label>
      <button type="button" disabled={busy || !file} onClick={submit}>Attach capture to this scan</button>
    </div>}
    <p role="status">{message}</p>
  </details>
}
