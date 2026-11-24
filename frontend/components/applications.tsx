'use client'

import { useEffect, useState, type FormEvent } from 'react'
import Link from 'next/link'
import { createApplication, getApplications, getScanCapabilities, recordApproval, revokeApproval, type ApplicationRecord, type ScanModuleInfo } from '@/lib/api'
import { targetHost } from '@/lib/scan-target'
import { Panel } from './ui'

export function Applications() {
  const [applications, setApplications] = useState<ApplicationRecord[]>([])
  const [modules, setModules] = useState<ScanModuleInfo[]>([])
  const [selected, setSelected] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [loaded, setLoaded] = useState(false)
  const [message, setMessage] = useState('')
  const [managedApprovals, setManagedApprovals] = useState<boolean | null>(null)
  async function refresh() {
    setError('')
    try {
      setApplications(await getApplications()); setLoaded(true)
      try { const caps = await getScanCapabilities(); setManagedApprovals(caps.requires_developer_approval === true); setModules(caps.modules) }
      catch { setModules([]); throw new Error('Unable to load assessment modules. Retry before recording approval.') }
    }
    catch (e) { setError(e instanceof Error ? e.message : 'Unable to load applications') }
  }
  useEffect(() => { void refresh() }, [])
  async function action(work: () => Promise<unknown>) {
    setBusy(true); setError(''); setMessage('')
    try { await work(); await refresh(); setMessage('Saved.') }
    catch (e) { setError(e instanceof Error ? e.message : 'Unable to save') }
    finally { setBusy(false) }
  }
  function register(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const data = new FormData(form)
    void action(async () => { const app = await createApplication({name: String(data.get('name')), domain: targetHost(String(data.get('domain'))), developer_contact: String(data.get('developer_contact'))}); setSelected(app.id); form.reset() })
  }
  function approve(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const data = new FormData(form)
    void action(async () => { await recordApproval(selected, {
      approved_by: String(data.get('approved_by')), evidence_reference: String(data.get('evidence_reference')),
      evidence_sha256: String(data.get('evidence_sha256')), operator_attested: data.get('attested') === 'on',
      modules: data.getAll('modules').map(String), starts_at: new Date(String(data.get('starts_at'))).toISOString(), expires_at: new Date(String(data.get('expires_at'))).toISOString(),
    }); form.reset() })
  }
  if (managedApprovals === null) return <main className="approval-workspace mx-auto max-w-3xl space-y-6 p-6">
    <h1 className="text-3xl font-semibold">Applications and approvals</h1>
    {error ? <p role="alert">{error} <button type="button" onClick={refresh}>Retry loading applications</button></p> : <p>Loading requirements…</p>}
  </main>
  if (!managedApprovals) return <main className="approval-workspace mx-auto max-w-3xl space-y-6 p-6">
    <h1 className="text-3xl font-semibold">New assessment</h1>
    {error && <p role="alert">{error} <button type="button" onClick={refresh}>Retry loading requirements</button></p>}
    <p>Confirm your target and start an assessment from the scan form.</p>
    <Link href="/scan/new" className="underline">Start a new scan</Link>
  </main>
  return <main className="approval-workspace mx-auto max-w-3xl space-y-6 p-6">
    <h1 className="text-3xl font-semibold">Applications and approvals</h1>
    <p>Record the developer authorization you independently retained. This is an operator attestation; ONUS does not verify a developer signature or receive the authorization document.</p>
    <Link href="/scan/new" className="underline">Start an approved assessment</Link>
    {error && <p role="alert">{error} <button type="button" onClick={refresh}>Retry loading applications</button></p>}
    {message && <p role="status">{message}</p>}
    <Panel className="p-5"><h2 className="mb-3 text-xl">Register application</h2>
      <form onSubmit={register} className="grid gap-3">
        <label>Application name<input required name="name" maxLength={160} className="block w-full rounded border border-line p-2" /></label>
        <label>Exact approved domain<input required name="domain" className="block w-full rounded border border-line p-2" /></label>
        <label>Developer contact<input required name="developer_contact" minLength={3} className="block w-full rounded border border-line p-2" /></label>
        <p className="text-sm">The domain must already be in the deployment target registry.</p>
        <button disabled={busy} className="min-h-11 rounded bg-accent px-4 text-on-accent">Register application</button>
      </form>
    </Panel>
    <Panel className="p-5"><h2 className="mb-3 text-xl">Record developer approval</h2>
      {!loaded ? <p>Loading applications…</p> : !applications.length ? <p>No applications yet. Register an application first.</p> : <form onSubmit={approve} className="grid gap-3">
        <label>Application<select required value={selected} onChange={e => setSelected(e.target.value)} className="block w-full rounded border border-line p-2"><option value="">Select application</option>{applications.map(a => <option key={a.id} value={a.id}>{a.name} ({a.domain})</option>)}</select></label>
        <label>Approved by<input required name="approved_by" maxLength={160} className="block w-full rounded border border-line p-2" /></label>
        <label>Retained authorization reference<input required name="evidence_reference" maxLength={512} className="block w-full rounded border border-line p-2" /></label>
        <label>Authorization document SHA-256<input required name="evidence_sha256" pattern="[a-fA-F0-9]{64}" minLength={64} maxLength={64} className="block w-full rounded border border-line p-2 font-mono" /></label>
        <fieldset className="grid gap-2"><legend>Approved modules</legend>{modules.map(m => <label key={m.id}><input name="modules" type="checkbox" value={m.id} /> {m.label}</label>)}</fieldset>
        <label>Starts at (your local time)<input required type="datetime-local" name="starts_at" className="block rounded border border-line p-2" /></label>
        <label>Expires at (your local time)<input required type="datetime-local" name="expires_at" className="block rounded border border-line p-2" /></label>
        <label><input required type="checkbox" name="attested" /> I retained developer authorization for this exact target, module scope and time window.</label>
        <button disabled={busy || !modules.length || !selected} className="min-h-11 rounded bg-accent px-4 text-on-accent">Record approval attestation</button>
      </form>}
    </Panel>
    {applications.map(a => <Panel key={a.id} className="p-5"><h2 className="text-xl">{a.name} — {a.domain}</h2><p>{a.developer_contact}</p>
      {!a.approvals.length && <p>No approval attestations recorded.</p>}
      {a.approvals.map(approval => <div key={approval.id} className="mt-3 break-words border-t pt-3"><p>Approved by {approval.approved_by}; {new Date(approval.starts_at).toLocaleString()} to {new Date(approval.expires_at).toLocaleString()}</p><p>Scope: {approval.modules.join(', ')}</p><p>Reference: {approval.evidence_reference}</p><p className="break-all font-mono text-sm">SHA-256: {approval.evidence_sha256}</p><p>{approval.revoked_at ? 'Revoked' : Date.parse(approval.expires_at) <= Date.now() ? 'Expired' : Date.parse(approval.starts_at) > Date.now() ? 'Starts in the future' : 'Within approval window'}</p>{!approval.revoked_at && <button disabled={busy} onClick={() => void action(() => revokeApproval(approval.id))} className="min-h-11 underline">Revoke this approval</button>}</div>)}
    </Panel>)}
  </main>
}
