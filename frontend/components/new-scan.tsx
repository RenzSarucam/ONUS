'use client'

import { useEffect, useMemo, useState } from 'react'
import Link from 'next/link'
import { useRouter } from 'next/navigation'
import {
  Check,
  ChevronDown,
  CircleAlert,
  KeyRound,
  Lock,
  ShieldCheck,
  X,
} from 'lucide-react'
import {
  ApiError,
  getApplications,
  type ApplicationRecord,
  getAuthProviders,
  getScanCapabilities,
  submitScan,
  targetAuthorizationRequired,
  type AuthConfigWire,
  type ScanMode,
  type ScanModuleInfo,
  type ScanCapabilities,
} from '@/lib/api'
import { cn } from '@/lib/format'
import { trackEvent } from '@/lib/analytics'
import { MagneticButton, ModuleIcon, Panel, Spinner } from './ui'
import { TargetClearance } from './target-clearance'
import { HostingNotice } from './hosting-notice'

import { isValidTarget, normalizeTargetInput, targetHost } from '@/lib/scan-target'

type LoginType = 'auto' | 'form' | 'json'

export function NewScan() {
  const router = useRouter()
  const [applications, setApplications] = useState<ApplicationRecord[]>([])
  const [approvalId, setApprovalId] = useState('')
  const [approvalError, setApprovalError] = useState('')
  const [approvalsLoaded, setApprovalsLoaded] = useState(false)
  async function loadApprovals() {
    setApprovalError('')
    try { setApplications(await getApplications()); setApprovalsLoaded(true) }
    catch (e) { setApprovalError(e instanceof Error ? e.message : 'Unable to load approvals') }
  }
  const [modules, setModules] = useState<ScanModuleInfo[]>([])
  const [capabilities, setCapabilities] = useState<ScanCapabilities | null>(null)
  const [domain, setDomain] = useState('')
  const [authorized, setAuthorized] = useState(false)
  const [loading, setLoading] = useState(false)
  const [submitError, setSubmitError] = useState<string | null>(null)
  // Quick by default for both self-hosted and hosted deployments.
  const [hosted, setHosted] = useState<boolean | null>(null)
  const [scanMode, setScanMode] = useState<ScanMode>('quick')
  const [clearanceTarget, setClearanceTarget] = useState<string | null>(null)

  const [credentialsAvailable, setCredentialsAvailable] = useState(false)
  const [authOpen, setAuthOpen] = useState(false)
  const [loginType, setLoginType] = useState<LoginType>('auto')
  const [loginUrl, setLoginUrl] = useState('')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [usernameField, setUsernameField] = useState('')
  const [passwordField, setPasswordField] = useState('')
  const [tokenJsonPath, setTokenJsonPath] = useState('')

  const [checksOpen, setChecksOpen] = useState(false)

  useEffect(() => {
    getScanCapabilities()
      .then((caps) => {
        if (!['managed', 'operator_confirmation'].includes(caps.authorization_policy) ||
            (caps.execution_profile !== undefined && !['bounded', 'original'].includes(caps.execution_profile)) ||
            ![caps.requires_operator_confirmation, caps.requires_developer_approval, caps.requires_domain_verification, caps.allows_lan_targets].every(value => typeof value === 'boolean') ||
            !Array.isArray(caps.modules)) throw new Error('Incomplete authorization requirements')
        setCapabilities(caps)
        setModules(caps.modules ?? [])
        setCredentialsAvailable(caps.credentialed_scans_available === true)
        if (caps.requires_developer_approval) void loadApprovals()
      })
      .catch(() => { setCapabilities(null); setModules([]); setSubmitError('Scan requirements unavailable. Reload to try again.') })
    getAuthProviders()
      .then((p) => {
        setHosted(p.require_auth)
      })
      .catch(() => { setHosted(null); setSubmitError('Authentication service unavailable. Reload to try again.') })
  }, [])

  const domainTouched = domain.trim().length > 0
  const localConfirmation = capabilities?.authorization_policy === 'operator_confirmation'
  const requiresApproval = capabilities?.requires_developer_approval === true
  const domainValid = isValidTarget(domain, capabilities?.allows_lan_targets === true)
  const labTarget = !localConfirmation && targetHost(domain) === 'juiceshop.test'
  const effectiveScanMode: ScanMode = labTarget ? 'quick' : scanMode
  const authEnabled = credentialsAvailable && !labTarget && authOpen
  const authComplete =
    loginUrl.trim() !== '' && username.trim() !== '' && password.trim() !== ''
  const requiredModules = effectiveScanMode === 'quick' ? ['headers', 'ssl_tls', 'tech_fingerprint'] : modules.map(m => m.id)
  const originalProfile = capabilities?.execution_profile === 'original'
  const selectedScansAvailable = !originalProfile || requiredModules.every(id => modules.some(m => m.id === id && m.execution_available === true))
  const matchingApprovals = applications.filter(a => a.domain === targetHost(domain)).flatMap(a => a.approvals.filter(p => !p.revoked_at && p.operator_attested && Date.parse(p.starts_at) <= Date.now() && Date.parse(p.expires_at) > Date.now() && requiredModules.length > 0 && requiredModules.every(m => p.modules.includes(m))).map(p => ({...p, applicationName: a.name})))
  const selectedApprovalValid = !requiresApproval || matchingApprovals.some(a => a.id === approvalId)
  const canSubmit = capabilities !== null && hosted !== null && selectedScansAvailable && selectedApprovalValid && domainValid && authorized && !loading && (!authEnabled || authComplete)

  useEffect(() => { setAuthorized(false) }, [domain, scanMode])

  function policyChanged(err: unknown): boolean {
    if (!(err instanceof ApiError) || err.status !== 409 || !['AUTHORIZATION_POLICY_CHANGED', 'AUTHORIZATION_PROFILE_CHANGED'].includes((err.body as {detail?: {code?: string}})?.detail?.code ?? '')) return false
    setAuthorized(false)
    setCapabilities(null)
    setApprovalId('')
    setSubmitError('Authorization requirements changed. Reload to review them and confirm again.')
    return true
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    if (!canSubmit) return
    setSubmitError(null)
    setLoading(true)

    let auth: AuthConfigWire | undefined
    if (authEnabled && authComplete) {
      auth = {
        login_url: loginUrl.trim(),
        username: username.trim(),
        password,
        login_type: loginType,
      }
      if (usernameField.trim()) auth.username_field = usernameField.trim()
      if (passwordField.trim()) auth.password_field = passwordField.trim()
      if (loginType === 'json' && tokenJsonPath.trim())
        auth.token_json_path = tokenJsonPath.trim()
    }

    try {
      const res = await submitScan({
        ...(capabilities!.execution_profile ? {execution_profile: capabilities!.execution_profile} : {}),
        authorization_policy: capabilities!.authorization_policy,
        domain: normalizeTargetInput(domain),
        authorized: true,
        ...(requiresApproval && approvalId ? {approval_id: approvalId} : {}),
        mode: effectiveScanMode,
        ...(auth ? { auth } : {}),
      })
      // Anonymous: only the mode (enum), never the domain/target.
      trackEvent('scan_started', { scan_mode: effectiveScanMode })
      router.push(`/scan/${res.job_id}/status`)
    } catch (err) {
      setLoading(false)
      if (policyChanged(err)) return
      // FULL scan on an unverified target: open target authorization; the scan
      // is retried (and re-checked by the backend) after ownership is proven.
      const authReq = targetAuthorizationRequired(err)
      if (authReq && capabilities?.requires_domain_verification) {
        setClearanceTarget(authReq.target)
        return
      }
      if (err instanceof ApiError) {
        // Defensive: backend returns 202 (not 409) for duplicates today, but
        // preserve the branch that redirects on a 409 carrying a job_id.
        if (err.status === 409) {
          const jid = (err.body as { job_id?: string; detail?: { job_id?: string } })
          const id = jid?.job_id || jid?.detail?.job_id
          if (id) {
            router.push(`/scan/${id}/status`)
            return
          }
        }
        if (err.status === 403) {
          setSubmitError(
            'Scan denied by server policy. Check target approval, authorization and scan mode.',
          )
        } else {
          setSubmitError(err.message || 'Submission failed. Please try again.')
        }
      } else {
        setSubmitError('Cannot reach scan server. Is the backend running?')
      }
    }
  }

  return (
    <div className="relative w-full overflow-x-clip">

    <div className="assessment-page">
      <header className="assessment-header onus-fade-up">
        <TargetReticle locked={domainValid} />
        <div>
        <p className="signage mb-2.5 text-[10px] text-accent text-glow-cyan">
          Evidence-Based Assessment
        </p>
        <h1 className="assessment-heading text-ink">
          Assess an authorized target.
        </h1>
        <p className="mt-3 max-w-[580px] text-[13.5px] leading-relaxed text-ink-dim">
          {originalProfile
            ? effectiveScanMode === 'quick'
              ? 'Assess response headers, TLS configuration and technology with the original scanner tools.'
              : 'Run the original vulnerability scanners against the target you authorize below.'
            : effectiveScanMode === 'quick'
            ? 'Local testing runs the security headers check. The timeline identifies skipped modules.'
            : localConfirmation ? 'Confirm authorization for this exact target. Modules without supported execution are reported as unavailable.' : 'Full mode requires separate approval. Modules without enforced network isolation are skipped.'}
        </p>
        </div>
      </header>
      <div className="assessment-form">

      <Panel
        className="spotlight relative p-6 onus-fade-up"
        style={{
          animationDelay: '60ms',
          boxShadow: 'inset 0 1px 0 rgba(255,255,255,0.05), 0 24px 60px -24px rgba(0,0,0,0.85)',
        }}
      >
        <form onSubmit={handleSubmit} noValidate>
          {/* Target domain */}
          <label htmlFor="domain" className="mb-2 block text-[12px] font-medium text-ink-dim">
            Target domain or URL
          </label>
          <div className="relative">
            <input
              id="domain"
              value={domain}
              onChange={(e) => setDomain(e.target.value)}
              placeholder="example.com"
              autoComplete="off"
              spellCheck={false}
              aria-invalid={domainTouched && !domainValid}
              aria-describedby="domain-hint"
              className={cn(
                'w-full rounded-md border bg-canvas px-3.5 py-3 pr-10 font-mono text-[14px] text-ink placeholder:text-ink-faint focus:outline-none focus:ring-1',
                domainTouched && !domainValid
                  ? 'border-crit/60 focus:ring-crit/50'
                  : 'border-line focus:border-accent/60 focus:ring-accent/40',
              )}
            />
            {domainTouched && (
              <span className="absolute right-3 top-1/2 -translate-y-1/2">
                {domainValid ? (
                  <Check className="h-4 w-4 text-[var(--color-cyan)]" strokeWidth={2} />
                ) : (
                  <X className="h-4 w-4 text-crit" strokeWidth={2} />
                )}
              </span>
            )}
          </div>
          <p id="domain-hint" className="mt-1.5 min-h-[16px] text-[11px] text-ink-faint">
            {domainTouched && !domainValid
                ? (capabilities?.allows_lan_targets
                    ? 'Enter an authorized domain, URL, or LAN IPv4 address.'
                    : 'Enter a domain (example.com) or a public IPv4 address.')
              : localConfirmation ? 'Scheme, port and path are retained. For LAN targets, enter the exact IPv4 address.' : 'Managed approvals use the registered host identity.'}
          </p>

          {requiresApproval && <section className="my-4 rounded border border-line p-3" aria-label="Developer authorization">
            <label htmlFor="approval" className="block font-medium">Developer approval attestation</label>
            <select id="approval" value={approvalId} onChange={e => setApprovalId(e.target.value)} className="mt-2 min-h-11 w-full rounded border bg-canvas p-2">
              <option value="">Select a current approval for this target and mode</option>
              {matchingApprovals.map(a => <option key={a.id} value={a.id}>{a.applicationName} - {a.approved_by} - expires {new Date(a.expires_at).toLocaleString()}</option>)}
            </select>
            {approvalError ? <p role="alert">{approvalError}</p> : !approvalsLoaded ? <p>Loading approvals...</p> : !matchingApprovals.length ? <p>No current approval covers this exact target and assessment mode.</p> : null}
            <p className="mt-2 text-sm">An operator attestation records independently retained developer authorization. The server rechecks its scope, expiry and revocation before work.</p>
            <div className="mt-2 flex flex-wrap gap-4"><Link href="/applications" className="underline">Manage applications and approvals</Link><button type="button" onClick={() => void loadApprovals()} className="underline">Refresh approvals</button></div>
          </section>}
          {/* Both deployment types show a mode selector. The internal pilot is Quick-only.
              Backend separately rejects full scans against the internal pilot IP. */}
          {hosted !== null && (
          <div className="mb-4 mt-1 grid grid-cols-2 gap-2.5">
            {([
              ['quick', 'Quick Assessment', originalProfile ? 'Security headers, TLS assessment and WhatWeb fingerprinting.' : 'Security headers on the approved host.'],
              ['full', 'Full VAPT Scan', originalProfile ? 'Runs the original eight-module assessment, including active vulnerability tests, target port scanning and subdomain discovery.' : 'Authorizes active checks across the selected host and port. Eight modules are selected; unavailable collectors remain skipped.'],
            ] as const).map(([m, title, desc]) => (
              <button
                key={m}
                type="button"
                disabled={labTarget && m === 'full'}
                aria-pressed={effectiveScanMode === m}
                onClick={() => {
                  setScanMode(m)
                  trackEvent(m === 'quick' ? 'quick_scan_selected' : 'full_scan_selected')
                }}
                className={cn(
                  'rounded-md border px-3.5 py-3 text-left transition-colors',
                  effectiveScanMode === m
                    ? 'border-accent/60 bg-accent/[0.06]'
                    : 'border-line hover:border-line-strong',
                )}
              >
                <div className={cn('text-[12px] font-semibold', effectiveScanMode === m ? 'text-accent' : 'text-ink')}>
                  {title}
                </div>
                <div className="mt-1 text-[10.5px] leading-snug text-ink-faint">{desc}</div>
              </button>
            ))}
          </div>
          )}

          {/* Authorization - the one amber (legal/policy) affordance */}
          <label
            className={cn(
              'mt-4 flex cursor-pointer items-start gap-3 rounded-md border p-3.5 transition-colors',
              authorized
                ? 'border-authz/50 bg-authz/[0.07]'
                : 'border-line bg-canvas hover:border-line-strong',
            )}
          >
            <span
              className={cn(
                'mt-[1px] flex h-[18px] w-[18px] shrink-0 items-center justify-center rounded-xs border',
                authorized ? 'border-authz bg-authz/20' : 'border-line-strong',
              )}
            >
              {authorized && <Check className="h-3 w-3 text-authz" strokeWidth={3} />}
            </span>
            <input
              type="checkbox"
              className="sr-only"
              checked={authorized}
              onChange={(e) => setAuthorized(e.target.checked)}
              aria-label="I confirm I am authorized to perform security testing on this domain"
            />
            <span className="text-[12.5px] leading-relaxed text-ink-dim">
              I confirm I am authorized to perform security testing on this domain.
            </span>
          </label>

          {/* Authenticated scan (optional) */}
          {credentialsAvailable && !labTarget && <div className="mt-4 overflow-hidden rounded-md border border-line bg-canvas">
            <button
              type="button"
              onClick={() => setAuthOpen((v) => !v)}
              className="flex w-full items-center justify-between px-3.5 py-3 text-left"
              aria-expanded={authOpen}
            >
              <span className="flex items-center gap-2 text-[12.5px] font-medium text-ink-dim">
                <KeyRound className="h-4 w-4 text-ink-faint" strokeWidth={1.6} />
                Authenticated scan
                <span className="text-ink-faint">(optional)</span>
              </span>
              <ChevronDown
                className={cn('h-4 w-4 text-ink-faint transition-transform', authOpen && 'rotate-180')}
                strokeWidth={1.6}
              />
            </button>

            {authOpen && (
              <div className="space-y-3 border-t border-line px-3.5 py-4">
                {/* Segmented control */}
                <div className="flex rounded-md border border-line bg-panel p-0.5">
                  {(['auto', 'form', 'json'] as LoginType[]).map((t) => (
                    <button
                      key={t}
                      type="button"
                      onClick={() => setLoginType(t)}
                      className={cn(
                        'flex-1 rounded-[5px] px-2 py-1.5 text-[12px] font-medium capitalize transition-colors',
                        loginType === t
                          ? 'bg-accent/15 text-accent'
                          : 'text-ink-dim hover:text-ink',
                      )}
                    >
                      {t === 'auto' ? 'Auto-detect' : t === 'json' ? 'JSON API' : 'Form'}
                    </button>
                  ))}
                </div>

                <Field label="Login URL" value={loginUrl} onChange={setLoginUrl} placeholder="https://example.com/login" mono />
                <div className="grid grid-cols-2 gap-3">
                  <Field label="Username" value={username} onChange={setUsername} placeholder="user" />
                  <Field label="Password" value={password} onChange={setPassword} placeholder="********" type="password" />
                </div>

                {/* Advanced overrides */}
                <button
                  type="button"
                  onClick={() => setAdvancedOpen((v) => !v)}
                  className="flex items-center gap-1.5 text-[11px] font-medium text-ink-faint hover:text-ink-dim"
                >
                  <ChevronDown className={cn('h-3.5 w-3.5 transition-transform', advancedOpen && 'rotate-180')} strokeWidth={1.6} />
                  Advanced - field-name overrides
                </button>
                {advancedOpen && (
                  <div className="grid grid-cols-2 gap-3">
                    <Field label="Username field" value={usernameField} onChange={setUsernameField} placeholder="username" mono />
                    <Field label="Password field" value={passwordField} onChange={setPasswordField} placeholder="password" mono />
                  </div>
                )}

                {loginType === 'json' && (
                  <Field
                    label="Token JSON path"
                    value={tokenJsonPath}
                    onChange={setTokenJsonPath}
                    placeholder="data.token"
                    mono
                  />
                )}

                {authComplete && (
                  <div className="flex items-center gap-2 rounded-md border border-accent/30 bg-accent/[0.07] px-3 py-2 text-[11.5px] text-accent-soft">
                    <Lock className="h-3.5 w-3.5" strokeWidth={1.6} />
                    Will authenticate to target before scanning.
                  </div>
                )}
              </div>
            )}
          </div>}

          {/* Inline submit error - one at a time, above the button */}
          {!selectedScansAvailable && <p role="alert" className="mt-4 text-[12.5px] text-crit">Selected scans are currently unavailable. Try again after the service recovers.</p>}
          {submitError && (
            <div className="mt-4 flex items-start gap-2 rounded-md border border-crit/40 bg-crit/[0.08] px-3.5 py-3 text-[12.5px] text-crit">
              <CircleAlert className="mt-[1px] h-4 w-4 shrink-0" strokeWidth={1.7} />
              <span>{submitError}</span>
            </div>
          )}

          <MagneticButton
            type="submit"
            disabled={!canSubmit}
            className={cn(
              'signage mt-5 flex w-full items-center justify-center gap-2 rounded-[3px] px-4 py-3.5 text-[12px] font-bold',
              canSubmit
                ? 'bg-accent text-on-accent glow-cyan hover:bg-accent-soft'
                : 'cursor-not-allowed border border-line bg-raised-2 text-ink-faint',
            )}
          >
            {loading ? (
              <>
                <Spinner className="h-4 w-4" />
                Initiating scan...
              </>
            ) : (
              <>
                <ShieldCheck className="h-4 w-4" strokeWidth={1.8} />
                Begin Assessment
              </>
            )}
          </MagneticButton>

          {/* Hosted-tier fine print (limits / support the repo). Self-hosted
              users already run it locally and have no scan limits, so gate it
              on the same require_auth flag the mode toggle uses. */}
          {hosted === true && <HostingNotice />}
        </form>
      </Panel>

      {/* Capability pills - live from the API, never hardcoded */}
      {modules.length > 0 && (
        <div className="mt-8 onus-fade-up" style={{ animationDelay: '120ms' }}>
          {/* Module coverage as a systems panel - a checklist of instruments the
              tool runs, structured on a hairline grid (technical-drawing motif),
              not a tag cloud. */}
          <div className="mb-2.5 flex items-center gap-3">
            <p className="text-[10.5px] uppercase tracking-[0.22em] text-ink-faint">Registered modules</p>
            <span className="h-px flex-1 bg-line" />
            <span className="tnum font-mono text-[10.5px] text-ink-faint">{modules.length}</span>
          </div>
          <Panel className="overflow-hidden">
            <div className="grid grid-cols-2 gap-px bg-line sm:grid-cols-4">
              {modules.map((m) => (
                <div key={m.id} className="flex items-center gap-2.5 bg-panel px-3.5 py-3">
                  <ModuleIcon hint={m.icon_hint} className="h-4 w-4 shrink-0 text-ink-dim" />
                  <span className="text-[12px] text-ink-dim">{m.label}{m.execution_available === false && <small className="block">Execution blocked</small>}</span>
                </div>
              ))}
            </div>
          </Panel>

          <div className="mt-4 overflow-hidden rounded-md border border-line bg-panel">
            <button
              type="button"
              onClick={() => setChecksOpen((v) => !v)}
              className="flex w-full items-center justify-between px-4 py-3 text-left text-[12.5px] font-medium text-ink-dim"
              aria-expanded={checksOpen}
            >
              Module coverage
              <ChevronDown className={cn('h-4 w-4 text-ink-faint transition-transform', checksOpen && 'rotate-180')} strokeWidth={1.6} />
            </button>
            {checksOpen && (
              <ul className="divide-y divide-line border-t border-line">
                {modules.map((m) => (
                  <li key={m.id} className="flex gap-3 px-4 py-3">
                    <ModuleIcon hint={m.icon_hint} className="mt-0.5 h-4 w-4 shrink-0 text-accent/70" />
                    <div>
                      <p className="text-[12.5px] font-medium text-ink">{m.label}</p>
                      <p className="mt-0.5 text-[12px] leading-relaxed text-ink-dim">{m.execution_available === false ? "Execution is blocked in this profile." : m.description}</p>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      )}

      {clearanceTarget && (
        <TargetClearance
          target={clearanceTarget}
          onClose={() => setClearanceTarget(null)}
          onVerified={async () => {
            const t = clearanceTarget
            setClearanceTarget(null)
            if (!t) return
            setSubmitError(null)
            setLoading(true)
            try {
              // Backend re-checks ownership; the frontend belief isn't trusted.
              if (!authorized || !capabilities?.requires_domain_verification) return
              const res = await submitScan({ domain: normalizeTargetInput(domain), authorization_policy: capabilities.authorization_policy, ...(capabilities.execution_profile ? {execution_profile: capabilities.execution_profile} : {}), authorized: true, mode: 'full', ...(requiresApproval && approvalId ? {approval_id: approvalId} : {}) })
              // The scan actually starts here (the first attempt threw before
              // starting); a full scan always follows the clearance flow.
              trackEvent('scan_started', { scan_mode: 'full' })
              router.push(`/scan/${res.job_id}/status`)
            } catch (err) {
              setLoading(false)
              if (policyChanged(err)) return
              setSubmitError(err instanceof ApiError ? err.message : 'Scan failed to start.')
            }
          }}
        />
      )}
      </div>
    </div>
    </div>
  )
}

// The hero's instrument anchor: a reticle that idly breathes, then "locks on"
// (brackets tighten, crosshair + ring warm to the accent) the moment a valid
// target is entered - the front-panel gesture of an instrument acquiring a
// target, replacing a purely typographic hero.
function TargetReticle({ locked }: { locked: boolean }) {
  const stroke = locked ? 'var(--color-accent)' : 'var(--color-ink-faint)'
  const brackets: Array<[string, string, string]> = [
    ['left-0 top-0', 'border-l border-t', 'translate(7px,7px)'],
    ['right-0 top-0', 'border-r border-t', 'translate(-7px,7px)'],
    ['bottom-0 left-0', 'border-b border-l', 'translate(7px,-7px)'],
    ['bottom-0 right-0', 'border-b border-r', 'translate(-7px,-7px)'],
  ]
  return (
    <div className="relative h-[76px] w-[76px]" aria-hidden="true">
      <svg viewBox="0 0 76 76" className="onus-breathe h-full w-full">
        <circle
          cx="38"
          cy="38"
          r="25"
          fill="none"
          stroke={stroke}
          strokeWidth="1"
          opacity={locked ? 0.6 : 0.32}
          style={{ transition: 'stroke 0.5s, opacity 0.5s' }}
        />
        {[0, 90, 180, 270].map((a) => {
          const r = (a * Math.PI) / 180
          return (
            <line
              key={a}
              x1={38 + 22 * Math.cos(r)}
              y1={38 + 22 * Math.sin(r)}
              x2={38 + 26 * Math.cos(r)}
              y2={38 + 26 * Math.sin(r)}
              stroke={stroke}
              strokeWidth="1"
              strokeLinecap="round"
              style={{ transition: 'stroke 0.5s' }}
            />
          )
        })}
        <line x1="38" y1="30" x2="38" y2="46" stroke={stroke} strokeWidth="1" opacity="0.4" style={{ transition: 'stroke 0.5s' }} />
        <line x1="30" y1="38" x2="46" y2="38" stroke={stroke} strokeWidth="1" opacity="0.4" style={{ transition: 'stroke 0.5s' }} />
        <circle
          cx="38"
          cy="38"
          r={locked ? 3 : 1.6}
          fill={locked ? 'var(--color-accent)' : 'var(--color-ink-faint)'}
          style={{ transition: 'r 0.5s, fill 0.5s' }}
        />
      </svg>
      {brackets.map(([pos, brd, tl], i) => (
        <span
          key={i}
          className={cn('absolute h-2.5 w-2.5 transition-all duration-500', pos, brd)}
          style={{
            borderColor: locked ? 'var(--color-accent)' : 'var(--color-line-strong)',
            transform: locked ? tl : 'translate(0,0)',
          }}
        />
      ))}
    </div>
  )
}

function Field({
  label,
  value,
  onChange,
  placeholder,
  type = 'text',
  mono,
}: {
  label: string
  value: string
  onChange: (v: string) => void
  placeholder?: string
  type?: string
  mono?: boolean
}) {
  const id = useMemo(() => 'f-' + label.toLowerCase().replace(/\s+/g, '-'), [label])
  return (
    <div>
      <label htmlFor={id} className="mb-1.5 block text-[11.5px] font-medium text-ink-dim">
        {label}
      </label>
      <input
        id={id}
        type={type}
        value={value}
        autoComplete="off"
        spellCheck={false}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        className={cn(
          'w-full rounded-md border border-line bg-panel px-3 py-2 text-[13px] text-ink placeholder:text-ink-faint focus:border-accent/60 focus:outline-none focus:ring-1 focus:ring-accent/40',
          mono && 'font-mono',
        )}
      />
    </div>
  )
}
