'use client'

/**
 * Target authorization overlay — shown when a FULL VAPT scan hits the backend's
 * TARGET_AUTHORIZATION_REQUIRED gate. Proves ownership of ONE target (meta tag
 * or HTTP file), then hands control back so the pending scan can auto-retry.
 * This is target authorization, NOT identity onboarding — deliberately concise.
 */
import { useEffect, useState, useRef } from 'react'
import { useModalFocus } from '@/lib/modal-focus'
import {
  ApiError,
  checkDomainChallenge,
  DomainChallenge,
  issueDomainChallenge,
} from '@/lib/api'
import {
  CopyButton,
  CtaButton,
  ErrorText,
  ResolverLog,
} from '@/components/auth-ui'

const RESOLVER_LINES = [
  '> INITIALIZING RESOLVER',
  '> NORMALIZING TARGET',
  '> QUERYING AUTHORITATIVE RECORD',
  '> COMPARING CHALLENGE SIGNATURE',
  '> WAITING FOR RESOLVER RESPONSE',
]

function msg(e: unknown): string {
  return e instanceof ApiError ? e.message : 'Service unavailable. Please try again.'
}

type ClearanceProps = {
  target: string
  onVerified: () => void
  onClose: () => void
}

export function TargetClearance(props: ClearanceProps) {
  return <ClearanceForm key={props.target} {...props} />
}

function ClearanceForm({ target, onVerified, onClose }: ClearanceProps) {
  const dialog = useRef<HTMLDivElement>(null)
  useModalFocus(dialog, true, onClose)
  const [method, setMethod] = useState<'meta_tag' | 'http_file'>('meta_tag')
  const [challenge, setChallenge] = useState<DomainChallenge | null>(null)
  const [error, setError] = useState('')
  const [resolving, setResolving] = useState(false)
  const [done, setDone] = useState(false)

  const [generation, setGeneration] = useState(0)
  const [needsRenewal, setNeedsRenewal] = useState(false)
  useEffect(() => {
    let current = true
    setChallenge(null)
    setNeedsRenewal(false)
    setError('')
    issueDomainChallenge(target, method)
      .then((value) => { if (current) setChallenge(value) })
      .catch((e) => {
        if (current) { setError(msg(e)); setNeedsRenewal(true) }
      })
    return () => { current = false }
  }, [method, target, generation])

  useEffect(() => {
    if (!done) return
    const timer = window.setTimeout(onVerified, 1200)
    return () => window.clearTimeout(timer)
  }, [done, onVerified])

  async function onVerify() {
    if (!challenge) return
    setError('')
    setResolving(true)
    const started = Date.now()
    try {
      const res = await checkDomainChallenge(challenge.verification_id)
      await new Promise((r) => setTimeout(r, Math.max(0, 1800 - (Date.now() - started))))
      if (res.verified) {
        setDone(true)

      } else {
        setNeedsRenewal(res.renewal_required === true)
        setError(res.detail || 'Verification failed. Check the record and try again.')
      }
    } catch (e) {
      setError(msg(e))
    } finally {
      setResolving(false)
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center px-4"
      style={{ background: 'rgba(2,2,8,0.72)', backdropFilter: 'blur(4px)' }}
      onClick={onClose}
    >
      <div
        ref={dialog}
        role="dialog"
        aria-modal="true"
        aria-label="Verify target ownership"
        tabIndex={-1}
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-[440px] rounded-[10px] px-7 py-7 backdrop-blur-xl"
        style={{ background: 'var(--color-panel)', border: '1px solid color-mix(in srgb, var(--color-accent) 12%, transparent)' }}
      >
        {done ? (
          <div className="py-6 text-center">
            <div
              className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-full"
              style={{ background: 'rgba(0,240,255,0.1)', border: '1px solid color-mix(in srgb, var(--color-accent) 40%, transparent)' }}
            >
              <span style={{ color: 'var(--color-accent)', fontSize: 22 }}>✓</span>
            </div>
            <h2 className="font-display text-[14px] font-600 uppercase tracking-[0.16em] text-white">
              Target Authorized
            </h2>
            <p className="mt-2 font-mono text-[12px]" style={{ color: 'var(--color-accent)' }}>
              OWNERSHIP VERIFIED
            </p>
            <p className="mt-1 font-mono text-[11px] text-white/75">Resuming your scan…</p>
          </div>
        ) : (
          <>
            <h2 className="font-display text-[14px] font-600 uppercase tracking-[0.16em] text-white">
              Verify target ownership
            </h2>
            <p className="mt-2 text-[13px] leading-relaxed text-white/75">
              Confirm control of this target to continue.
            </p>
            <div className="mt-4 mb-4">
              <span className="font-mono text-[11px] uppercase tracking-wider text-white/75">Target</span>
              <div className="mt-1 font-mono text-[15px]" style={{ color: 'var(--color-accent)' }}>{target}</div>
            </div>

            <ErrorText>{error}</ErrorText>

            <div className="mb-3 flex gap-2">
              {(['meta_tag', 'http_file'] as const).map((m) => (
                <button
                  key={m}
                  type="button"
                  disabled={resolving}
                  onClick={() => { if (method !== m) { setChallenge(null); setMethod(m) } }}
                  className="flex-1 rounded-[5px] px-2 py-1.5 font-mono text-[11px] uppercase tracking-wider transition-colors"
                  style={
                    method === m
                      ? { background: 'color-mix(in srgb, var(--color-accent) 12%, transparent)', border: '1px solid color-mix(in srgb, var(--color-accent) 40%, transparent)', color: 'var(--color-accent)' }
                      : { border: '1px solid rgba(255,255,255,0.06)', color: 'var(--color-ink-faint)' }
                  }
                >
                  {m === 'meta_tag' ? 'Meta Tag · Recommended' : 'HTTP File'}
                </button>
              ))}
            </div>

            {needsRenewal && (
              <button type="button" onClick={() => setGeneration(generation + 1)}>Request a new challenge</button>
            )}
            {challenge && !needsRenewal && <Challenge method={method} challenge={challenge} target={target} />}

            <ResolverLog lines={RESOLVER_LINES} active={resolving} />
            <CtaButton type="button" onClick={onVerify} disabled={resolving || needsRenewal || !challenge}>
              {resolving ? 'Resolving…' : 'Verify Target'}
            </CtaButton>
            <button
              type="button"
              onClick={onClose}
              className="mt-3 w-full text-center font-mono text-[11px] text-white/75 transition-colors hover:text-white/60"
            >
              Cancel
            </button>
          </>
        )}
      </div>
    </div>
  )
}

function Challenge({
  method,
  challenge,
  target,
}: {
  method: 'meta_tag' | 'http_file'
  challenge: DomainChallenge
  target: string
}) {
  const box = {
    background: 'rgba(0,0,0,0.4)',
    border: '1px solid rgba(255,255,255,0.05)',
  } as const
  if (method === 'meta_tag') {
    return (
      <div className="mb-3">
        <p className="mb-2 font-mono text-[11px] uppercase tracking-wider text-white/75">
          Add inside your homepage &lt;head&gt;, publish, then verify
        </p>
        <div className="flex items-start gap-2 rounded-[5px] p-3 font-mono text-[11px] leading-relaxed" style={box}>
          <code className="flex-1 break-all text-white/70">{challenge.meta_tag}</code>
          <CopyButton value={challenge.meta_tag} />
        </div>
      </div>
    )
  }
  return (
    <div className="mb-3">
      <p className="mb-2 font-mono text-[11px] uppercase tracking-wider text-white/75">
        Host this file, then verify
      </p>
      <div className="rounded-[5px] p-3 font-mono text-[11px] leading-relaxed" style={box}>
        <div className="mb-2 flex items-start gap-2">
          <code className="flex-1 break-all text-white/75">https://{target}{challenge.file_path}</code>
          <CopyButton value={`https://${target}${challenge.file_path}`} />
        </div>
        <div className="flex items-start gap-2 border-t border-white/5 pt-2">
          <code className="flex-1 break-all text-white/70">{challenge.file_contents}</code>
          <CopyButton value={challenge.file_contents} />
        </div>
      </div>
    </div>
  )
}
