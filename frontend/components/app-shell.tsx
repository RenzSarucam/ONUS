'use client'

import Link from 'next/link'
import { usePathname } from 'next/navigation'
import { useEffect, useState } from 'react'
import { Activity, FilePlus2, LayoutList, LogOut, ShieldCheck } from 'lucide-react'
import { getAuthProviders, getScanCapabilities, logout } from '@/lib/api'
import { trackEvent } from '@/lib/analytics'

// GitHub mark inline (lucide dropped its brand icons); currentColor so it
// inherits the rail's cyan hover exactly like the nav icons.
function GithubMark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="currentColor" className={className} aria-hidden="true">
      <path d="M12 .5C5.37.5 0 5.87 0 12.5c0 5.3 3.44 9.8 8.21 11.39.6.11.82-.26.82-.58 0-.29-.01-1.05-.02-2.06-3.34.73-4.04-1.61-4.04-1.61-.55-1.39-1.34-1.76-1.34-1.76-1.09-.75.08-.73.08-.73 1.21.09 1.84 1.24 1.84 1.24 1.07 1.84 2.81 1.31 3.5 1 .11-.78.42-1.31.76-1.61-2.67-.3-5.47-1.34-5.47-5.95 0-1.31.47-2.39 1.24-3.23-.12-.31-.54-1.53.12-3.19 0 0 1.01-.32 3.3 1.23a11.5 11.5 0 0 1 6 0c2.29-1.55 3.3-1.23 3.3-1.23.66 1.66.24 2.88.12 3.19.77.84 1.24 1.92 1.24 3.23 0 4.62-2.81 5.64-5.49 5.94.43.37.81 1.1.81 2.22 0 1.6-.01 2.9-.01 3.29 0 .32.22.7.83.58C20.56 22.29 24 17.79 24 12.5 24 5.87 18.63.5 12 .5z" />
    </svg>
  )
}
import { AmbientBackground } from './ambient-background'
import { CommandPalette } from './command-palette'
import { OnusMark } from './ui'

const NAV = [
  { href: '/applications', label: 'Applications', icon: ShieldCheck, match: (p: string) => p.startsWith('/applications') },
  // The form moved to /scan/new when '/' became the marketing landing. The
  // match arm was equally stale: '/' renders chrome-free, so a rail item that
  // only highlighted on '/' could never show as active at all.
  { href: '/scan/new', label: 'New Scan', icon: FilePlus2, match: (p: string) => p === '/' || p === '/scan/new' },
  { href: '/scans', label: 'Scans', icon: Activity, match: (p: string) => p.startsWith('/scans') },
]

// Routes that render full-bleed, without the operator rail / ambient / grain
// overlays: the auth screens (own backdrop) and the marketing landing (own
// sticky nav + footer).
const AUTH_ROUTES = ['/sign-in', '/sign-up']

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname()
  // Sign-out is a hosted-only affordance. Self-hosted (require_auth=false) has
  // no session to end; a button that does nothing reads as broken, and in the
  // trimmed public build /sign-in does not exist for it to redirect to.
  const [hosted, setHosted] = useState(false)
  const [managedApprovals, setManagedApprovals] = useState(false)
  useEffect(() => {
    getAuthProviders().then((p) => setHosted(p.require_auth)).catch(() => setHosted(false))
    getScanCapabilities().then((caps) => setManagedApprovals(caps.requires_developer_approval === true)).catch(() => setManagedApprovals(false))
  }, [])
  if (AUTH_ROUTES.some((r) => pathname === r || pathname.startsWith(r + '/'))) {
    return <>{children}</>
  }
  // Full reload after clearing the session so no authenticated state lingers;
  // /sign-in is public so the guard lets it through immediately.
  async function handleLogout() {
    try {
      await logout()
    } catch {
      /* even if the request fails, still leave the authenticated area */
    }
    window.location.href = '/sign-in'
  }
  return (
    <>
      <AmbientBackground />
      <CommandPalette />
      <div className="flex min-h-screen">
        <nav aria-label="Primary" className="operator-nav">
          <Link href="/" className="operator-brand" aria-label="ONUS home">
            <OnusMark className="h-9 w-9 shrink-0 text-accent" />
            <span className="operator-brand-name">ONUS<span className="operator-brand-detail">SECURITY WORKSPACE</span></span>
          </Link>
          <ul className="operator-links">
            <li className="operator-caption" aria-hidden="true">Assessment operations</li>
            {NAV.filter(item => item.href !== '/applications' || managedApprovals).map(item => {
              const Icon = item.icon
              return <li key={item.href}>
                <Link href={item.href} aria-label={item.label} className="operator-link" aria-current={item.match(pathname) ? 'page' : undefined}>
                  <Icon className="h-[18px] w-[18px] shrink-0" strokeWidth={1.7} />
                  <span>{item.label}</span>
                </Link>
              </li>
            })}
            {hosted && <li className="md:hidden"><button type="button" onClick={handleLogout} aria-label="Sign out" className="operator-link"><LogOut className="h-[18px] w-[18px]" aria-hidden /><span>Sign out</span></button></li>}
          </ul>
          <div className="operator-nav-footer">
            <div className="operator-shortcut"><kbd className="rounded border border-line-strong px-1.5 py-0.5 font-mono">Ctrl K</kbd>Command palette</div>
            <a href="https://github.com/maverickaayush/ONUS" target="_blank" rel="noopener noreferrer" onClick={() => trackEvent('github_repository_clicked')} aria-label="ONUS on GitHub" className="operator-link">
              <GithubMark className="h-[18px] w-[18px] shrink-0" /><span>Source repository</span>
            </a>
            {hosted && <button type="button" onClick={handleLogout} aria-label="Sign out" className="operator-link w-full">
              <LogOut className="h-[18px] w-[18px] shrink-0" strokeWidth={1.7} /><span>Sign out</span>
            </button>}
          </div>
        </nav>

        {/* min-w-0: without it this flex child keeps min-width:auto and refuses
            to shrink below a wide descendant (the min-w-[920px] scans table /
            min-w-[720px] findings table), blowing the whole page out
            horizontally on narrow viewports. The tables scroll inside their own
            overflow-x-auto instead. */}
        <main className="operator-main">{children}</main>
      </div>
    </>
  )
}
