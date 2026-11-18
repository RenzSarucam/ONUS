const DOMAIN_RE =
  /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/

// Parity with the live backend: public IPv4 literals are accepted; private /
// loopback / link-local ranges are rejected client-side.
function isPublicIpv4(v: string): boolean {
  const m = v.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/)
  if (!m) return false
  const o = m.slice(1).map(Number)
  if (o.some((n) => n > 255)) return false
  const [a, b] = o
  if (a === 10 || a === 127 || a === 0) return false
  if (a === 192 && b === 168) return false
  if (a === 172 && b >= 16 && b <= 31) return false
  if (a === 169 && b === 254) return false
  if (a >= 224 || (a === 100 && b >= 64 && b <= 127)) return false
  if (a === 198 && (b === 18 || b === 19)) return false
  return true
}

// Hostnames that resolve to the local machine or a private network. DOMAIN_RE
// alone accepted these (`foo.localhost` matched: labels + an alphabetic TLD), so
// the request was dispatched and only the backend refused it. The product claims
// private ranges are refused BEFORE a job is queued, so the client must hold the
// same line rather than leaving it to the server.
const BLOCKED_HOSTNAMES = ['localhost']
const BLOCKED_SUFFIXES = ['.localhost', '.local', '.internal', '.home.arpa']

function isBlockedHostname(v: string): boolean {
  const h = v.toLowerCase().replace(/\.$/, '') // tolerate a trailing FQDN dot
  return BLOCKED_HOSTNAMES.includes(h) || BLOCKED_SUFFIXES.some((sfx) => h.endsWith(sfx))
}

// IPv6 loopback (::1), unspecified (::), link-local (fe80::/10) and unique-local
// (fc00::/7). Bare IPv6 is not an accepted target today; this is a guard against
// it ever becoming one silently.
function isBlockedIpv6(v: string): boolean {
  const h = v.toLowerCase().replace(/^\[|\]$/g, '')
  if (!h.includes(':')) return false
  return h === '::1' || h === '::' || h.startsWith('fe80:') || /^f[cd][0-9a-f]{2}:/.test(h)
}

export function normalizeTargetInput(v: string): string {
  const input = v.trim()
  if (!input) return ''

  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(input) &&
      !/^https?:\/\//i.test(input)) return ''

  try {
    const url = new URL(
      /^https?:\/\//i.test(input) ? input : `https://${input}`
    )

    if (url.username || url.password) return ''

    return url.hostname.toLowerCase().replace(/\.$/, '')
  } catch {
    return ''
  }
}

export function isValidTarget(v: string): boolean {
  const t = normalizeTargetInput(v)
  if (!t || isBlockedHostname(t) || isBlockedIpv6(t)) return false
  return DOMAIN_RE.test(t) || isPublicIpv4(t)
}
