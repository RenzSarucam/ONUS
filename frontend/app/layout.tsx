import type { Metadata, Viewport } from 'next'
import { AuthGate } from '@/components/auth-gate'
import './globals.css'

export const metadata: Metadata = {
  title: 'ONUS - Find security risks before attackers do.',
  description:
    'ONUS runs deterministic, verifiable vulnerability assessments. Evidence decides; AI only explains.',
}

export const viewport: Viewport = {
  colorScheme: 'light',
  themeColor: '#f6f3ec',
  width: 'device-width',
  initialScale: 1,
  // Extend under the notch / Dynamic Island so full-bleed canvases fill the
  // screen; fixed UI uses env(safe-area-inset-*) to stay clear of it.
  viewportFit: 'cover',
}

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html
      lang="en"
    >
      <body className="min-h-screen font-sans antialiased">
        <AuthGate>{children}</AuthGate>
      </body>
    </html>
  )
}
