/** Quiet, static background for long-running assessment work. */
export function AmbientBackground() {
  return <div aria-hidden className="pointer-events-none fixed inset-0 -z-10 bg-canvas" />
}
