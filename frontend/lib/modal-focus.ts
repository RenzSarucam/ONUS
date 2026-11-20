'use client'

import { useEffect, type RefObject } from 'react'

/** Keep keyboard focus in a modal and restore the opener after dismissal. */
export function useModalFocus(ref: RefObject<HTMLElement | null>, open = true, onClose?: () => void) {
  useEffect(() => {
    const dialog = ref.current
    if (!open || !dialog) return
    const opener = document.activeElement as HTMLElement | null
    const controls = () => Array.from(dialog.querySelectorAll<HTMLElement>('button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), a[href], [tabindex="0"]')).filter(el => el.tabIndex >= 0 && !el.matches(':disabled') && el.getClientRects().length > 0)
    const first = controls()[0] || dialog
    first.focus()
    function keydown(event: KeyboardEvent) {
      if (event.key === 'Escape' && onClose) { event.preventDefault(); onClose(); return }
      if (event.key !== 'Tab') return
      const elements = controls()
      const index = elements.indexOf(document.activeElement as HTMLElement)
      if (!elements.length) { event.preventDefault(); dialog?.focus(); return }
      if (event.shiftKey && index <= 0) { event.preventDefault(); elements[elements.length - 1].focus() }
      else if (!event.shiftKey && (index < 0 || index === elements.length - 1)) { event.preventDefault(); elements[0].focus() }
    }
    function focusin(event: FocusEvent) {
      if (!dialog?.contains(event.target as Node)) (controls()[0] || dialog)?.focus()
    }
    document.addEventListener('keydown', keydown)
    document.addEventListener('focusin', focusin)
    return () => {
      document.removeEventListener('keydown', keydown)
      document.removeEventListener('focusin', focusin)
      if (opener?.isConnected) opener.focus()
    }
  }, [ref, open, onClose])
}
