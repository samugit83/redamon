'use client'

import { Modal } from '@/components/ui'

// The same words the catalog's own check takes for a link (plugins/schemas/listing.ts): https or mailto, one at most.
const LINK = /((?:https:\/\/|mailto:)[^\s<>"']+)/i
const TRAILING = /[.,;:!?)\]}]+$/

/** The publisher's sentence about renewing, as text, with its one link clickable. */
export function AccessHelpText({ text }: { text: string }) {
  const found = LINK.exec(text)
  if (!found) return <>{text}</>
  const href = found[0].replace(TRAILING, '')
  const mail = /^mailto:/i.test(href)
  return (
    <>
      {text.slice(0, found.index)}
      <a href={href} {...(mail ? {} : { target: '_blank', rel: 'noopener noreferrer' })}>{mail ? href.slice(7) : href}</a>
      {text.slice(found.index + href.length)}
    </>
  )
}

export function HowToRenew({ displayName, accessHelp, onClose }: { displayName: string; accessHelp: string; onClose: () => void }) {
  return (
    <Modal
      isOpen onClose={onClose} size="small" title={`How to renew the access to ${displayName}`}
      footer={<button type="button" className="secondaryButton" onClick={onClose}>Close</button>}
    >
      <p><AccessHelpText text={accessHelp} /></p>
    </Modal>
  )
}
