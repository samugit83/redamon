/**
 * The plugin screen the person is looking at, or null on a core one. AI Navigator sends it with a
 * question, so the answer starts from that screen's page of the plugin's docs.
 */
let active: string | null = null

export function activeSlot(): string | null {
  return active
}

/** Marks a plugin screen as shown; call the answer when it goes. */
export function showSlot(id: string): () => void {
  active = id
  return () => {
    // The next screen may already have taken its place.
    if (active === id) active = null
  }
}
