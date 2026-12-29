/**
 * What works whatever the state of a Core plugin's access, and what holds back its removal.
 *
 * Code, not data: the two lists of a manifest (`alwaysAvailable`, `removalRefusedWhile`) are only
 * added to these, so a plugin that declares nothing still can't lock a person out of their own
 * results. The same lists as core_hooks/safety_floor.py (safetyFloor.parity.test.ts).
 */
export const CORE_ALWAYS_AVAILABLE = ['delete', 'export', 'paste_key', 'read', 'remove', 'remove_and_delete_data'] as const

export const CORE_REMOVAL_REFUSED_WHILE = ['work_running'] as const

/** Whether `action` runs even while the plugin is locked; `declared` is its manifest's list. */
export function alwaysAvailable(action: string, declared: readonly string[] = []): boolean {
  return (CORE_ALWAYS_AVAILABLE as readonly string[]).includes(action) || declared.includes(action)
}

/** Every condition under which the plugin may not be removed, the core's first. */
export function removalRefusedWhile(declared: readonly string[] = []): string[] {
  return [...new Set([...CORE_REMOVAL_REFUSED_WHILE, ...declared])]
}
