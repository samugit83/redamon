import { format } from 'node:util'
import { redactKeyShapes } from './redact'

/**
 * Masks secret shapes (access keys, tokens, private keys) in everything the webapp prints, so a
 * library that puts a request or an error in the log can't put a credential there with it.
 */
const METHODS = ['log', 'info', 'warn', 'error', 'debug'] as const
const REDACTED = Symbol.for('redamon.console.redacted')

type Print = ((...args: unknown[]) => void) & { [REDACTED]?: true }

export function redactConsole(target: Pick<Console, (typeof METHODS)[number]> = console): void {
  for (const method of METHODS) {
    const print = target[method] as Print
    // Next.js may load this module more than once in one process.
    if (print[REDACTED]) continue
    // Formatted first: a secret may sit in an object, in an Error's stack, or span two arguments.
    const masked: Print = (...args) => print.call(target, redactKeyShapes(format(...args)))
    masked[REDACTED] = true
    target[method] = masked
  }
}
