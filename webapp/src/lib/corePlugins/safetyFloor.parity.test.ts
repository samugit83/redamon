/**
 * One safety floor in two languages: the webapp's lists and Python's are the same.
 *
 * @vitest-environment node
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { CORE_ALWAYS_AVAILABLE, CORE_REMOVAL_REFUSED_WHILE, alwaysAvailable, removalRefusedWhile } from './safetyFloor'

const python = readFileSync(join(__dirname, '../../../../core_hooks/safety_floor.py'), 'utf8')

function listed(name: string): string[] {
  const body = new RegExp(`^${name} = \\(([^)]*)\\)$`, 'm').exec(python)?.[1]
  if (body === undefined) throw new Error(`${name} is not in safety_floor.py`)
  return [...body.matchAll(/"([^"]+)"/g)].map((m) => m[1])
}

describe('the safety floor', () => {
  it('is the same in Python', () => {
    expect(listed('CORE_ALWAYS_AVAILABLE')).toEqual([...CORE_ALWAYS_AVAILABLE])
    expect(listed('CORE_REMOVAL_REFUSED_WHILE')).toEqual([...CORE_REMOVAL_REFUSED_WHILE])
  })

  it('holds whatever a manifest declares, which only adds', () => {
    for (const declared of [undefined, [], ['clean_up']]) {
      expect(CORE_ALWAYS_AVAILABLE.every((a) => alwaysAvailable(a, declared))).toBe(true)
      expect(removalRefusedWhile(declared)).toEqual(expect.arrayContaining([...CORE_REMOVAL_REFUSED_WHILE]))
    }
    expect(alwaysAvailable('clean_up', ['clean_up'])).toBe(true)
    expect(alwaysAvailable('clean_up')).toBe(false)
    expect(removalRefusedWhile(['tunnel_open', 'work_running'])).toEqual(['work_running', 'tunnel_open'])
  })
})
