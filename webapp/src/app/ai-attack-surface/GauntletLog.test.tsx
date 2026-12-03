/**
 * The AI Gauntlet log view (AAS-1): it renders from the stream buffer, once per frame, keeps the
 * newest lines at the cap, and shows the older ones on request.
 */
import { describe, test, expect, afterEach } from 'vitest'
import { render, screen, fireEvent, cleanup } from '@testing-library/react'
import { DEFAULT_STREAM_CAP, StreamBuffer } from '@/lib/streamBuffer'
import { installManualFrames } from '@/lib/__testing__/animationFrames'
import type { AiAttackLogLine } from '@/hooks/useAiAttackSurface'
import { GauntletLog } from './GauntletLog'

afterEach(cleanup)
const frames = installManualFrames()

const line = (i: number): AiAttackLogLine => ({ log: `line ${i}`, level: 'info', timestamp: `t${i}` })

describe('GauntletLog', () => {
  test('nothing while the run has no line', () => {
    const { container } = render(<GauntletLog buffer={new StreamBuffer<AiAttackLogLine>()} />)
    expect(container.querySelector('pre')).toBeNull()
  })

  test('lines pushed in one frame appear together, after the frame', () => {
    const buffer = new StreamBuffer<AiAttackLogLine>()
    const { container } = render(<GauntletLog buffer={buffer} />)
    for (let i = 0; i < 50; i++) buffer.push(line(i))
    expect(container.querySelector('pre')).toBeNull()
    frames.run()
    expect(container.querySelectorAll('pre > div')).toHaveLength(50)
  })

  test('at the cap the newest lines stay on screen and the older ones load on request, in order', () => {
    const buffer = new StreamBuffer<AiAttackLogLine>()
    const { container } = render(<GauntletLog buffer={buffer} />)
    buffer.pushMany(Array.from({ length: DEFAULT_STREAM_CAP + 10 }, (_, i) => line(i)))
    frames.run()
    const rows = () => [...container.querySelectorAll('pre > div')].map(d => d.textContent)
    expect(rows()).toHaveLength(DEFAULT_STREAM_CAP)
    expect(rows()[0]).toBe('line 10')
    expect(rows().at(-1)).toBe(`line ${DEFAULT_STREAM_CAP + 9}`)

    fireEvent.click(screen.getByRole('button', { name: /Show earlier lines \(10 more\)/ }))
    expect(rows().slice(0, 11)).toEqual([...Array.from({ length: 10 }, (_, i) => `line ${i}`), 'line 10'])
    expect(screen.queryByRole('button', { name: /Show earlier lines/ })).toBeNull()
  })
})
