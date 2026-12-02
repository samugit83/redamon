import { afterEach, expect, it, vi } from 'vitest'
import { createLabelSprite, LABEL_FONT_PX, LABEL_MAX_CHARS } from './labelSprite'

afterEach(() => { vi.restoreAllMocks() })

function stubCanvas() {
  const ctx = { font: '', fillStyle: '', textBaseline: '', measureText: (text: string) => ({ width: text.length * 10 }), fillText: vi.fn() }
  vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(ctx as unknown as CanvasRenderingContext2D)
  return ctx
}

it('draws a label once, at the small font size, on a canvas as wide as its text', () => {
  const ctx = stubCanvas()
  const sprite = createLabelSprite('host.example.com', 3, '#ffffff')
  expect(ctx.fillText).toHaveBeenCalledOnce()
  expect(ctx.font).toBe(`normal ${LABEL_FONT_PX}px system-ui`)
  const canvas = sprite.material.map.image as HTMLCanvasElement
  expect(canvas.height).toBe(LABEL_FONT_PX)
  expect(canvas.width).toBe('host.example.com'.length * 10)
  expect(sprite.scale.y).toBe(3)
  expect(sprite.scale.x).toBeCloseTo(3 * canvas.width / LABEL_FONT_PX)
})

it('cuts a long name, so a URL label is not a canvas thousands of pixels wide', () => {
  const ctx = stubCanvas()
  createLabelSprite(`https://example.com/${'a'.repeat(200)}`, 3, '#ffffff')
  const drawn = ctx.fillText.mock.calls[0][0] as string
  expect(drawn).toHaveLength(LABEL_MAX_CHARS)
  expect(drawn.endsWith('…')).toBe(true)
})
