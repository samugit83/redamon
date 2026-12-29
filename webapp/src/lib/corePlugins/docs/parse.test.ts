import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { parsePage } from './parse'

interface Vector { name: string; raw: string; title: string; headings: { level: number; text: string; anchor: string }[] }
const { pages } = JSON.parse(readFileSync(join(__dirname, '../../../../../tests/fixtures/core_plugin_docs/page_vectors.json'), 'utf8')) as { pages: Vector[] }

describe('a page has the headings and anchors that AI Navigator cites', () => {
  it.each(pages.map((p) => [p.name, p] as const))('%s', (name, { raw, title, headings }) => {
    const page = parsePage(name, raw)
    expect(page.title).toBe(title)
    expect(page.headings.filter((h) => h.anchor).map(({ level, text, anchor }) => ({ level, text, anchor }))).toEqual(headings)
  })

  it('and each heading names its own line of the text that is shown', () => {
    for (const { name, raw } of pages) {
      const { markdown, headings } = parsePage(name, raw)
      for (const h of headings) expect(markdown.split('\n')[h.line - 1]).toMatch(new RegExp(`^#{${h.level}}\\s`))
    }
    expect(pages.length).toBeGreaterThan(8)
  })
})
