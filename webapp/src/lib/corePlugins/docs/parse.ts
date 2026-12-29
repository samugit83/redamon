/**
 * A page of a plugin's docs, read as AI Navigator reads it: the port of `strip_inline_markdown`,
 * `github_slug`, `Slugger`, `_clean_lines` and the headings of `parse_page` in
 * agentic/navigator/wiki_index.py. The Navigator cites a heading by the anchor it computed, so the
 * viewer has to give that heading the same one. Both sides run
 * tests/fixtures/core_plugin_docs/page_vectors.json.
 */
export interface DocsHeading {
  /** 1 to 4. A deeper one has no anchor, for the Navigator neither. */
  level: number
  text: string
  /** Empty when nothing of the heading can stand in an address. */
  anchor: string
  /** Its line in `markdown`, counted from 1. */
  line: number
}

export interface ParsedPage {
  title: string
  headings: DocsHeading[]
  /** The text to show: without comments, the wiki's banner and lines that hold only a badge. */
  markdown: string
}

export const PAGE_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9-]{0,120}$/

const W = String.raw`[\p{L}\p{N}_]`
// Where Python's splitlines() ends a line.
const LINE_END = /\r\n|[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]/
const BANNER = /<!--\s*canonical-banner\s*-->[\s\S]*?<!--\s*canonical-banner\s*-->/g
const BADGE_LINE = /^\s*(<a\b[^>]*>\s*)?<img\b[^>]*>(\s*<\/a>)?\s*$/i
const HEADING_START = /^(#{1,4})\s/
/** A longer line is text. Taking the markup out of a heading takes time by the square of its length. */
const HEADING_MAX_CHARS = 500
const FENCE = /^\s*(```|~~~)/
const STAR = new RegExp(String.raw`(?<!${W}|\*)\*(?!\s)(.+?)(?<!\s)\*(?!${W}|\*)`, 'gu')
const UNDERSCORE = new RegExp(String.raw`(?<!${W})_(?!\s)(.+?)(?<!\s)_(?!${W})`, 'gu')

/** The text without its comments. One that never ends stays, as in `<!--.*?-->`, which is slow on many of them. */
function withoutComments(text: string): string {
  let kept = ''
  let from = 0
  for (;;) {
    const start = text.indexOf('<!--', from)
    const end = start < 0 ? -1 : text.indexOf('-->', start + 4)
    if (end < 0) return kept + text.slice(from)
    kept += text.slice(from, start)
    from = end + 3
  }
}

/** The level of a heading line and its text without the closing `#`s, or null for any other line. */
function headingLine(line: string): { level: number; text: string } | null {
  const start = HEADING_START.exec(line)
  // By characters, as Python counts them.
  if (!start || (line.length > HEADING_MAX_CHARS && [...line].length > HEADING_MAX_CHARS)) return null
  const rest = line.slice(start[0].length)
  if (rest === '') return null
  const whole = rest.trim()
  let end = whole.length
  while (whole[end - 1] === '#') end--
  // A heading of nothing but `#` is the first of them.
  return { level: start[1].length, text: whole.slice(0, end).trimEnd() || whole.slice(0, 1) }
}

/** The text a heading renders to: links, code ticks, emphasis and HTML tags removed. */
export function stripInlineMarkdown(text: string): string {
  return text
    .replace(/!\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/<[^>]+>/g, '')
    .replaceAll('`', '')
    .replace(/(\*\*|__)(.+?)\1/g, '$2')
    .replace(STAR, '$1')
    .replace(UNDERSCORE, '$1')
    .trim()
}

/** github-slugger's slug of an already rendered heading text, without the number of a repeated one. */
export function githubSlug(heading: string): string {
  return heading.toLowerCase().replace(/[^\p{L}\p{N}\p{M}\p{Pc} -]/gu, '').replaceAll(' ', '-')
}

/** github-slugger with its count for one page: `x`, `x-1`, `x-2`, … */
export class Slugger {
  readonly #seen = new Map<string, number>()

  slug(heading: string): string {
    const base = githubSlug(heading)
    let slug = base
    while (this.#seen.has(slug)) {
      const n = this.#seen.get(base)! + 1
      this.#seen.set(base, n)
      slug = `${base}-${n}`
    }
    this.#seen.set(slug, 0)
    return slug
  }
}

export function parsePage(name: string, raw: string): ParsedPage {
  const lines = withoutComments(raw.replace(BANNER, '')).split(LINE_END).filter((l) => !BADGE_LINE.test(l))
  const slugger = new Slugger()
  const headings: DocsHeading[] = []
  let fenced = false
  lines.forEach((line, i) => {
    if (FENCE.test(line)) fenced = !fenced
    const heading = fenced ? null : headingLine(line)
    if (!heading) return
    const text = stripInlineMarkdown(heading.text)
    headings.push({ level: heading.level, text, anchor: slugger.slug(text), line: i + 1 })
  })
  const first = headings[0]
  return { title: (first?.level === 1 && first.text) || name.replaceAll('-', ' '), headings, markdown: lines.join('\n') }
}
