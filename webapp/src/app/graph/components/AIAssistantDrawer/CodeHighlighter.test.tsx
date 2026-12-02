/**
 * The chat's highlighter carries only the agent's grammars (BUNDLE-1, ORCHESTRATION §8): those and
 * their aliases are highlighted, any other language is shown as plain text, never dropped.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/components/AIAssistantDrawer/CodeHighlighter.test.tsx
 */
import { describe, test, expect, afterEach } from 'vitest'
import { render, cleanup } from '@testing-library/react'
import { CodeHighlighter } from './CodeHighlighter'

afterEach(cleanup)

const tokens = (container: HTMLElement) => container.querySelectorAll('.token').length

describe('CodeHighlighter', () => {
  test.each([
    ['bash', 'nmap -sV 192.0.2.10'], ['sh', 'echo "$HOME"'], ['python', 'def f(x):\n    return x'],
    ['javascript', 'const a = 1'], ['ts', 'let n: number = 1'], ['json', '{"host": "example.com"}'],
    ['yaml', 'host: example.com'], ['http', 'GET / HTTP/1.1\nHost: example.com'], ['sql', "SELECT * FROM users WHERE id = '1'"],
    ['xml', '<a href="x">y</a>'], ['html', '<b>y</b>'], ['go', 'func main() {}'], ['php', '<?php echo 1; ?>'],
    ['powershell', 'Get-Process | Select-Object Name'],
  ])('%s is highlighted', (language, code) => {
    const { container } = render(<CodeHighlighter language={language} code={code} />)
    expect(tokens(container)).toBeGreaterThan(0)
    expect(container.textContent).toBe(code)
  })

  test('a language without a grammar here is plain text, whole', () => {
    const code = 'fn main() { println!("hi"); }'
    const { container } = render(<CodeHighlighter language="rust" code={code} />)
    expect(tokens(container)).toBe(0)
    expect(container.textContent).toBe(code)
  })
})
