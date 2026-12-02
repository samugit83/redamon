'use client'

/**
 * The chat's code highlighter: PrismLight with only the grammars the agent writes in (BUNDLE-1). The
 * full `Prism` build pulls refractor/all, about 600 grammars, into the drawer chunk. A fence in any
 * other language renders as plain text: refractor throws on an unregistered language, and the
 * highlighter answers the code unchanged.
 */
import SyntaxHighlighter from 'react-syntax-highlighter/dist/esm/prism-light'
import vscDarkPlus from 'react-syntax-highlighter/dist/esm/styles/prism/vsc-dark-plus'
import bash from 'react-syntax-highlighter/dist/esm/languages/prism/bash'
import go from 'react-syntax-highlighter/dist/esm/languages/prism/go'
import http from 'react-syntax-highlighter/dist/esm/languages/prism/http'
import javascript from 'react-syntax-highlighter/dist/esm/languages/prism/javascript'
import json from 'react-syntax-highlighter/dist/esm/languages/prism/json'
import markup from 'react-syntax-highlighter/dist/esm/languages/prism/markup'
import php from 'react-syntax-highlighter/dist/esm/languages/prism/php'
import powershell from 'react-syntax-highlighter/dist/esm/languages/prism/powershell'
import python from 'react-syntax-highlighter/dist/esm/languages/prism/python'
import sql from 'react-syntax-highlighter/dist/esm/languages/prism/sql'
import typescript from 'react-syntax-highlighter/dist/esm/languages/prism/typescript'
import yaml from 'react-syntax-highlighter/dist/esm/languages/prism/yaml'

// refractor registers a grammar under its own name and aliases (markup also answers html and xml,
// bash sh and shell, yaml yml); the first argument is not used.
for (const [name, grammar] of Object.entries({
  bash, go, http, javascript, json, markup, php, powershell, python, sql, typescript, yaml,
})) {
  SyntaxHighlighter.registerLanguage(name, grammar)
}

export function CodeHighlighter({ language, code }: { language: string; code: string }) {
  return (
    <SyntaxHighlighter style={vscDarkPlus} language={language} PreTag="div">
      {code}
    </SyntaxHighlighter>
  )
}
