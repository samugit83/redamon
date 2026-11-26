'use client'

function getCssVar(name: string): string {
  if (typeof window === 'undefined') return ''
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim()
}

/**
 * The validated chart palettes (styles/tokens/semantic.css CHARTS, light.css),
 * plus the chrome a chart draws with. Names drop the leading `--`. A chart
 * reads colour only from here, never a literal, so both themes stay validated.
 */
export const CHART_TOKENS = [
  'chart-tier-1', 'chart-tier-2', 'chart-tier-3', 'chart-tier-4',
  'chart-disp-reportable', 'chart-disp-candidate', 'chart-disp-info', 'chart-disp-excluded',
  'chart-cat-1', 'chart-cat-2', 'chart-cat-3', 'chart-cat-4',
  'chart-kev', 'chart-kev-other', 'chart-ok', 'chart-fail',
  'chart-cov-complete', 'chart-cov-noinput', 'chart-cov-partial', 'chart-cov-notscanned', 'chart-cov-failed',
  'chart-sec-live', 'chart-sec-noverdict', 'chart-sec-never', 'chart-sec-format', 'chart-sec-rejected',
  'chart-ev-general', 'chart-ev-scanner', 'chart-ev-proven', 'chart-rest',
  'bg-secondary', 'bg-tertiary', 'border-subtle', 'border-default',
  'text-primary', 'text-secondary', 'text-tertiary',
] as const

export type ChartToken = (typeof CHART_TOKENS)[number]
export type ChartColors = Record<ChartToken, string>

export function getChartTokens(): ChartColors {
  return Object.fromEntries(CHART_TOKENS.map(t => [t, getCssVar(`--${t}`)])) as ChartColors
}
