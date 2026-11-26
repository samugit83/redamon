import styles from '../insights.module.css'

/** Class names of the Insights module, kebab-case as written in insights.module.css. */
export function cx(...names: Array<string | false | null | undefined>): string {
  return names.filter(Boolean).map(n => styles[n as string] ?? n).join(' ')
}
