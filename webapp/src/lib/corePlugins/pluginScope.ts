import { createContext, useContext } from 'react'

/**
 * Whose screen is drawn. The slot host sets it from the registered entry, so what the hooks show (docs,
 * access) is always of the plugin whose screen it is, whatever its code asks for.
 */
export const PluginScope = createContext<string | null>(null)

export function usePluginScope(): string {
  const pluginId = useContext(PluginScope)
  if (!pluginId) throw new Error('this hook works only inside a screen that the plugin added to a slot')
  return pluginId
}
