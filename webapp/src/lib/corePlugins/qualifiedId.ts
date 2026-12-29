const NAME = /^[a-z][a-z0-9-]{0,59}$/

/** The plugin of an id that was checked when it was registered. */
export const pluginIdOf = (qualifiedId: string) => qualifiedId.split(':')[0]

/** Refuses an id that is not `<plugin id>:<name>` of this very plugin. */
export function checkQualifiedId(pluginId: string, id: string): void {
  const own = `${pluginId}:`
  if (typeof id !== 'string' || !id.startsWith(own) || !NAME.test(id.slice(own.length))) {
    throw new Error(`${id} is not ${own}<name>`)
  }
}
