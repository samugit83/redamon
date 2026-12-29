import type { StaysBehind } from '@/lib/corePlugins/updateFollow'

/** Why the newest RedAmon would leave a plugin behind: the same sentence in the update notice and on the plugin's card. */
export function staysBehindText({ displayName, installed, why }: StaysBehind, target: string): string {
  switch (why) {
    case 'access_ended':
      return `${displayName} ${installed} doesn't support RedAmon ${target}, and the version that does needs access that has ended.`
    case 'unreachable':
      return `Couldn't reach the releases of ${displayName} to find a version for RedAmon ${target}.`
    case 'refused':
      return `A version of ${displayName} for RedAmon ${target} was refused by RedAmon's own checks. The reason is in the webapp's log.`
    case 'busy':
      return `Another operation on a plugin is under way, so ${displayName} was not checked for RedAmon ${target}.`
    case 'none':
      return `No version of ${displayName} supports RedAmon ${target} yet.`
  }
}

/** The update that leaves these plugins behind. */
export const updateWithout = (ids: readonly string[]) => `./redamon.sh update${ids.map((id) => ` --without-core-plugin ${id}`).join('')}`
