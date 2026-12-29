/**
 * The webapp's half of `./redamon.sh update` with a Core plugin that does not work with the new version:
 *   docker compose exec -T webapp node scripts/core-plugin-update-check.mjs <redamon> <core hooks> <plugin id>...
 *
 * Prints one line for each plugin (webapp/src/lib/corePlugins/updateCheck.ts):
 *   <plugin id> covered <version>    and when every line says so, the updater was handed them all
 *   <plugin id> access_ended | unreachable | none | refused | busy
 *
 * It runs inside the container, so the internal key never reaches the host's shell.
 * Exit codes: 0 answered; 1 not, with the reason on stderr.
 */
const [redamon, coreHooks, ...plugins] = process.argv.slice(2)
try {
  const answer = await fetch(`http://127.0.0.1:${process.env.PORT || 3000}/api/internal/core-plugins/update-check`, {
    method: 'POST',
    headers: { 'x-internal-key': process.env.INTERNAL_API_KEY ?? '', 'content-type': 'application/json' },
    body: JSON.stringify({ redamon, coreHooks, plugins }),
    // Every package is downloaded before it answers. fetch() itself gives up after five minutes.
    signal: AbortSignal.timeout(280_000),
  })
  if (!answer.ok) throw new Error(`the webapp answered ${answer.status}`)
  for (const { pluginId, answer: said, version } of (await answer.json()).plugins) {
    console.log([pluginId, said, version].filter(Boolean).join(' '))
  }
} catch (error) {
  console.error(`ERROR: ${error.message}`)
  process.exitCode = 1
}
