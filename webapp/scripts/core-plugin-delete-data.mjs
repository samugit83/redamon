/**
 * The webapp's half of `./redamon.sh core-plugin remove <plugin id> --delete-data`:
 *   docker compose exec -T webapp node scripts/core-plugin-delete-data.mjs <plugin id>
 *     prints what would be deleted
 *   docker compose exec -T webapp node scripts/core-plugin-delete-data.mjs <plugin id> <the id, typed again>
 *     deletes it, and asks the updater to remove the plugin
 *
 * It runs inside the container, so the internal key never reaches the host's shell.
 * Exit codes: 0 done; 1 refused or failed, with the reason on stderr.
 */
import { request } from 'node:http'
import { pathToFileURL } from 'node:url'

const PATH = '/api/internal/core-plugins/delete-data'

/** Not fetch(): it gives up after five minutes, and a large graph takes longer to delete. */
function call(method, path, body) {
  const bytes = body === undefined ? undefined : JSON.stringify(body)
  return new Promise((resolve, reject) => {
    const req = request({
      host: '127.0.0.1', port: process.env.PORT || 3000, method, path,
      headers: { 'x-internal-key': process.env.INTERNAL_API_KEY ?? '', ...(bytes ? { 'content-type': 'application/json' } : {}) },
    }, async (res) => {
      try {
        const chunks = []
        for await (const chunk of res) chunks.push(chunk)
        const answer = JSON.parse(Buffer.concat(chunks).toString('utf8'))
        if (res.statusCode < 300) resolve(answer)
        else reject(new Error(answer.error ?? `the webapp answered ${res.statusCode}`))
      } catch {
        reject(new Error(`the webapp answered ${res.statusCode}`))
      }
    })
    req.on('error', () => reject(new Error('the webapp does not answer. Is RedAmon running?')))
    req.end(bytes)
  })
}

const some = (names) => names !== undefined && names.length > 0

export function describeData({ pluginId, version, removed, owns }) {
  const lines = [
    some(owns.models) && `every row of ${owns.models.join(', ')}`,
    some(owns.columnResets) && `its settings: ${owns.columnResets.map((c) => `${c.model}.${c.column}`).join(', ')}`,
    some(owns.graphLabels) && `every graph node of ${owns.graphLabels.join(', ')}, in the saved scan versions too`,
    some(owns.paths) && `in every project: ${owns.paths.join(', ')}`,
    some(owns.logGroups) && `its logs in every project: ${owns.logGroups.join(', ')}`,
    some(owns.volumes) && `its volumes: ${owns.volumes.join(', ')}`,
    'its access key, if it has one that no other plugin uses',
  ].filter(Boolean)
  return `${pluginId} ${version}${removed ? ' was removed, and its data is still here' : ' is installed'}. This deletes, in all projects:\n${
    lines.map((l) => `  - ${l}\n`).join('')}`
}

async function main([pluginId, typedId]) {
  try {
    if (typedId === undefined) {
      process.stdout.write(describeData(await call('GET', `${PATH}?pluginId=${encodeURIComponent(pluginId ?? '')}`)))
    } else {
      const { deleted } = await call('POST', PATH, { pluginId, typedId })
      console.log(`Deleted: ${deleted.rows} rows, ${deleted.graphNodes} graph nodes (and those in ${deleted.savedVersions} saved scan versions), ${deleted.paths} folders, ${deleted.logGroups} log folders.`)
    }
    return 0
  } catch (error) {
    console.error(`ERROR: ${error.message}`)
    return 1
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) process.exit(await main(process.argv.slice(2)))
