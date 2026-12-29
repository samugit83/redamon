/**
 * The webapp's half of `./redamon.sh core-plugin apply`, `dev-install` and `remove`, once the updater has
 * ended: the webapp records what it did.
 *   docker compose exec -T webapp node scripts/core-plugin-settle.mjs
 *
 * It runs inside the container, so the internal key never reaches the host's shell.
 * Exit codes: 0 recorded; 1 not now, and the webapp does it by itself within a few minutes.
 */
try {
  const answer = await fetch(`http://127.0.0.1:${process.env.PORT || 3000}/api/internal/core-plugins/settle`, {
    method: 'POST', headers: { 'x-internal-key': process.env.INTERNAL_API_KEY ?? '' }, signal: AbortSignal.timeout(30_000),
  })
  if (!answer.ok) throw new Error(`the webapp answered ${answer.status}`)
} catch (error) {
  console.error(`Not recorded yet: ${error.message}`)
  process.exitCode = 1
}
