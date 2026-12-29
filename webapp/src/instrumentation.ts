// Next.js calls register() once as each runtime boots. The Node.js runtime masks secrets in what it
// prints, then reads the RBAC switches so a misconfigured one is logged at boot, not at the first
// request that reaches a Node.js route; the edge middleware never logs them (src/lib/authz/flags.ts).
export async function register(): Promise<void> {
  // The test wraps the imports, not an early return: only then does the edge bundle leave out the
  // Node.js modules behind them.
  if (process.env.NEXT_RUNTIME === 'nodejs') {
    const { redactConsole } = await import('./lib/plugins/consoleRedaction')
    redactConsole()
    const { rbacFlags } = await import('./lib/authz/flags')
    rbacFlags()
  }
}
