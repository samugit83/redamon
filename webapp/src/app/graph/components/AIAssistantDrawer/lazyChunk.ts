/**
 * A lazy chunk's loader that tries again before giving up. A tab left open across an update, or a
 * dropped connection, fails the first `import()` of a chunk; the next attempt fetches it again.
 * After the last attempt the error goes on to the route's error boundary (graph/error.tsx), which
 * reloads the page on a chunk error.
 */
export async function retryImport<T>(
  load: () => Promise<T>,
  { retries = 2, delayMs = 1_000 }: { retries?: number; delayMs?: number } = {},
): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    try {
      return await load()
    } catch (err) {
      if (attempt >= retries) throw err
      await new Promise((resolve) => setTimeout(resolve, delayMs * (attempt + 1)))
    }
  }
}
