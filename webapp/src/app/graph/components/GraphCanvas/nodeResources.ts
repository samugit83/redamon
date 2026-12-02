interface Disposable { dispose(): void }

/**
 * Materials and geometries shared by every 3D node that looks the same: one per colour and kind,
 * one geometry per shape and size, instead of a fresh pair for every node part.
 *
 * three-forcegraph disposes every child of a node it removes (and of every node on refresh()),
 * which would free a shared object still drawn by other nodes. A pooled object's own dispose() is
 * therefore a no-op; release() frees the whole pool when the canvas goes. A released object that is
 * drawn again is simply set up again by three, so a StrictMode re-mount stays correct.
 */
export function createNodeResources() {
  const pool = new Map<string, Disposable>()
  const releases: (() => void)[] = []

  function shared<T extends Disposable>(key: string, create: () => T): T {
    const existing = pool.get(key)
    if (existing) return existing as T
    const item = create()
    const release = item.dispose.bind(item)
    item.dispose = () => {}
    releases.push(release)
    pool.set(key, item)
    return item
  }

  return {
    material: <T extends Disposable>(key: string, create: () => T) => shared(`material:${key}`, create),
    geometry: <T extends Disposable>(key: string, create: () => T) => shared(`geometry:${key}`, create),
    release: () => releases.forEach(release => release()),
  }
}

export type NodeResources = ReturnType<typeof createNodeResources>
