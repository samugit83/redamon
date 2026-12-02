'use client'

import { createContext, memo, useContext, useMemo, useState, type ComponentType, type RefObject } from 'react'

/**
 * The form's current values, as the form last rendered them. A section that skipped a render reads
 * them through its `data` (an event handler, a lazy callback), so it never acts on values older than
 * the form's: the same values it would have seen had it rendered on every change.
 */
export const LiveFormData = createContext<RefObject<object> | null>(null)

/** The columns a section has read from its `data`, ever; `all` once it walked every key. */
interface Tracker {
  keys: Set<string>
  all: boolean
}

function trackingView(data: object, tracker: Tracker, live: RefObject<object> | null): object {
  // Only the form's own values are read live; a section given other values reads those.
  const source = live && live.current === data ? () => live.current : () => data
  const track = (key: string | symbol) => {
    if (typeof key === 'string') tracker.keys.add(key)
  }
  return new Proxy({}, {
    get(_, key) {
      track(key)
      return Reflect.get(source(), key)
    },
    has(_, key) {
      track(key)
      return Reflect.has(source(), key)
    },
    ownKeys() {
      tracker.all = true
      return Reflect.ownKeys(source())
    },
    getOwnPropertyDescriptor(_, key) {
      track(key)
      const descriptor = Reflect.getOwnPropertyDescriptor(source(), key)
      // Reported configurable: the proxy's own target is an empty object.
      return descriptor ? { ...descriptor, configurable: true } : undefined
    },
    set(_, key, value) {
      return Reflect.set(source(), key, value)
    },
    deleteProperty(_, key) {
      return Reflect.deleteProperty(source(), key)
    },
  })
}

type Hidden = { sliceTracker: Tracker; sliceLive: RefObject<object> | null }

function sameSlice<P extends { data: object }>(prev: P & Hidden, next: P & Hidden): boolean {
  const keys = new Set([...Object.keys(prev), ...Object.keys(next)])
  for (const key of keys) {
    if (key === 'data') continue
    if (!Object.is(prev[key as keyof P], next[key as keyof P])) return false
  }
  if (prev.data === next.data) return true
  const { sliceTracker: tracker, sliceLive: live } = next
  // Values that are not the form's live ones are compared whole: a skipped section could not read them later.
  if (!live || live.current !== next.data || tracker.all) return false
  const before = prev.data as Record<string, unknown>
  const after = next.data as Record<string, unknown>
  for (const key of tracker.keys) {
    if (!Object.is(before[key], after[key])) return false
  }
  return true
}

/**
 * A form section that renders again only when a column it has read changed (PROJ-10), not on every
 * keystroke anywhere in the form. Its `data` is a view of the form's values that records each
 * column the section, its children, its effects and its handlers read; a change to any of them, to
 * any other prop, or a walk over every key (a spread, `Object.keys`) renders it as before. Reads
 * after a skipped render go to the form's current values (LiveFormData), so a handler never acts
 * on older ones.
 */
export function sliceMemo<P extends { data: object }>(Section: ComponentType<P>): ComponentType<P> {
  const Inner = memo(function SliceSection(props: P & Hidden) {
    const { sliceTracker, sliceLive, ...rest } = props
    const data = useMemo(() => trackingView(rest.data, sliceTracker, sliceLive), [rest.data, sliceTracker, sliceLive])
    return <Section {...(rest as unknown as P)} data={data} />
  }, sameSlice)
  function SliceMemo(props: P) {
    const [tracker] = useState<Tracker>(() => ({ keys: new Set(), all: false }))
    const live = useContext(LiveFormData)
    return <Inner {...props} sliceTracker={tracker} sliceLive={live} />
  }
  SliceMemo.displayName = `SliceMemo(${Section.displayName ?? Section.name ?? 'Section'})`
  return SliceMemo
}
