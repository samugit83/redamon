import { createHash } from 'crypto'
import { NextResponse } from 'next/server'

/**
 * A JSON answer the browser may keep and revalidate (`private, no-cache`): its ETag is the hash of
 * the exact bytes this request receives, so it names whatever shaped them (the reader's read view,
 * their own access, a field selection). A tag minted for another reader, a logout and another
 * login on the same browser or an act-as switch included, matches only when that reader would get
 * these same bytes; any other request gets them in full.
 *
 * Call it only after the request was authorized: a 304 tells the caller what it already holds is
 * current, which is itself a read.
 *
 * `secret`: the answer carries values the browser must not keep on disk (the owner's credentials):
 * `no-store`, no ETag, never a 304.
 */
export function conditionalJson(request: Request, body: unknown, opts: { secret?: boolean } = {}): NextResponse {
  const text = JSON.stringify(body)
  if (opts.secret) {
    return new NextResponse(text, { status: 200, headers: { 'Cache-Control': 'no-store', 'Content-Type': 'application/json' } })
  }
  const etag = `"${createHash('sha256').update(text).digest('base64url')}"`
  const headers = { ETag: etag, 'Cache-Control': 'private, no-cache' }
  if (matchesIfNoneMatch(request.headers.get('if-none-match'), etag)) {
    return new NextResponse(null, { status: 304, headers })
  }
  return new NextResponse(text, { status: 200, headers: { ...headers, 'Content-Type': 'application/json' } })
}

/**
 * Whether `If-None-Match` lists `etag`. A weak copy of the tag counts (a compressing proxy may weaken
 * it); `*` never does, because it names no answer in particular.
 */
export function matchesIfNoneMatch(header: string | null, etag: string): boolean {
  if (!header) return false
  return header.split(',').some((tag) => tag.trim().replace(/^W\//, '') === etag)
}
