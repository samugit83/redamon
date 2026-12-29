import { NextResponse, type NextRequest } from 'next/server'
import type { AuditActor } from '@/lib/auditActor'
import { auditActorOf, sessionActor } from '@/lib/auditActor'
import { refuseWhileActingAs } from '@/lib/authz/actAsRefusals'
import { rbacFlags } from '@/lib/authz/flags'
import { requireRootPower } from '@/lib/authz/rootPowers'
import { isInternalRequest, type Session } from '@/lib/session'

/**
 * The proof that a Core operation was confirmed by Root: its account, read fresh, with its own
 * password, on this request. A Core plugin runs with full access to the server, so the functions that
 * install one take this object and nothing else, and a caller that skipped a check has none to give.
 */
export interface RootProof {
  readonly actor: AuditActor
}

const MAX_AGE_MS = 60_000
const given = new WeakMap<RootProof, number>()

const ROOT_ONLY = 'Only Root can install, update or remove a Core plugin.'

/** The proof, or the refusal to answer with. The password is asked for last, so a refused call costs no attempt. */
export async function proveRootPower(request: NextRequest, session: Session, password: unknown): Promise<RootProof | NextResponse> {
  // Without the identity switch no account is Root, and nothing else may stand in for it.
  if (!rbacFlags().identity) {
    return NextResponse.json({
      error: 'Core plugins are managed from the server while accounts have no Root (RBAC_IDENTITY_ENABLED is off): run ./redamon.sh core-plugin apply.',
      code: 'core_plugins_from_host',
    }, { status: 403 })
  }
  const refusal = (await refuseWhileActingAs({ session, always: true }, 'manage_core_plugins'))
    ?? (await requireRootPower(request, session, password, ROOT_ONLY))
  if (refusal) return refusal
  return give(auditActorOf(sessionActor(session)))
}

/**
 * The proof of the server's own command line, which holds the master internal key and needs no account:
 * whoever can run ./redamon.sh there can do all of this anyway. Its audit rows name nobody.
 */
export function proveHost(request: NextRequest): RootProof | NextResponse {
  if (!isInternalRequest(request)) return NextResponse.json({ error: 'Unauthorized', code: 'unauthorized' }, { status: 401 })
  return give(auditActorOf(null))
}

function give(actor: AuditActor): RootProof {
  const proof: RootProof = Object.freeze({ actor })
  given.set(proof, Date.now())
  return proof
}

/** Who confirmed it. Good for one operation: a second one asks for the password again. */
export function spendRootProof(proof: RootProof): AuditActor {
  const at = given.get(proof)
  given.delete(proof)
  if (at === undefined || Date.now() - at > MAX_AGE_MS) throw new Error('a Core operation needs a fresh proof from proveRootPower')
  return proof.actor
}
