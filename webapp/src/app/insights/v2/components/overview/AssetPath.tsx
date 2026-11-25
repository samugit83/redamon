'use client'

import type { CSSProperties } from 'react'
import type { SurfaceAnswer } from '@/lib/insights/types'
import { fmt } from '../../ui/primitives'
import { cx } from '../../ui/cx'

const NODE_C: Record<string, string> = {
  Domain: 'var(--node-domain)', Subdomain: 'var(--node-subdomain)', IP: 'var(--node-ip)', Port: 'var(--node-port)',
  Service: 'var(--node-service)', BaseURL: 'var(--node-baseurl)', Endpoint: 'var(--node-endpoint)',
  Parameter: 'var(--node-parameter)', Technology: 'var(--node-technology)',
}

/** Domain → … → Parameter as the graph holds it; IP mode swaps the first nodes for the targets. */
export function AssetPath({ s }: { s: SurfaceAnswer }) {
  const c = s.counts
  const live = s.subdomainStatus.filter(x => /^(2xx|3xx|401\/403|404|5xx|other http)$/.test(x.status)).reduce((n, x) => n + x.count, 0)
  const unverified = s.subdomainStatus.find(x => x.status === 'unverified')?.count ?? 0
  const redirect = s.parameterCategories.find(p => p.category === 'redirect_params')?.count ?? 0
  const nodes: [string, string, number, string][] = s.ipMode
    ? [
      ['IP', 'Target IPs', c.ips, `${s.ipOwnership.dedicated} dedicated · ${s.ipOwnership.unknown} unknown`],
      ['Port', 'Open ports', c.ports, `${fmt(c.portsPassiveOnly)} passive only`],
      ['Service', 'Services', c.services, 'nmap -sV / OSINT'],
      ['BaseURL', 'Base URLs', c.baseUrls, 'HTTP-probed'],
      ['Endpoint', 'Endpoints', c.endpoints, `${fmt(c.endpointsDeclaredOnly)} declared-only`],
      ['Parameter', 'Parameters', c.parameters, `${fmt(redirect)} redirect / URL-typed`],
      ['Technology', 'Technologies', c.technologies, `${fmt(c.techWithCves)} carry known CVEs`],
      ['Domain', 'Hostnames', (s.ipHostnames?.scanned ?? 0) + (s.ipHostnames?.recorded ?? 0),
        `${fmt(s.ipHostnames?.scanned ?? 0)} scanned · ${fmt(s.ipHostnames?.recorded ?? 0)} recorded only`],
    ]
    : [
      ['Domain', 'Org domains', c.domains, s.domain?.isWildcardZone ? 'wildcard zone' : 'no wildcard'],
      ['Subdomain', 'Subdomains', c.subdomains, `${fmt(live)} answered HTTP · ${fmt(unverified)} unverified`],
      ['IP', 'IP addresses', c.ips, `${fmt(s.ipOwnership.dedicated)} dedicated · ${fmt(s.ipOwnership.shared_edge)} shared edge`],
      ['Port', 'Open ports', c.ports, `${fmt(c.portsPassiveOnly)} passive only`],
      ['BaseURL', 'Base URLs', c.baseUrls, 'HTTP-probed services'],
      ['Endpoint', 'Endpoints', c.endpoints, `${fmt(c.endpointsDeclaredOnly)} declared-only · ${fmt(c.endpointsQuarantined)} quarantined`],
      ['Parameter', 'Parameters', c.parameters, `${fmt(redirect)} redirect / URL-typed`],
      ['Technology', 'Technologies', c.technologies, `${fmt(c.techWithCves)} carry known CVEs`],
    ]
  return (
    <div className={cx('path')}>
      {nodes.map(([label, name, n, d]) => (
        <div className={cx('path-node')} key={name}>
          <div className={cx('n')}>{fmt(n)}</div>
          <div className={cx('l')}><i style={{ '--c': NODE_C[label] } as CSSProperties} />{name}</div>
          <div className={cx('d')}>{d}</div>
        </div>
      ))}
    </div>
  )
}
