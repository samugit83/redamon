'use client'

import { useState } from 'react'
import Link from 'next/link'
import { useQuery } from '@tanstack/react-query'
import { PluginBadges } from '@/components/plugins/PluginBadge'
import plugins from '@/components/plugins/plugins.module.css'
import type { CoreCard as Card, CorePage } from '@/lib/corePlugins/cardModel'
import { pluginDocsHref } from '@/lib/corePlugins/docs/href'
import type { StaysBehind } from '@/lib/corePlugins/updateFollow'
import { AccessLine } from '../access/AccessLine'
import { useNoticeMark, useReloadPlugins } from '../client'
import { staysBehindText } from '../updateText'
import { doing, OperationProgress } from './OperationProgress'
import { newerThan, versionsQuery } from './InstallDialog'
import styles from './manage.module.css'

export type CoreCardAction = 'versions' | 'renew' | 'help' | 'choose' | 'remove' | 'remove-data' | 'delete-kept'

interface CoreCardProps {
  card: Card
  managedBy: CorePage['managedBy']
  /** The newest RedAmon leaves this plugin behind, and why. For Root. */
  behind?: { target: string; plugin: StaysBehind }
  onAction: (action: CoreCardAction, card: Card) => void
}

/** A Core plugin on the Plugins page: for everyone what it is and its docs, for Root everything else. */
export function CoreCard({ card, managedBy, behind, onAction }: CoreCardProps) {
  const { root } = card
  const installed = root ? root.status === 'installed' : true
  const locked = root?.accessState?.state === 'locked'
  // A failed operation keeps its reason on the card until it is closed, but nothing is under way any more.
  const [failedAt, setFailedAt] = useState<number>()
  const running = root?.operation && new Date(root.operation.startedAt).getTime() !== failedAt ? root.operation : null
  return (
    <div className={`card ${plugins.pluginCard}`} data-testid={`core-plugin-card-${card.id}`}>
      <div className="cardHeader">
        <div className={plugins.cardHead}>
          <div className={plugins.titleRow}>
            <h3 className="cardTitle">{card.displayName}</h3>
            <PluginBadges runtime="core" access={card.access} />
          </div>
          <span className={`chip ${!installed ? 'chipSecondary' : locked ? 'chipError' : 'chipSuccess'}`} data-testid="plugin-state">
            {running ? `${doing(running.operation)}…` : !installed ? 'Not installed' : locked ? 'Locked' : 'Installed'}
          </span>
        </div>
      </div>
      <div className={`cardBody ${plugins.cardBody}`}>
        <div className={plugins.cardMain}>
          <div className={styles.facts}>
            {installed && card.version && <span>Installed {card.version}</span>}
            {root?.status === 'removed' && <span>Removed. Its data is still here, and is found again when you install it again.</span>}
            {root && <RootFacts card={card} root={root} />}
            {!root && managedBy === 'host' && (
              <span>Core plugins are managed from the command line while identity is off: <code className={styles.command}>./redamon.sh core-plugin status</code></span>
            )}
            {behind && <span className={styles.amber}>{staysBehindText(behind.plugin, behind.target)}</span>}
          </div>
          {root?.operation && <OperationProgress pluginId={card.id} displayName={card.displayName} operation={root.operation} onFailure={setFailedAt} />}
          {root?.failed && !root.operation && (
            <div className={plugins.error} role="alert">{doing(root.failed.operation)} failed: {root.failed.reason}</div>
          )}
          <div className={plugins.actions}>
            {card.docs && installed && <Link className="secondaryButton" href={pluginDocsHref(card.id)}>Docs</Link>}
            {root?.startHere && <StartHere pluginId={card.id} page={root.startHere} className="textButton">Start here</StartHere>}
            {root && !root.operation && <RootActions root={root} onAction={(action) => onAction(action, card)} />}
          </div>
        </div>
      </div>
    </div>
  )
}

type Root = NonNullable<Card['root']>

function RootFacts({ card, root }: { card: Card; root: Root }) {
  const versions = useQuery({ ...versionsQuery(card.id), enabled: root.status === 'installed' && root.repository !== null && !root.operation })
  const newer = versions.data ? newerThan(versions.data).find((v) => v.problem === null) : undefined
  return (
    <>
      {newer && <span>{newer.version} is available</span>}
      {root.accessState && <AccessLine access={root.accessState} />}
      {root.works && (
        <span>
          Works with RedAmon {root.works.redamon} and Core plugin interface {root.works.coreHooks} (this RedAmon has {root.works.runningCoreHooks})
        </span>
      )}
      {root.status !== 'installing' && (
        <span>{root.repository ? `From ${root.repository}` : 'Built on this machine, from no repository'}</span>
      )}
      {root.devKey && <span className={styles.amber}>Signed with the development key {root.devKey}</span>}
    </>
  )
}

function RootActions({ root, onAction }: { root: Root; onAction: (action: CoreCardAction) => void }) {
  if (root.status === 'removed') {
    return (
      <>
        {root.repository && <button type="button" className="secondaryButton" onClick={() => onAction('versions')}>Install again…</button>}
        <button type="button" className={`secondaryButton ${plugins.danger}`} onClick={() => onAction('delete-kept')}>Delete its data…</button>
      </>
    )
  }
  if (root.status === 'installing') return null
  const state = root.accessState?.state
  return (
    <>
      {state && state !== 'active' && <button type="button" className="primaryButton" onClick={() => onAction('renew')}>Paste a new access key</button>}
      {state === 'active' && <button type="button" className="textButton" onClick={() => onAction('renew')}>New access key…</button>}
      {root.accessState && <button type="button" className="textButton" onClick={() => onAction('help')}>How to renew</button>}
      {state === 'locked' && <button type="button" className="secondaryButton" onClick={() => onAction('choose')}>Choose what to do…</button>}
      {root.repository && <button type="button" className="secondaryButton" onClick={() => onAction('versions')}>Versions…</button>}
      <button type="button" className={`secondaryButton ${plugins.danger}`} onClick={() => onAction('remove')}>Remove plugin…</button>
      <button type="button" className={`secondaryButton ${plugins.danger}`} onClick={() => onAction('remove-data')}>Remove and delete its data…</button>
    </>
  )
}

/** Opens Getting Started in a tab of its own, and is not offered again. */
export function StartHere({ pluginId, page, className, children }: { pluginId: string; page: string; className?: string; children: React.ReactNode }) {
  const mark = useNoticeMark()
  const reload = useReloadPlugins()
  const opened = () => void mark(pluginId, 'getting_started').then(reload)
  return (
    <a className={className} href={pluginDocsHref(pluginId, page)} target="_blank" rel="noopener noreferrer" onClick={opened}>
      {children}
    </a>
  )
}
