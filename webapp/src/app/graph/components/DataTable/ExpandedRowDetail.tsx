'use client'

import { memo, useMemo, useState, type ReactNode } from 'react'
import { ExternalLink } from '@/components/ui'
import { NODE_COLORS } from '../../config'
import { renderPropertyValue } from '../../utils/renderPropertyValue'
import { getNodeUrl, getUrlForTypeName, HIDDEN_KEYS } from '../../utils'
import type { TableRow } from '../../hooks/useTableData'
import { endpointExposureFields, isRouteExposureFinding, routeExposureDisplayFields } from '@/lib/routeExposureDisplay'
import { injectionPointDisplayFields, isInjectionPointFinding, parameterInjectionFields } from '@/lib/injectionPointDisplay'
import styles from './ExpandedRowDetail.module.css'

interface ExpandedRowDetailProps {
  row: TableRow
}

/** Items a connection list renders before it asks: a hub node can have thousands within 3 hops. */
export const CONN_LIST_CAP = 200

function CappedList<T>({ items, renderItem }: { items: readonly T[]; renderItem: (item: T, index: number) => ReactNode }) {
  const [all, setAll] = useState(false)
  const shown = all ? items : items.slice(0, CONN_LIST_CAP)
  return (
    <>
      <div className={styles.connList}>{shown.map(renderItem)}</div>
      {shown.length < items.length && (
        <button type="button" className={styles.showAll} onClick={() => setAll(true)}>
          Showing {shown.length} of {items.length} - Show all
        </button>
      )}
    </>
  )
}

export const ExpandedRowDetail = memo(function ExpandedRowDetail({ row }: ExpandedRowDetailProps) {
  const properties = Object.entries(row.node.properties)
    .filter(([key]) => !HIDDEN_KEYS.has(key))
    .sort(([a], [b]) => a.localeCompare(b))

  // Lazy BFS: computed on first expand, cached thereafter. Each row has its own
  // closures, so they change exactly when the row does.
  const { getLevel2, getLevel3 } = row
  const level2 = useMemo(() => getLevel2(), [getLevel2])
  const level3 = useMemo(() => getLevel3(), [getLevel3])

  const nodeUrl = useMemo(() => getNodeUrl(row.node), [row.node])

  // The table row carries its own CONFIRMS edges, unlike a raw property list.
  const routeExposure = useMemo(() => {
    const props = row.node.properties
    if (isRouteExposureFinding(row.node.type, props)) {
      const confirmed = row.connectionsIn.some(c => c.relationType === 'CONFIRMS')
      return routeExposureDisplayFields(props, confirmed)
    }
    return row.node.type === 'Endpoint' ? endpointExposureFields(props) : []
  }, [row])

  const injectionPoint = useMemo(() => {
    const props = row.node.properties
    if (isInjectionPointFinding(row.node.type, props)) {
      return injectionPointDisplayFields(props, row.connectionsIn.some(c => c.relationType === 'CONFIRMS'))
    }
    return row.node.type === 'Parameter' ? parameterInjectionFields(props) : []
  }, [row])

  const renderConnName = (nodeType: string, nodeName: string) => {
    const url = getUrlForTypeName(nodeType, nodeName)
    return url
      ? <ExternalLink href={url}>{nodeName}</ExternalLink>
      : nodeName
  }

  return (
    <div className={styles.detail}>
      <div className={styles.sections}>
        {/* The summary leads: a wide table stretches this row past the viewport,
            so a section after Properties starts off-screen. */}
        {routeExposure.length > 0 && (
          <div className={styles.section} data-testid="route-exposure-detail">
            <h4 className={styles.sectionTitle}>Route exposure</h4>
            <div className={styles.propsGrid}>
              {routeExposure.map(({ label, value }) => (
                <div key={label} className={styles.propRow}>
                  <span className={styles.propKey}>{label}</span>
                  <span className={styles.propValue}>{value}</span>
                </div>
              ))}
            </div>
          </div>
        )}

        {injectionPoint.length > 0 && (
          <div className={styles.section} data-testid="injection-point-detail">
            <h4 className={styles.sectionTitle}>Injection point</h4>
            <div className={styles.propsGrid}>
              {injectionPoint.map(({ label, value }) => (
                <div key={label} className={styles.propRow}>
                  <span className={styles.propKey}>{label}</span>
                  <span className={styles.propValue}>{value}</span>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Properties */}
        <div className={styles.section}>
          <h4 className={styles.sectionTitle}>Properties</h4>
          {properties.length === 0 ? (
            <p className={styles.empty}>No properties</p>
          ) : (
            <div className={styles.propsGrid}>
              {properties.map(([key, value]) => (
                <div key={key} className={styles.propRow}>
                  <span className={styles.propKey}>{key}</span>
                  <span className={styles.propValue}>
                    {key === 'name' && nodeUrl
                      ? <ExternalLink href={nodeUrl}>{String(value)}</ExternalLink>
                      : renderPropertyValue(value, key, row.node.type)}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Connections In */}
        <div className={styles.section}>
          <h4 className={styles.sectionTitle}>
            Connections In
            <span className={styles.connCount}>{row.connectionsIn.length}</span>
          </h4>
          {row.connectionsIn.length === 0 ? (
            <p className={styles.empty}>No incoming connections</p>
          ) : (
            <CappedList items={row.connectionsIn} renderItem={(conn, i) => (
              <div key={`${conn.nodeId}-${conn.relationType}-${i}`} className={styles.connItem}>
                <span
                  className={styles.connDot}
                  style={{ background: NODE_COLORS[conn.nodeType] || NODE_COLORS.Default }}
                />
                <span className={styles.connType}>{conn.nodeType}</span>
                <span className={styles.connName}>{renderConnName(conn.nodeType, conn.nodeName)}</span>
                <span className={styles.connRel}>{conn.relationType}</span>
              </div>
            )} />
          )}
        </div>

        {/* Connections Out */}
        <div className={styles.section}>
          <h4 className={styles.sectionTitle}>
            Connections Out
            <span className={styles.connCount}>{row.connectionsOut.length}</span>
          </h4>
          {row.connectionsOut.length === 0 ? (
            <p className={styles.empty}>No outgoing connections</p>
          ) : (
            <CappedList items={row.connectionsOut} renderItem={(conn, i) => (
              <div key={`${conn.nodeId}-${conn.relationType}-${i}`} className={styles.connItem}>
                <span
                  className={styles.connDot}
                  style={{ background: NODE_COLORS[conn.nodeType] || NODE_COLORS.Default }}
                />
                <span className={styles.connType}>{conn.nodeType}</span>
                <span className={styles.connName}>{renderConnName(conn.nodeType, conn.nodeName)}</span>
                <span className={styles.connRel}>{conn.relationType}</span>
              </div>
            )} />
          )}
        </div>

        {/* Level 2 */}
        <div className={styles.section}>
          <h4 className={styles.sectionTitle}>
            Level 2 (2 hops)
            <span className={styles.connCount}>{level2.length}</span>
          </h4>
          {level2.length === 0 ? (
            <p className={styles.empty}>No 2nd-level connections</p>
          ) : (
            <CappedList items={level2} renderItem={(conn, i) => (
              <div key={`l2-${conn.nodeId}-${i}`} className={styles.connItem}>
                <span
                  className={styles.connDot}
                  style={{ background: NODE_COLORS[conn.nodeType] || NODE_COLORS.Default }}
                />
                <span className={styles.connType}>{conn.nodeType}</span>
                <span className={styles.connName}>{renderConnName(conn.nodeType, conn.nodeName)}</span>
              </div>
            )} />
          )}
        </div>

        {/* Level 3 */}
        <div className={styles.section}>
          <h4 className={styles.sectionTitle}>
            Level 3 (3 hops)
            <span className={styles.connCount}>{level3.length}</span>
          </h4>
          {level3.length === 0 ? (
            <p className={styles.empty}>No 3rd-level connections</p>
          ) : (
            <CappedList items={level3} renderItem={(conn, i) => (
              <div key={`l3-${conn.nodeId}-${i}`} className={styles.connItem}>
                <span
                  className={styles.connDot}
                  style={{ background: NODE_COLORS[conn.nodeType] || NODE_COLORS.Default }}
                />
                <span className={styles.connType}>{conn.nodeType}</span>
                <span className={styles.connName}>{renderConnName(conn.nodeType, conn.nodeName)}</span>
              </div>
            )} />
          )}
        </div>
      </div>
    </div>
  )
})
