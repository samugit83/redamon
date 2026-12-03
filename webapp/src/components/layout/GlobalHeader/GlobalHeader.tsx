'use client'

import type { ReactNode } from 'react'
import Image from 'next/image'
// Guarded (a dirty form prompts before the header navigates away) and prefetched only when idle.
import { HeaderLink as Link, HeaderPrefetcher } from './HeaderLink'
import { usePathname } from 'next/navigation'
import { Crosshair, FolderOpen, Shield, BookOpen, TrendingUp, FileText, Settings, Users, SlidersHorizontal, Network, Puzzle, LayoutDashboard } from 'lucide-react'
import { ThemeToggle } from '@/components/ThemeToggle'
import { ProjectSelector } from './ProjectSelector'
import { UserSelector } from './UserSelector'
import { AdminBanners } from '@/components/admin/CompatBanner'
import { ActAsBannerSlot } from '@/components/auth/ActAsBanner'
import { ProjectTransferBanners } from '@/components/projects/OwnershipTransfer/ProjectTransferBanners'
import { useAuth } from '@/providers/AuthProvider'
import type { PermissionId } from '@/lib/authz/permissions'
import { useCan, useRbacFlags } from '@/hooks/useCan'
import { holdsConsolePermission, openSections } from '@/app/admin/consoleSections'
import { useProject } from '@/providers/ProjectProvider'
import styles from './GlobalHeader.module.css'

export function GlobalHeader() {
  const pathname = usePathname()
  const { user, capabilities } = useAuth()
  const canReadUsers = useCan('users:read')
  // Governance switch on (step 6.1): "Admin" to the console replaces "Users", for any console permission.
  const governance = useRbacFlags()?.governance === true
  const holds = (p: PermissionId) => capabilities.has(p)
  const showAdmin = governance && holdsConsolePermission(holds)
  // Straight to the first section the console would open, not /admin and its client redirect.
  // 'no': the Shares section needs users:read, which opens Users first anyway.
  const adminHref = openSections(holds, 'no')[0]?.href ?? '/admin'
  const { projectId } = useProject()

  const coreNav: Array<{ label: string; href: string; icon: ReactNode; isNew?: boolean }> = [
    { label: 'Red Zone', href: '/graph', icon: <Crosshair size={14} /> },
    ...(projectId
      ? [{ label: 'Ops Config', href: `/projects/${projectId}/settings`, icon: <SlidersHorizontal size={14} /> }]
      : []),
    { label: 'CypherFix', href: '/cypherfix', icon: <Shield size={14} /> },
    { label: 'Insights', href: '/insights', icon: <TrendingUp size={14} /> },
    // TrafficMind table view is visible to everyone (view captured traffic for
    // their project). Only the TrafficMind *settings* (egress guard, master
    // switch) need platform:traffic_capture, gated on the /traffic page.
    { label: 'TrafficMind', href: '/traffic', icon: <Network size={14} /> },
    { label: 'Plugins', href: '/plugins', icon: <Puzzle size={14} /> },
    { label: 'Reports', href: '/reports', icon: <FileText size={14} /> },
  ]

  const prefetchHrefs = [
    ...coreNav.map((item) => item.href),
    '/projects',
    ...(showAdmin ? [adminHref] : []),
    ...(!governance && canReadUsers ? ['/settings/users'] : []),
    '/settings',
  ]

  return (
    <>
    <HeaderPrefetcher hrefs={prefetchHrefs} />
    <header className={styles.header}>
      <Link href="/graph" className={styles.logo}>
        <Image src="/logo.png" alt="RedAmon" width={28} height={28} className={styles.logoImg} />
        <span className={styles.logoText}>
          <span className={styles.logoAccent}>Red</span>Amon
        </span>
      </Link>

      <div className={styles.spacer} />

      <div className={styles.actions}>
        <nav className={styles.coreNav}>
          {coreNav.map(item => {
            const isActive = pathname === item.href || pathname.startsWith(`${item.href}/`)
            return (
              <Link
                key={item.href}
                href={item.href}
                className={`${styles.coreNavItem} ${isActive ? styles.coreNavItemActive : ''}`}
              >
                {item.icon}
                <span>{item.label}</span>
                {'isNew' in item && item.isNew && <span className={styles.newBadge}>New!</span>}
              </Link>
            )
          })}
        </nav>

        <Link
          href="/projects"
          className={`${styles.navItem} ${pathname === '/projects' || pathname.startsWith('/projects/') ? styles.navItemActive : ''}`}
        >
          <FolderOpen size={14} />
          <span>Projects</span>
        </Link>

        {showAdmin && (
          <Link
            href={adminHref}
            className={`${styles.navItem} ${pathname === '/admin' || pathname.startsWith('/admin/') ? styles.navItemActive : ''}`}
          >
            <LayoutDashboard size={14} />
            <span>IAM</span>
          </Link>
        )}

        {!governance && canReadUsers && (
          <Link
            href="/settings/users"
            className={`${styles.navItem} ${pathname === '/settings/users' ? styles.navItemActive : ''}`}
          >
            <Users size={14} />
            <span>Users</span>
          </Link>
        )}

        <div className={styles.divider} />

        <ProjectSelector />

        <div className={styles.divider} />

        <ThemeToggle />

        <div className={styles.divider} />

        <a
          href="https://github.com/samugit83/redamon/wiki"
          target="_blank"
          rel="noopener noreferrer"
          className={styles.helpLink}
          title="Wiki Documentation"
        >
          <BookOpen size={17} />
        </a>

        <div className={styles.divider} />

        <UserSelector />

        <div className={styles.divider} />

        <Link
          href="/settings"
          className={`${styles.helpLink} ${pathname === '/settings' ? styles.navItemActive : ''}`}
          title="Global Settings"
        >
          <Settings size={17} />
        </Link>
      </div>
    </header>
    {/* While an admin acts as someone (permissions switch on, step 3.14): on every page. */}
    <ActAsBannerSlot />
    {/* /api/auth/me sends `rbac` to administrator accounts only. */}
    <AdminBanners adminAccount={user?.rbac !== undefined} rbac={user?.rbac} pathname={pathname} />
    {/* Ownership transfer offers and the new owner's settings to re-pick (step 5.12): write sharing in force only. */}
    <ProjectTransferBanners />
    </>
  )
}
