'use client'

import {
  useState,
  useRef,
  useCallback,
  useEffect,
  ReactNode,
  KeyboardEvent,
  createContext,
  useContext,
} from 'react'
import { createPortal } from 'react-dom'
import styles from './Menu.module.css'

interface MenuContextValue {
  isOpen: boolean
  close: () => void
}

const ITEMS = '[role="menuitem"]:not([disabled])'

const MenuContext = createContext<MenuContextValue | null>(null)

interface MenuProps {
  /**
   * The trigger's CONTENT, not a control of its own. The wrapper below is
   * already `role="button"` with its own tabIndex and key handling, so a
   * <button> passed here nests one interactive element inside another: two tab
   * stops, two things announced as buttons, and Enter firing both handlers.
   * Pass a span, an icon or text.
   */
  trigger: ReactNode
  /** Menu items */
  children: ReactNode
  /** Alignment relative to trigger */
  align?: 'left' | 'right'
  /**
   * Names the trigger for assistive technology. Needed whenever the trigger is
   * an icon, which has no text for the accessible name to come from.
   */
  ariaLabel?: string
}

export function Menu({ trigger, children, align = 'left', ariaLabel }: MenuProps) {
  const [isOpen, setIsOpen] = useState(false)
  const [position, setPosition] = useState({ top: 0, left: 0 })
  const triggerRef = useRef<HTMLDivElement>(null)
  const menuRef = useRef<HTMLDivElement>(null)

  const close = useCallback(() => {
    setIsOpen(false)
  }, [])

  // The items are out of the tab order, at the end of the document: focus has to be brought to them, and back.
  const closeToTrigger = useCallback(() => {
    setIsOpen(false)
    triggerRef.current?.focus()
  }, [])

  useEffect(() => {
    if (isOpen) menuRef.current?.querySelector<HTMLElement>(ITEMS)?.focus({ preventScroll: true })
  }, [isOpen])

  const toggle = useCallback(() => {
    setIsOpen((prev) => !prev)
  }, [])

  // Calculate position when opening
  useEffect(() => {
    if (isOpen && triggerRef.current) {
      const rect = triggerRef.current.getBoundingClientRect()
      const gap = 4

      let left = rect.left
      if (align === 'right') {
        left = rect.right
      }

      setPosition({
        top: rect.bottom + gap,
        left,
      })
    }
  }, [isOpen, align])

  // Handle click outside
  useEffect(() => {
    if (!isOpen) return

    const handleClickOutside = (e: MouseEvent) => {
      if (
        menuRef.current &&
        !menuRef.current.contains(e.target as Node) &&
        triggerRef.current &&
        !triggerRef.current.contains(e.target as Node)
      ) {
        close()
      }
    }

    document.addEventListener('mousedown', handleClickOutside)
    return () => document.removeEventListener('mousedown', handleClickOutside)
  }, [isOpen, close])

  // Handle escape key
  useEffect(() => {
    if (!isOpen) return

    const handleEscape = (e: globalThis.KeyboardEvent) => {
      if (e.key === 'Escape') {
        closeToTrigger()
      }
    }

    document.addEventListener('keydown', handleEscape)
    return () => document.removeEventListener('keydown', handleEscape)
  }, [isOpen, closeToTrigger])

  // Keyboard navigation
  const handleKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (!isOpen || !menuRef.current) return

    const items = menuRef.current.querySelectorAll<HTMLElement>(ITEMS)
    const currentIndex = Array.from(items).findIndex(
      (item) => item === document.activeElement
    )

    switch (e.key) {
      case 'ArrowDown':
        e.preventDefault()
        const nextIndex = currentIndex < items.length - 1 ? currentIndex + 1 : 0
        items[nextIndex]?.focus()
        break
      case 'ArrowUp':
        e.preventDefault()
        const prevIndex = currentIndex > 0 ? currentIndex - 1 : items.length - 1
        items[prevIndex]?.focus()
        break
      case 'Home':
        e.preventDefault()
        items[0]?.focus()
        break
      case 'End':
        e.preventDefault()
        items[items.length - 1]?.focus()
        break
      case 'Tab':
        // The browser goes on from the trigger, to what comes before or after it on the page.
        closeToTrigger()
        break
    }
  }

  const alignClass = align === 'right' ? styles.menuRight : ''

  return (
    <MenuContext.Provider value={{ isOpen, close: closeToTrigger }}>
      <div
        ref={triggerRef}
        className={styles.trigger}
        onClick={toggle}
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault()
            toggle()
          }
        }}
        role="button"
        tabIndex={0}
        aria-haspopup="menu"
        aria-expanded={isOpen}
        aria-label={ariaLabel}
        title={ariaLabel}
      >
        {trigger}
      </div>

      {isOpen &&
        typeof document !== 'undefined' &&
        createPortal(
          <div
            ref={menuRef}
            className={`${styles.menu} ${alignClass}`}
            style={{
              top: position.top,
              left: position.left,
            }}
            role="menu"
            onKeyDown={handleKeyDown}
          >
            {children}
          </div>,
          document.body
        )}
    </MenuContext.Provider>
  )
}

interface MenuItemProps {
  /** Item content */
  children: ReactNode
  /** Click handler */
  onClick?: () => void
  /** Icon to show before label */
  icon?: ReactNode
  /** Whether this is a destructive action */
  destructive?: boolean
  /** Whether item is disabled */
  disabled?: boolean
}

export function MenuItem({
  children,
  onClick,
  icon,
  destructive = false,
  disabled = false,
}: MenuItemProps) {
  const context = useContext(MenuContext)

  const handleClick = () => {
    if (disabled) return
    onClick?.()
    context?.close()
  }

  const handleKeyDown = (e: KeyboardEvent<HTMLButtonElement>) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault()
      handleClick()
    }
  }

  const classes = [
    styles.menuItem,
    destructive && styles.menuItemDestructive,
    disabled && styles.menuItemDisabled,
  ]
    .filter(Boolean)
    .join(' ')

  return (
    <button
      type="button"
      className={classes}
      onClick={handleClick}
      onKeyDown={handleKeyDown}
      role="menuitem"
      disabled={disabled}
      tabIndex={-1}
    >
      {icon && <span className={styles.menuItemIcon}>{icon}</span>}
      {children}
    </button>
  )
}

interface MenuLinkProps {
  children: ReactNode
  href: string
  icon?: ReactNode
}

/** A menu item that opens an address in a new tab, as a real link: middle click and "copy link" work. */
export function MenuLink({ children, href, icon }: MenuLinkProps) {
  const context = useContext(MenuContext)
  return (
    <a href={href} target="_blank" rel="noopener noreferrer" className={styles.menuItem} role="menuitem" tabIndex={-1} onClick={() => context?.close()}>
      {icon && <span className={styles.menuItemIcon}>{icon}</span>}
      {children}
    </a>
  )
}

export function MenuDivider() {
  return <div className={styles.menuDivider} role="separator" />
}

interface MenuLabelProps {
  children: ReactNode
}

export function MenuLabel({ children }: MenuLabelProps) {
  return <div className={styles.menuLabel}>{children}</div>
}
