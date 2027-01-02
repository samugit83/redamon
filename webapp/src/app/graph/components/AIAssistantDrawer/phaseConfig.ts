import type { ReactNode } from 'react'
import { Shield, Target, Zap } from 'lucide-react'
import { LOOP_MODEL_LABEL, isLoopModel } from '@/lib/agentInTheLoop'
import { CORE_PLUGIN_REGISTRY } from '@/lib/corePlugins/runtime'

/** Recursively extract plain text from React children (for copy-to-clipboard). */
export function extractTextFromChildren(children: ReactNode): string {
  if (children == null) return ''
  if (typeof children === 'string') return children
  if (typeof children === 'number') return String(children)
  if (Array.isArray(children)) return children.map(extractTextFromChildren).join('')
  const nested = typeof children === 'object' && 'props' in children
    ? (children.props as { children?: ReactNode } | null)?.children
    : undefined
  if (nested) return extractTextFromChildren(nested)
  return ''
}

/** Format prefixed model names for display (e.g. "openrouter/meta-llama/llama-4" → "llama-4 (OR)") */
export function formatModelDisplay(model: string): string {
  if (isLoopModel(model)) return LOOP_MODEL_LABEL
  if (model.startsWith('openai_compat/')) {
    const parts = model.slice('openai_compat/'.length).split('/')
    return `${parts[parts.length - 1]} (OA-Compat)`
  }
  if (model.startsWith('openrouter/')) {
    const parts = model.slice('openrouter/'.length).split('/')
    return `${parts[parts.length - 1]} (OR)`
  }
  if (model.startsWith('bedrock/')) {
    const simplified = model.slice('bedrock/'.length).replace(/^[^.]+\./, '').replace(/-\d{8}-v\d+:\d+$/, '')
    return `${simplified} (Bedrock)`
  }
  if (model.startsWith('deepseek/')) {
    return `${model.slice('deepseek/'.length)} (DeepSeek)`
  }
  return model
}

export const PHASE_CONFIG = {
  informational: {
    label: 'Informational',
    icon: Shield,
    color: '#059669',
    bgColor: 'rgba(5, 150, 105, 0.1)',
  },
  exploitation: {
    label: 'Exploitation',
    icon: Target,
    color: 'var(--status-warning)',
    bgColor: 'rgba(245, 158, 11, 0.1)',
  },
  post_exploitation: {
    label: 'Post-Exploitation',
    icon: Zap,
    color: 'var(--status-error)',
    bgColor: 'rgba(239, 68, 68, 0.1)',
  },
}

export const KNOWN_ATTACK_PATH_CONFIG: Record<string, { label: string; shortLabel: string; color: string; bgColor: string }> = {
  cve_exploit: {
    label: 'CVE (MSF)',
    shortLabel: 'CVE/MSF',
    color: 'var(--status-warning)',
    bgColor: 'rgba(245, 158, 11, 0.15)',
  },
  supply_chain_cicd: {
    label: 'CI/CD and Supply Chain',
    shortLabel: 'CICD',
    color: 'var(--accent-steel, #7393b3)',
    bgColor: 'rgba(115, 147, 179, 0.15)',
  },
  brute_force_credential_guess: {
    label: 'Credential Testing',
    shortLabel: 'CRED',
    color: 'var(--accent-secondary, #8b5cf6)',
    bgColor: 'rgba(139, 92, 246, 0.15)',
  },
  phishing_social_engineering: {
    label: 'Social Engineering Simulation',
    shortLabel: 'SE',
    color: 'var(--accent-tertiary, #ec4899)',
    bgColor: 'rgba(236, 72, 153, 0.15)',
  },
  denial_of_service: {
    label: 'Availability Testing',
    shortLabel: 'AVAIL',
    color: 'var(--status-error, #ef4444)',
    bgColor: 'rgba(239, 68, 68, 0.15)',
  },
  sql_injection: {
    label: 'SQL Injection',
    shortLabel: 'SQLi',
    color: 'var(--accent-info, #06b6d4)',
    bgColor: 'rgba(6, 182, 212, 0.15)',
  },
  orm_nosql_injection: {
    label: 'ORM / NoSQL Injection',
    shortLabel: 'NOSQL',
    color: 'var(--accent-green, #22c55e)',
    bgColor: 'rgba(34, 197, 94, 0.15)',
  },
  xss: {
    label: 'Cross-Site Scripting',
    shortLabel: 'XSS',
    color: 'var(--accent-success, #10b981)',
    bgColor: 'rgba(16, 185, 129, 0.15)',
  },
  client_side_dom: {
    label: 'Client-Side DOM Attacks',
    shortLabel: 'DOM',
    color: 'var(--accent-umber, #8f7355)',
    bgColor: 'rgba(143, 115, 85, 0.15)',
  },
  cross_origin_attacks: {
    label: 'Cross-Origin Attacks',
    shortLabel: 'XSITE',
    color: 'var(--accent-ice, #a5d8f3)',
    bgColor: 'rgba(165, 216, 243, 0.15)',
  },
  ssrf: {
    label: 'Server-Side Request Forgery',
    shortLabel: 'SSRF',
    color: 'var(--accent-orange, #f97316)',
    bgColor: 'rgba(249, 115, 22, 0.15)',
  },
  rce: {
    label: 'Remote Code Execution',
    shortLabel: 'RCE',
    color: 'var(--accent-rose, #f43f5e)',
    bgColor: 'rgba(244, 63, 94, 0.15)',
  },
  deserialization: {
    label: 'Insecure Deserialization',
    shortLabel: 'DESER',
    color: 'var(--accent-amber, #f59e0b)',
    bgColor: 'rgba(245, 158, 11, 0.15)',
  },
  template_injection: {
    label: 'Template Injection',
    shortLabel: 'SSTI',
    color: 'var(--accent-sky, #0ea5e9)',
    bgColor: 'rgba(14, 165, 233, 0.15)',
  },
  path_traversal: {
    label: 'Path Traversal / LFI / RFI',
    shortLabel: 'PATH',
    color: 'var(--accent-teal, #14b8a6)',
    bgColor: 'rgba(20, 184, 166, 0.15)',
  },
  race_condition: {
    label: 'Race Conditions',
    shortLabel: 'RACE',
    color: 'var(--accent-sand, #d6b27c)',
    bgColor: 'rgba(214, 178, 124, 0.15)',
  },
  business_logic: {
    label: 'Business Logic',
    shortLabel: 'LOGIC',
    color: 'var(--accent-copper, #c2703d)',
    bgColor: 'rgba(194, 112, 61, 0.15)',
  },
  api_protocol_attacks: {
    label: 'API Protocol Attacks',
    shortLabel: 'API',
    color: 'var(--accent-plum, #a0628f)',
    bgColor: 'rgba(160, 98, 143, 0.15)',
  },
  parser_differential: {
    label: 'Parser Differentials',
    shortLabel: 'PARSE',
    color: 'var(--accent-salmon, #f898a0)',
    bgColor: 'rgba(248, 152, 160, 0.15)',
  },
  access_control: {
    label: 'Broken Access Control',
    shortLabel: 'AUTHZ',
    color: 'var(--accent-indigo, #6366f1)',
    bgColor: 'rgba(99, 102, 241, 0.15)',
  },
  federated_identity: {
    label: 'OAuth / OIDC / SAML',
    shortLabel: 'SSO',
    color: 'var(--accent-fuchsia, #d946ef)',
    bgColor: 'rgba(217, 70, 239, 0.15)',
  },
  account_takeover: {
    label: 'Account Takeover',
    shortLabel: 'ATO',
    color: 'var(--accent-yellow, #eab308)',
    bgColor: 'rgba(234, 179, 8, 0.15)',
  },
  web_cache_poisoning: {
    label: 'Web Cache Poisoning',
    shortLabel: 'CACHE',
    color: 'var(--accent-olive, #6b8e23)',
    bgColor: 'rgba(107, 142, 35, 0.15)',
  },
  http_request_smuggling: {
    label: 'HTTP Request Smuggling / Desync',
    shortLabel: 'DESYNC',
    color: 'var(--accent-lime, #84cc16)',
    bgColor: 'rgba(132, 204, 22, 0.15)',
  },
  xxe: {
    label: 'XML External Entity',
    shortLabel: 'XXE',
    color: 'var(--accent-teal, #14b8a6)',
    bgColor: 'rgba(20, 184, 166, 0.15)',
  },
  crypto_attack: {
    label: 'Cryptographic Attacks',
    shortLabel: 'CRYPT',
    color: 'var(--accent-violet, #a855f7)',
    bgColor: 'rgba(168, 85, 247, 0.15)',
  },
  llm_application_attack: {
    label: 'AI Feature Attacks',
    shortLabel: 'AI',
    color: 'var(--accent-sage, #a3b18a)',
    bgColor: 'rgba(163, 177, 138, 0.15)',
  },
  cloud_iam: {
    label: 'Cloud IAM',
    shortLabel: 'CLOUD',
    color: 'var(--accent-lilac, #c9a0dc)',
    bgColor: 'rgba(201, 160, 220, 0.15)',
  },
}

/** Derive display config for any attack skill type (known, user, or unclassified). */
export function getAttackPathConfig(type: string): { label: string; shortLabel: string; color: string; bgColor: string } {
  if (KNOWN_ATTACK_PATH_CONFIG[type]) {
    return KNOWN_ATTACK_PATH_CONFIG[type]
  }
  const pluginSkill = CORE_PLUGIN_REGISTRY.attackSkills.find((s) => s.id === type)
  if (pluginSkill) {
    return {
      label: pluginSkill.name,
      shortLabel: pluginSkill.shortLabel,
      color: 'var(--accent-primary, #3b82f6)',
      bgColor: 'rgba(59, 130, 246, 0.15)',
    }
  }
  if (type.startsWith('user_skill:')) {
    return {
      label: 'User Skill',
      shortLabel: 'SKILL',
      color: 'var(--accent-primary, #3b82f6)',
      bgColor: 'rgba(59, 130, 246, 0.15)',
    }
  }
  const cleanName = type.replace(/-unclassified$/, '').replace(/_/g, ' ')
  const words = cleanName.split(' ').map((w: string) => w.charAt(0).toUpperCase() + w.slice(1))
  const label = words.join(' ')
  const shortLabel = words.length === 1
    ? label.slice(0, 5).toUpperCase()
    : words.map((w: string) => w[0]).join('').toUpperCase()
  return {
    label: `${label} (Unclassified)`,
    shortLabel,
    color: 'var(--text-secondary, #6b7280)',
    bgColor: 'rgba(107, 114, 128, 0.15)',
  }
}
