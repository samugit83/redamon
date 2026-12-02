import { useState, useEffect, useCallback, useRef } from 'react'
import { formatApiError, toApiError } from '@/lib/apiError'
import { MODELS_LOAD_FAILED } from '@/components/shared/modelOptions'
import { useModelOptions } from '@/hooks/useModelOptions'
import { useOwnerCatalogSource } from '@/hooks/useOwnerCatalog'
import type { ModelOption } from '../modelUtils'

const NO_MODELS: Record<string, ModelOption[]> = {}

/**
 * The drawer's "Change Model" picker. On a project the person does not own (step 5.7) the agent runs
 * on the OWNER's providers: the picker lists the owner's models from the owner catalog (read at
 * Manage only) and, below Manage, does not open: `modelRefusal` says why. Otherwise the person's own
 * models, the shared query every picker reads, asked when the picker first opens.
 */
export function useModelPicker(userId: string, onModelChange?: (modelId: string) => void) {
  const owner = useOwnerCatalogSource()
  const fromOwner = owner !== null
  const modelRefusal = owner?.pickRefusal ?? null
  const [showModelModal, setShowModelModalState] = useState(false)
  const [modelSearch, setModelSearch] = useState('')
  const modelSearchRef = useRef<HTMLInputElement>(null)
  const own = useModelOptions(userId, { enabled: showModelModal && !fromOwner })
  const ownModels = own.data ?? NO_MODELS
  const ownModelsLoading = own.isFetching && !own.data
  // Null, or the failure with its cause, e.g. "Failed to load models (agent_unreachable · HTTP 503)".
  const ownModelsError = own.error && !own.isFetching
    ? formatApiError({ ...toApiError(own.error, MODELS_LOAD_FAILED), reason: MODELS_LOAD_FAILED })
    : null

  const setShowModelModal = useCallback((show: boolean) => {
    if (show && modelRefusal) return
    setShowModelModalState(show)
    if (!show) setModelSearch('')
  }, [modelRefusal])

  const allModels = fromOwner ? owner.models ?? NO_MODELS : ownModels
  const modelsLoading = fromOwner ? owner.modelsStatus === 'loading' : ownModelsLoading
  const modelsError = fromOwner
    ? (owner.modelsStatus === 'error' ? owner.modelsError ?? MODELS_LOAD_FAILED : null)
    : ownModelsError

  // Auto-focus search when modal opens (closing it clears the search, in setShowModelModal)
  useEffect(() => {
    if (showModelModal) {
      setTimeout(() => modelSearchRef.current?.focus(), 0)
    }
  }, [showModelModal])

  // Filter models by search
  const filteredModels: Record<string, ModelOption[]> = {}
  if (showModelModal) {
    const lowerSearch = modelSearch.toLowerCase()
    for (const [provider, models] of Object.entries(allModels)) {
      const filtered = models.filter(m =>
        m.id.toLowerCase().includes(lowerSearch) ||
        m.name.toLowerCase().includes(lowerSearch) ||
        m.description.toLowerCase().includes(lowerSearch)
      )
      if (filtered.length > 0) filteredModels[provider] = filtered
    }
  }

  const handleSelectModel = useCallback((id: string) => {
    onModelChange?.(id)
    setShowModelModal(false)
  }, [onModelChange, setShowModelModal])

  return {
    showModelModal,
    setShowModelModal,
    modelRefusal,
    modelSearch,
    setModelSearch,
    modelsLoading,
    modelsError,
    filteredModels,
    handleSelectModel,
    modelSearchRef,
  }
}
