'use client'

import React from 'react'
import { X, Loader2 } from 'lucide-react'
import { WikiInfoButton } from '@/components/ui/WikiInfoButton'
import { isLoopModel } from '@/lib/agentInTheLoop'
import { formatContextLength } from './modelUtils'
import type { ModelOption } from './modelUtils'
import { formatModelDisplay } from './phaseConfig'
import { LOOP_WIKI_URL } from './hooks/loopStatus'
import styles from './AIAssistantDrawer.module.css'

interface ModelPickerModalProps {
  showModelModal: boolean
  setShowModelModal: (v: boolean) => void
  modelSearch: string
  setModelSearch: (v: string) => void
  modelSearchRef: React.RefObject<HTMLInputElement | null>
  modelsLoading: boolean
  /** The failure with its cause; `true` when only the fact is known. */
  modelsError: boolean | string | null
  filteredModels: Record<string, ModelOption[]>
  /** This chat's model: the picker changes this chat only. */
  modelName?: string
  handleSelectModel: (id: string) => void
}

export function ModelPickerModal({
  showModelModal,
  setShowModelModal,
  modelSearch,
  setModelSearch,
  modelSearchRef,
  modelsLoading,
  modelsError,
  filteredModels,
  modelName,
  handleSelectModel,
}: ModelPickerModalProps) {
  if (!showModelModal) return null

  return (
    <div className={styles.settingsModalOverlay} onClick={() => setShowModelModal(false)}>
      <div className={`${styles.settingsModal} ${styles.modelModal}`} onClick={e => e.stopPropagation()}>
        <div className={styles.settingsModalHeader}>
          <h2 className={styles.settingsModalTitle}>Change Model (this chat only)</h2>
          <button className={styles.settingsModalClose} onClick={() => setShowModelModal(false)}>
            <X size={16} />
          </button>
        </div>
        <div className={styles.modelModalBody}>
          <input
            ref={modelSearchRef}
            className={styles.modelModalSearch}
            type="text"
            value={modelSearch}
            onChange={(e) => setModelSearch(e.target.value)}
            placeholder="Search models..."
            onKeyDown={(e) => {
              if (e.key === 'Escape') setShowModelModal(false)
            }}
          />
          <div className={styles.modelList}>
            {modelsLoading ? (
              <div className={styles.modelListEmpty}>
                <Loader2 size={16} className={styles.spinner} />
                <span>Loading models...</span>
              </div>
            ) : modelsError ? (
              <div className={styles.modelListEmpty}>
                <span>{typeof modelsError === 'string' ? modelsError : 'Failed to load models'}. Type a model ID manually:</span>
                {/* Saved on Enter: each keystroke would otherwise change the chat's model. */}
                <input
                  key={modelName || ''}
                  className={styles.modelModalManualInput}
                  type="text"
                  defaultValue={modelName || ''}
                  onKeyDown={(e) => {
                    const typed = e.currentTarget.value.trim()
                    if (e.key === 'Enter' && typed) handleSelectModel(typed)
                  }}
                  placeholder="e.g. claude-opus-4-6, gpt-5.2, openrouter/meta-llama/llama-4-maverick (Enter to use)"
                />
              </div>
            ) : Object.keys(filteredModels).length === 0 ? (
              <div className={styles.modelListEmpty}>
                {modelSearch ? `No models matching "${modelSearch}"` : 'No providers configured'}
              </div>
            ) : (
              Object.entries(filteredModels).map(([provider, models]) => (
                <div key={provider} className={styles.modelListGroup}>
                  <div className={styles.modelListGroupHeader}>{provider}</div>
                  {models.map(model => (
                    <div
                      key={model.id}
                      className={`${styles.modelListOption} ${model.id === modelName ? styles.modelListOptionSelected : ''}`}
                      onClick={() => handleSelectModel(model.id)}
                    >
                      <div className={styles.modelListOptionMain}>
                        <span className={styles.modelListOptionName}>{model.name}</span>
                        {model.context_length && (
                          <span className={styles.modelListOptionCtx}>{formatContextLength(model.context_length)}</span>
                        )}
                        {isLoopModel(model.id) && (
                          <WikiInfoButton target={LOOP_WIKI_URL} className={styles.modelListOptionWiki} />
                        )}
                      </div>
                      {model.description && (
                        <span className={styles.modelListOptionDesc}>{model.description}</span>
                      )}
                    </div>
                  ))}
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
