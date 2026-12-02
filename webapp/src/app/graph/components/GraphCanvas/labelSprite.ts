import * as THREE from 'three'

/**
 * Pixel height of a label's text on its canvas. three-spritetext draws at 90 px, once more for
 * every property set after construction (three canvases and textures per graph label); 48 px stays
 * sharp at the distances a label is shown on a 2x display, for about a quarter of the memory.
 */
export const LABEL_FONT_PX = 48
/** Longer names are cut: a full URL as a label is a canvas thousands of pixels wide. */
export const LABEL_MAX_CHARS = 48

export function labelText(text: string) {
  return text.length > LABEL_MAX_CHARS ? `${text.slice(0, LABEL_MAX_CHARS - 1)}…` : text
}

/**
 * A camera-facing text sprite, drawn once, `height` world units tall. Without a 2D context (jsdom)
 * it is an untextured sprite of the same size.
 */
export function createLabelSprite(text: string, height: number, color: string, weight: 'normal' | 'bold' = 'normal') {
  const shown = labelText(text)
  const font = `${weight} ${LABEL_FONT_PX}px system-ui`
  const canvas = document.createElement('canvas')
  const ctx = canvas.getContext('2d')
  let width = shown.length * LABEL_FONT_PX * 0.6
  if (ctx) {
    ctx.font = font
    width = ctx.measureText(shown).width
  }
  canvas.width = Math.max(1, Math.ceil(width))
  canvas.height = LABEL_FONT_PX

  const material = new THREE.SpriteMaterial()
  if (ctx) {
    // Resizing the canvas reset the context's state.
    ctx.font = font
    ctx.fillStyle = color
    ctx.textBaseline = 'bottom'
    ctx.fillText(shown, 0, LABEL_FONT_PX)
    const texture = new THREE.CanvasTexture(canvas)
    texture.colorSpace = THREE.SRGBColorSpace
    material.map = texture
  }
  const sprite = new THREE.Sprite(material)
  sprite.scale.set(height * canvas.width / canvas.height, height, 0)
  return sprite
}
