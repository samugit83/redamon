import { desk } from './desk.mjs'
import { serve } from './kit.mjs'
import { market } from './market.mjs'

const APPS = { market, desk }

serve((visit) => {
  const [area, ...parts] = visit.path.split('/').filter(Boolean)
  if (!area) return visit.page('Two apps', '<ul><li><a href="/market/">Market</a></li><li><a href="/desk/">Desk</a></li></ul>')
  return Object.hasOwn(APPS, area) ? APPS[area](visit, parts) : undefined
})
