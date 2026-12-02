// The page mounts the lazy gate under the drawer's name; ./AgentDrawer is the chunk it loads. Nothing
// here imports the drawer itself, so it stays out of the page's bundle.
export { LazyAgentDrawer as AgentDrawer } from './LazyAgentDrawer'
