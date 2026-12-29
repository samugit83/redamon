/**
 * Managing Core plugins on the Plugins page: the card for each reader, adding, installing, removing,
 * and an operation under way. The server decides who may do what; these show it and send it.
 */
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest'
import { cleanup, fireEvent, screen, waitFor, within } from '@testing-library/react'

vi.mock('next/navigation', () => ({ useRouter: () => ({ push: vi.fn() }), usePathname: () => '/plugins' }))

import type { OfferedPlugin } from '@/lib/corePlugins/addPlugin'
import type { CoreCard as Card, CoreCardForRoot, CorePage } from '@/lib/corePlugins/cardModel'
import { FULL_ACCESS } from '@/lib/corePlugins/copy'
import { posts, refusal, serve, show, type Answers } from '../__testing__/coreScreens'
import { AddPluginDialog } from './AddPluginDialog'
import { CoreCard } from './CoreCard'
import { CorePluginDialogs, type PageDialog } from './CorePluginDialogs'
import { InstallDialog } from './InstallDialog'
import { InstalledPanel } from './InstalledPanel'
import { OperationProgress, reopenPage } from './OperationProgress'
import { RemoveDialog } from './RemoveDialog'

const ID = 'example'
const API = `/api/core-plugins/${ID}`
const REPOSITORY = 'redamon-dist/redamon-dist-example'
const PASSWORD = 'secret-pass'
const access = { state: 'active', endsAt: '2027-03-25T12:00:00.000Z', locksAt: '2027-04-08T12:00:00.000Z', keyStopped: false, uncheckedSince: null, accessHelp: 'Ask me.' } as const
const forRoot = (change: Partial<CoreCardForRoot> = {}): CoreCardForRoot => ({
  status: 'installed', accessState: { ...access }, repository: REPOSITORY, devKey: null,
  works: { coreHooks: '>=1.0.0 <2.0.0', redamon: '>=8.2.0 <9.0.0', runningCoreHooks: '1.0.0' }, operation: null, failed: null, startHere: null, ...change,
})
const card = (root?: Partial<CoreCardForRoot>, change: Partial<Card> = {}): Card => ({
  id: ID, displayName: 'Example', version: '1.0.0', access: 'private', docs: true, ...(root ? { root: forRoot(root) } : {}), ...change,
})
const offer = (change: Partial<OfferedPlugin> = {}): OfferedPlugin => ({
  id: ID, displayName: 'Example', description: 'An example.', runtime: 'core', access: 'private', repository: REPOSITORY, installedVersion: null,
  versions: [{ version: '2.0.0', problem: 'It needs RedAmon 9.' }, { version: '1.1.0', problem: null }, { version: '1.0.0', problem: null }], ...change,
})
const operation = { operation: 'install', version: '1.0.0', state: 'waiting', step: null, placed: false, startedAt: '2027-01-01T12:00:00.000Z' } as unknown as NonNullable<CoreCardForRoot['operation']>

const showCard = (c: Card, managedBy: CorePage['managedBy'] = c.root ? 'reader' : 'root', more: Answers = {}) => {
  const onAction = vi.fn()
  const sent = serve({ [`${API}/versions`]: offer({ installedVersion: '1.0.0' }), ...more })
  show(<CoreCard card={c} managedBy={managedBy} onAction={onAction} />)
  return { onAction, sent, card: within(screen.getByTestId(`core-plugin-card-${c.id}`)) }
}
const buttons = () => screen.queryAllByRole('button').map((b) => b.textContent)
const confirm = async (label: string) => {
  fireEvent.change(screen.getByLabelText('Your password'), { target: { value: PASSWORD } })
  fireEvent.click(await screen.findByRole('button', { name: label }))
}

beforeEach(() => { vi.spyOn(reopenPage, 'now').mockImplementation(() => {}) })
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks() })

describe('the card', () => {
  test('tells everyone what is installed and where its docs are, and asks the server nothing more', () => {
    const { card: shown, sent } = showCard(card())
    expect(shown.getByText('Core')).toBeInTheDocument()
    expect(shown.getByText('Private')).toBeInTheDocument()
    expect(shown.getByText('Installed 1.0.0')).toBeInTheDocument()
    expect(shown.getByRole('link', { name: 'Docs' })).toHaveAttribute('href', '/plugin-docs/example')
    expect(buttons()).toEqual([])
    expect(sent).toEqual([])
  })

  test('without Root on this RedAmon, points at the command line', () => {
    showCard(card(), 'host')
    expect(screen.getByText('./redamon.sh core-plugin status')).toBeInTheDocument()
    expect(buttons()).toEqual([])
  })

  test('gives Root the facts and every operation', async () => {
    const { card: shown, onAction } = showCard(card({ devKey: '0123456789abcdef', startHere: 'Getting-Started' }))
    expect(shown.getByTestId('plugin-access')).toHaveTextContent('Access: active until')
    expect(shown.getByText(`From ${REPOSITORY}`)).toBeInTheDocument()
    expect(shown.getByText(/Works with RedAmon >=8\.2\.0 <9\.0\.0 .*this RedAmon has 1\.0\.0/)).toBeInTheDocument()
    expect(shown.getByText('Signed with the development key 0123456789abcdef')).toBeInTheDocument()
    expect(shown.getByRole('link', { name: 'Start here' })).toHaveAttribute('href', '/plugin-docs/example/Getting-Started')
    expect(await shown.findByText('1.1.0 is available')).toBeInTheDocument()
    expect(buttons()).toEqual(['New access key…', 'How to renew', 'Versions…', 'Remove plugin…', 'Remove and delete its data…'])
    fireEvent.click(shown.getByRole('button', { name: 'Remove plugin…' }))
    expect(onAction).toHaveBeenCalledWith('remove', expect.objectContaining({ id: ID }))
  })

  test.each([
    ['locked', ['Paste a new access key', 'How to renew', 'Choose what to do…', 'Versions…', 'Remove plugin…', 'Remove and delete its data…']],
    ['grace', ['Paste a new access key', 'How to renew', 'Versions…', 'Remove plugin…', 'Remove and delete its data…']],
  ] as const)('%s: a new key comes first, and removing it is still offered', (state, expected) => {
    showCard(card({ accessState: { ...access, state } }))
    expect(buttons()).toEqual(expected)
  })

  test('a public one built on this machine has no access to speak of, and no versions to ask for', () => {
    const { sent } = showCard(card({ accessState: null, repository: null }, { access: 'public' }))
    expect(screen.queryByTestId('plugin-access')).toBeNull()
    expect(screen.getByText('Built on this machine, from no repository')).toBeInTheDocument()
    expect(buttons()).toEqual(['Remove plugin…', 'Remove and delete its data…'])
    expect(sent).toEqual([])
  })

  test('a removed one offers its data back, or its end', () => {
    const { onAction } = showCard(card({ status: 'removed', works: null }))
    expect(buttons()).toEqual(['Install again…', 'Delete its data…'])
    expect(screen.queryByRole('link', { name: 'Docs' })).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Delete its data…' }))
    expect(onAction).toHaveBeenCalledWith('delete-kept', expect.anything())
  })

  test('says why the last operation failed, and that the newest RedAmon leaves it behind', () => {
    serve({})
    show(<CoreCard
      card={card({ failed: { operation: 'update', reason: 'No space left.' }, repository: null })} managedBy="reader" onAction={vi.fn()}
      behind={{ target: '9.0.0', plugin: { pluginId: ID, displayName: 'Example', installed: '1.0.0', why: 'none' } }}
    />)
    expect(screen.getByRole('alert')).toHaveTextContent('Updating failed: No space left.')
    expect(screen.getByText('No version of Example supports RedAmon 9.0.0 yet.')).toBeInTheDocument()
  })
})

describe('an operation under way', () => {
  const working = (more: Answers = {}) => {
    const sent = serve({ [`${API}/operation`]: { current: operation, ended: null, installedVersion: null }, ...more })
    show(<OperationProgress pluginId={ID} displayName="Example" operation={operation} />)
    return sent
  }

  test('hides every other button of its card', () => {
    showCard(card({ operation }), 'reader', { [`${API}/operation`]: { current: operation, ended: null, installedVersion: null } })
    expect(buttons()).toEqual(['Give up on it…'])
  })

  test('a RedAmon that is restarting is a part of it, not its end', async () => {
    serve({ [`${API}/operation`]: () => { throw new TypeError('Failed to fetch') } })
    show(<OperationProgress pluginId={ID} displayName="Example" operation={operation} />)
    expect(await screen.findByText(/RedAmon is restarting/)).toBeInTheDocument()
    expect(reopenPage.now).not.toHaveBeenCalled()
  })

  test('at its end the page opens again, once', async () => {
    working({ [`${API}/operation`]: { current: null, ended: null, installedVersion: '1.0.0' } })
    await screen.findByText(/Opening the page again/)
    expect(reopenPage.now).toHaveBeenCalledTimes(1)
  })

  const ended = (change: object = {}) => ({ operation: 'install', ok: false, reason: 'No space left.', startedAt: '2027-01-01T12:00:05.000Z', ...change })
  test.each([
    ['a first installation the updater failed', {}, { ended: ended(), installedVersion: null }, 'Installing failed: No space left.'],
    ['one RedAmon was restarted in, before the updater had it', {}, { ended: null, installedVersion: null }, 'Installing failed: It ended before it was done.'],
    ['the report of an earlier one, which says nothing about this', {}, { ended: ended({ reason: 'Old.', startedAt: '2027-01-01T11:00:00.000Z' }), installedVersion: null }, 'Installing failed: It ended before it was done.'],
    ['one that this RedAmon was built without', {}, { ended: ended({ ok: true, reason: null }), installedVersion: null }, 'Installing failed: The updater finished, but'],
    ['an update that left the older version', { operation: 'update', version: '1.1.0' }, { ended: ended({ operation: 'update' }), installedVersion: '1.0.0' }, 'Updating failed: No space left.'],
    ['a removal that left the plugin', { operation: 'remove' }, { ended: ended({ operation: 'remove' }), installedVersion: '1.0.0' }, 'Removing failed: No space left.'],
  ])('%s is no "Done": it says why, and the page stays', async (_what, change, answer, says) => {
    serve({ [`${API}/operation`]: { current: null, ...answer } })
    show(<OperationProgress pluginId={ID} displayName="Example" operation={{ ...operation, ...change }} />)
    expect(await screen.findByRole('alert')).toHaveTextContent(says)
    expect(screen.getByRole('button', { name: 'Close' })).toBeInTheDocument()
    expect(reopenPage.now).not.toHaveBeenCalled()
  })

  test('once it has failed, the card no longer says that it is under way', async () => {
    const state = async (root: Partial<CoreCardForRoot>, version: string | null) => {
      const { card: shown } = showCard(card(root, { version }), 'reader', { [`${API}/operation`]: { current: null, ended: ended(), installedVersion: null } })
      await shown.findByRole('alert')
      const says = shown.getByTestId('plugin-state').textContent
      cleanup()
      return says
    }
    expect(await state({ status: 'installing', operation }, null)).toBe('Not installed')
    expect(await state({ operation: { ...operation, operation: 'update', version: '1.1.0' } }, '1.0.0')).toBe('Installed')
  })

  test('a removal is done once the plugin is gone', async () => {
    serve({ [`${API}/operation`]: { current: null, ended: ended({ ok: true, reason: null }), installedVersion: null } })
    show(<OperationProgress pluginId={ID} displayName="Example" operation={{ ...operation, operation: 'remove', version: '1.0.0' }} />)
    await screen.findByText(/Opening the page again/)
    expect(reopenPage.now).toHaveBeenCalledTimes(1)
  })

  test('one that was given up is not told as a failure', async () => {
    let over = false
    serve({ [`${API}/operation`]: () => ({ current: over ? null : operation, ended: null, installedVersion: null }), [`${API}/give-up`]: () => { over = true; return {} } })
    show(<OperationProgress pluginId={ID} displayName="Example" operation={operation} />)
    fireEvent.click(screen.getByRole('button', { name: 'Give up on it…' }))
    await confirm('Give up')
    expect(await screen.findByText('Given up.')).toBeInTheDocument()
    expect(screen.queryByRole('alert')).toBeNull()
  })

  test('one that waits can be given up, with the password', async () => {
    const sent = working({ [`${API}/give-up`]: {} })
    fireEvent.click(screen.getByRole('button', { name: 'Give up on it…' }))
    await confirm('Give up')
    await waitFor(() => expect(posts(sent)).toEqual([[`${API}/give-up`, { stepUpPassword: PASSWORD }]]))
  })
})

describe('Add plugin', () => {
  const open = (root: boolean, answers: Answers) => {
    const onInstall = vi.fn()
    const sent = serve(answers)
    show(<AddPluginDialog root={root} onInstall={onInstall} onClose={vi.fn()} />)
    return { onInstall, sent }
  }
  const key = () => screen.getByLabelText('Access key')
  const repository = () => screen.getByLabelText('Or the repository of a public Core plugin')

  test('as Root sends a key or a repository, one of the two, and shows what it opens', async () => {
    const added = { endDate: '2027-03-25T12:00:00.000Z', plugins: [offer(), offer({ id: 'echo', displayName: 'Echo', runtime: 'sandboxed' })] }
    const { sent, onInstall } = open(true, { '/api/core-plugins/add': added })
    fireEvent.change(key(), { target: { value: 'rdmk1.a.b' } })
    fireEvent.change(repository(), { target: { value: REPOSITORY } })
    fireEvent.change(screen.getByLabelText('Your password'), { target: { value: PASSWORD } })
    expect(screen.getByRole('button', { name: 'Check' })).toBeDisabled()
    fireEvent.change(repository(), { target: { value: '' } })
    await confirm('Check')
    const dialog = within(await screen.findByRole('dialog', { name: 'Plugin added' }))
    expect(posts(sent)).toEqual([['/api/core-plugins/add', { accessKey: 'rdmk1.a.b', stepUpPassword: PASSWORD }]])
    expect(dialog.getByText('Install it from its card.')).toBeInTheDocument()
    fireEvent.click(dialog.getByRole('button', { name: 'Install…' }))
    expect(onInstall).toHaveBeenCalledWith(expect.objectContaining({ id: ID, repository: REPOSITORY }))
  })

  test('as Root, a repository alone is enough', async () => {
    const { sent } = open(true, { '/api/core-plugins/add': { endDate: null, plugins: [offer({ access: 'public' })] } })
    fireEvent.change(repository(), { target: { value: ` ${REPOSITORY} ` } })
    await confirm('Check')
    await screen.findByRole('dialog', { name: 'Plugin added' })
    expect(posts(sent)).toEqual([['/api/core-plugins/add', { repository: REPOSITORY, stepUpPassword: PASSWORD }]])
  })

  test('for whoever manages plugins without being Root takes the key of a Sandboxed one, and shows why a Core one is refused', async () => {
    let answer: unknown = refusal(403, 'core_key_root_only', 'This key opens a Core plugin: only Root can add it.')
    const { sent } = open(false, { '/api/plugins/access-keys': () => answer })
    expect(screen.queryByLabelText('Your password')).toBeNull()
    expect(screen.queryByLabelText(/repository/)).toBeNull()
    fireEvent.change(key(), { target: { value: 'rdmk1.a.b' } })
    fireEvent.click(screen.getByRole('button', { name: 'Check' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('only Root can add it')
    answer = {}
    fireEvent.click(screen.getByRole('button', { name: 'Check' }))
    expect(await screen.findByText(/What it opens is on this page now/)).toBeInTheDocument()
    expect(posts(sent).every(([path]) => path === '/api/plugins/access-keys')).toBe(true)
  })
})

describe('Install and Update', () => {
  test('the newest version that works is chosen, one that does not can’t be, and it says what a Core plugin is', async () => {
    const sent = serve({ [`${API}/install`]: { operationId: 'x' } })
    const started = vi.fn()
    show(<InstallDialog pluginId={ID} displayName="Example" offer={offer()} onStarted={started} onClose={vi.fn()} />)
    expect(screen.getByText(FULL_ACCESS)).toBeInTheDocument()
    expect(screen.getByRole('radio', { name: /2\.0\.0/ })).toBeDisabled()
    expect(screen.getByRole('radio', { name: '1.1.0' })).toBeChecked()
    fireEvent.click(screen.getByRole('radio', { name: '1.0.0' }))
    await confirm('Install 1.0.0')
    await waitFor(() => expect(started).toHaveBeenCalled())
    expect(posts(sent)).toEqual([[`${API}/install`, { version: '1.0.0', repository: REPOSITORY, stepUpPassword: PASSWORD }]])
  })

  test('an update offers only what is newer', async () => {
    const sent = serve({ [`${API}/versions`]: offer({ installedVersion: '1.0.0' }), [`${API}/update`]: {} })
    show(<InstallDialog pluginId={ID} displayName="Example" onStarted={vi.fn()} onClose={vi.fn()} />)
    await screen.findByRole('radio', { name: '1.1.0' })
    expect(screen.queryByRole('radio', { name: '1.0.0' })).toBeNull()
    expect(screen.queryByText(FULL_ACCESS)).toBeNull()
    await confirm('Update 1.1.0')
    await waitFor(() => expect(posts(sent)).toEqual([[`${API}/update`, { version: '1.1.0', stepUpPassword: PASSWORD }]]))
  })

  test('without a version to take, it says which of the two is so', () => {
    serve({})
    show(<InstallDialog pluginId={ID} displayName="Example" offer={offer({ installedVersion: '2.0.0' })} onStarted={vi.fn()} onClose={vi.fn()} />)
    expect(screen.getByText('Version 2.0.0 is installed, and there is no newer one.')).toBeInTheDocument()
    cleanup()
    show(<InstallDialog pluginId={ID} displayName="Example" offer={offer({ versions: [] })} onStarted={vi.fn()} onClose={vi.fn()} />)
    expect(screen.getByText('Its repository offers no version yet.')).toBeInTheDocument()
  })

  test('a refusal stays on screen with what stands in the way', async () => {
    serve({ [`${API}/install`]: refusal(409, 'work_running', 'Work is running.', ['A scan of project A']) })
    show(<InstallDialog pluginId={ID} displayName="Example" offer={offer()} onStarted={vi.fn()} onClose={vi.fn()} />)
    await confirm('Install 1.1.0')
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('Work is running.')
    expect(alert).toHaveTextContent('A scan of project A')
  })
})

describe('Remove', () => {
  const plan = {
    pluginId: ID, version: '1.0.0', removed: false, refusal: null,
    owns: { paths: ['workspace/{project}/example/'], graphLabels: ['ExampleNote'], logGroups: ['example'], models: ['ExampleTable'], volumes: ['example_data'], columnResets: [{ model: 'Project', column: 'x' }] },
  }
  const open = (deleteData: boolean, change: object = {}, props: object = {}) => {
    const sent = serve({ [`${API}/removal-plan`]: { ...plan, ...change }, [`${API}/remove`]: {} })
    show(<RemoveDialog pluginId={ID} displayName="Example" deleteData={deleteData} onStarted={vi.fn()} onClose={vi.fn()} {...props} />)
    return sent
  }

  test('keeping the data needs only the password', async () => {
    const sent = open(false)
    expect(screen.queryByLabelText(/^Type /)).toBeNull()
    await waitFor(() => expect(screen.queryByText('Reading what this does…')).toBeNull())
    await confirm('Remove plugin')
    await waitFor(() => expect(posts(sent)).toEqual([[`${API}/remove`, { deleteData: false, stepUpPassword: PASSWORD }]]))
  })

  test('deleting it names everything that goes, and takes the typed id besides the password', async () => {
    const sent = open(true)
    for (const line of [/ExampleNote/, /workspace\/<project>\/example\//, /the logs: example/, /ExampleTable/, /example_data/, /Project\.x/]) expect(await screen.findByText(line)).toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Your password'), { target: { value: PASSWORD } })
    const remove = screen.getByRole('button', { name: 'Remove and delete its data' })
    for (const typed of ['', 'exampl', 'Example']) {
      fireEvent.change(screen.getByLabelText('Type example to confirm'), { target: { value: typed } })
      expect(remove).toBeDisabled()
    }
    fireEvent.change(screen.getByLabelText('Type example to confirm'), { target: { value: ID } })
    fireEvent.click(remove)
    await waitFor(() => expect(posts(sent)).toEqual([[`${API}/remove`, { deleteData: true, typedId: ID, stepUpPassword: PASSWORD }]]))
  })

  test('nothing can be sent while something stands in the way, or while what it does is unknown', async () => {
    open(false, { refusal: { code: 'work_running', message: 'A scan is running.' } })
    fireEvent.change(screen.getByLabelText('Your password'), { target: { value: PASSWORD } })
    expect(await screen.findByRole('alert')).toHaveTextContent('A scan is running.')
    expect(screen.getByRole('button', { name: 'Remove plugin' })).toBeDisabled()
    cleanup()
    serve({})
    show(<RemoveDialog pluginId={ID} displayName="Example" deleteData={false} onStarted={vi.fn()} onClose={vi.fn()} />)
    fireEvent.change(screen.getByLabelText('Your password'), { target: { value: PASSWORD } })
    await screen.findByRole('alert')
    expect(screen.getByRole('button', { name: 'Remove plugin' })).toBeDisabled()
  })
})

describe('the page’s dialogs', () => {
  const titles: [string, PageDialog, string][] = [
    ['Add plugin', { kind: 'add' }, 'Add plugin'],
    ['an offer', { kind: 'offer', offer: offer() }, 'Install Example'],
    ...([
      ['versions', 'Update Example'], ['renew', 'New access key for Example'], ['help', 'How to renew the access to Example'], ['choose', 'Example is locked'],
      ['remove', 'Remove Example'], ['remove-data', 'Remove Example and delete its data'], ['delete-kept', 'Delete the data of Example'],
    ] as const).map(([action, title]): [string, PageDialog, string] => [action, { kind: 'card', action, card: card({}) }, title]),
  ]
  test.each(titles)('%s', async (_what, dialog, title) => {
    serve({ [`${API}/versions`]: offer({ installedVersion: '1.0.0' }) })
    show(<CorePluginDialogs dialog={dialog} root onDialog={vi.fn()} />)
    expect(await screen.findByRole('dialog', { name: title })).toBeInTheDocument()
  })
})

test('after an installation, Getting Started or Later: either is kept', async () => {
  for (const [role, name] of [['link', 'Open Getting Started'], ['button', 'Later']] as const) {
    const sent = serve({ [`${API}/notice`]: { ok: true } })
    show(<InstalledPanel card={card({ startHere: 'Getting-Started' })} />)
    expect(screen.getByText('Example is installed.')).toBeInTheDocument()
    fireEvent.click(screen.getByRole(role, { name }))
    await waitFor(() => expect(posts(sent)).toEqual([[`${API}/notice`, { mark: 'getting_started' }]]))
    cleanup()
  }
})
