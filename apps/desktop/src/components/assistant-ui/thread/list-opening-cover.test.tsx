import { type ThreadMessage } from '@assistant-ui/react'
import { act, cleanup, fireEvent, render, waitFor } from '@testing-library/react'
import { afterEach, expect, it } from 'vitest'

import { closeFindBar, openFindBar } from '@/store/find-in-page'

import { stubThreadEnvironment, stubThreadViewportSize, ThreadRuntime } from '../test-utils'

import { Thread } from '.'

stubThreadEnvironment()
stubThreadViewportSize()

let paneHeight = 600
// eslint-disable-next-line no-restricted-globals -- the size getters below run without a container
const groups = () => document.querySelectorAll('[data-slot="aui_message-group"]').length

// Each turn is 100 px high: the opening page (about eleven turns) covers 600 px, not 2000.
Object.defineProperty(HTMLElement.prototype, 'scrollHeight', { configurable: true, get: () => groups() * 100 })
Object.defineProperty(HTMLElement.prototype, 'clientHeight', { configurable: true, get: () => paneHeight })

const TURNS = 30

const messages = Array.from({ length: TURNS }, (_, turn) => [
  {
    id: `u-${turn}`,
    createdAt: new Date(0),
    role: 'user',
    content: [{ type: 'text', text: `prompt ${turn}` }],
    attachments: [],
    metadata: { custom: {} }
  },
  {
    id: `a-${turn}`,
    createdAt: new Date(0),
    role: 'assistant',
    content: [{ type: 'text', text: 'a paragraph of reply text. '.repeat(40) }],
    status: { type: 'complete', reason: 'stop' },
    metadata: { unstable_state: null, unstable_annotations: [], unstable_data: [], steps: [], custom: {} }
  }
]).flat() as ThreadMessage[]

const settle = (ms = 300) => act(() => new Promise<void>(resolve => window.setTimeout(resolve, ms)))

async function open(height: number) {
  paneHeight = height
  window.localStorage.clear()

  const view = render(
    <ThreadRuntime messages={messages}>
      <div data-chat-surface>
        <Thread sessionKey={`cover-${height}`} />
      </div>
    </ThreadRuntime>
  )

  await settle()

  return view
}

afterEach(() => {
  act(() => closeFindBar())
  cleanup()
})

it('opens with enough turns to fill a tall pane, and keeps them at the bottom', async () => {
  await open(2000)
  expect(groups() * 100).toBeGreaterThan(2000)

  const opened = groups()
  // Longer than the wait after which scrolled-back pages are dropped again.
  await settle(1800)
  expect(groups()).toBe(opened)
})

it('loads older turns on wheel-up when a pane that grew is no longer filled, and keeps them', async () => {
  const { container } = await open(600)
  const opened = groups()
  expect(opened).toBeLessThan(TURNS)

  // A pane that grew past its rows has them all in view.
  paneHeight = 2000
  const viewport = container.querySelector('[data-slot="aui_thread-viewport"]')!
  viewport.scrollTop = 0
  fireEvent.wheel(viewport, { deltaY: -40 })
  await waitFor(() => expect(groups()).toBe(TURNS))
  // Dropped at the bottom, they would leave the pane unfilled and be loaded again, over and over.
  viewport.scrollTop = viewport.scrollHeight - paneHeight
  fireEvent.wheel(viewport, { deltaY: 40 })
  fireEvent.scroll(viewport)
  await settle()
  expect(container.querySelector('[data-following="true"]')).not.toBeNull()
  await settle(1800)
  expect(groups()).toBe(TURNS)
})

it('mounts the loaded turns for a search in the chat, not for one in a file preview', async () => {
  const { container } = await open(600)
  const opened = groups()
  expect(opened).toBeLessThan(TURNS)

  const preview = container.appendChild(container.ownerDocument.createElement('div'))
  preview.dataset.findScope = 'preview'
  preview.tabIndex = -1
  preview.focus()
  act(() => openFindBar())
  await settle()
  expect(groups()).toBe(opened)
  act(() => closeFindBar())
  preview.remove()

  act(() => openFindBar())
  await waitFor(() => expect(groups()).toBe(TURNS))
})
