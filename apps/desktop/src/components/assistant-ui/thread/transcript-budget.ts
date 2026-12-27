import { useStore } from '@nanostores/react'
import { atom } from 'nanostores'
import { type RefObject, startTransition, useCallback, useEffect, useState } from 'react'

import { usePaneLifecycle, usePaneVisible } from '@/components/pane-shell/pane-visibility'
import { $findInChat } from '@/store/find-in-page'

// In units of messagePaintWeight: a tool-heavy turn prices at 30-90, a plain
// exchange at 5-10. Opening a chat mounts only RENDER_BUDGET, a few screens:
// filling 600 units behind every open kept the window busy long after the text
// was up. Reading upward adds HISTORY_PAGE_BUDGET at a time.
// What the DOM can hold is bounded above by the store window regardless
// (TRANSCRIPT_WINDOW_BUDGET), so this cannot admit more than one window's
// content.
export const RENDER_BUDGET = 60
export const HISTORY_PAGE_BUDGET = 600
// Every mounted transcript list registers here (see the mount effect). The
// budget above is sized for ONE full-height pane; a grid split shows several
// panes at once, each a fraction of the screen — yet each was still mounting
// the full budget. Four visible panes meant 4x the mounted message fibers,
// and every streaming flush pays selector re-runs and React commit traversal
// over ALL of them — measured as the 4-zone collapse in the long-session
// matrix (worst-second 8fps while 1-2 zones held 50+). Sharing the budget
// keeps "screens of scrollback" constant instead of "turns per pane": a pane
// gets its proportional share of the page (MIN_VISIBLE_GROUPS still floors the
// turn count regardless of weight).
// Panes that already backfilled keep their mounted content when the count
// changes — the share only caps where NEW backfills stop.
const $mountedTranscriptPanes = atom(0)
// Synchronous remount commit. A parked tab mounts this many paint-units before
// the first frame; applyTarget then forces layout of exactly those rows, and
// that layout is the tab-switch frame. At 20 every one of 24 switches measured
// 520–688ms. At 8 the max was 451ms and the longest task did not regress. At 4
// the max was 365ms, but the following BACKFILL_STEP commit became the longest
// task (974ms). 8 is also the smallest budget that still mounts two ordinary
// turns (about 4 units each): the walk includes the newest turn even when it
// alone outweighs the budget, so the first screen is never empty, and a second
// light turn that lands in the same commit stays on screen.
export const FIRST_PAINT_BUDGET = 8
// A hot-hidden transcript is retained for instant tab return, but keeping its
// full scrollback mounted defeats the bounded pane cache. Preserve only the
// live tail while hidden; revealing it resumes stepped backfill.
export const HIDDEN_TRANSCRIPT_RENDER_BUDGET = 40
// The trim is deferred this long: a flip back unmounts nothing, and the switch commit tears nothing down.
export const HIDDEN_TRANSCRIPT_CLAMP_DELAY_MS = 2000

// Find in chat reads the mounted rows only, so a search in the chat mounts a history page.
export const transcriptPaneBudget = (mountedPanes: number, hidden: boolean, finding = false): number =>
  hidden
    ? HIDDEN_TRANSCRIPT_RENDER_BUDGET
    : Math.ceil((finding ? HISTORY_PAGE_BUDGET : RENDER_BUDGET) / Math.max(1, mountedPanes))

// Cut the budget during RENDER, not in the post-commit layout effect. An
// effect-time cut is too late: React would first build the whole tree with
// the full budget (up to HISTORY_PAGE_BUDGET of markdown + syntax highlighting),
// commit it, and only then re-render at the small budget. The render-phase
// state adjustment restarts this component immediately — before any child
// renders — so the heavy commit never happens.
//
// Two triggers, because the transcript swap arrives differently per path:
// a WARM switch publishes sessionKey + messages in one commit (the key
// branch), while a COLD switch changes sessionKey with an empty transcript
// and the prefetched messages land hundreds of ms later under the SAME key
// (the empty→non-empty branch).
export function useTranscriptBudget({
  hasGroups,
  scrollRef,
  sessionKey
}: {
  hasGroups: boolean
  scrollRef: RefObject<HTMLElement | null>
  sessionKey: string | null | undefined
}) {
  const { paneHidden, paneShare, paneVisible } = useTranscriptPaneBudget()
  const [renderBudget, setRenderBudget] = useState(FIRST_PAINT_BUDGET)
  // What this chat needed to cover the pane, when that is more than the pane's share (useFirstPaintFill).
  const [fillBudget, setFillBudget] = useState(0)
  const paneBudget = paneHidden ? paneShare : Math.max(paneShare, fillBudget)
  const [budgetSessionKey, setBudgetSessionKey] = useState(sessionKey)
  const [hadGroups, setHadGroups] = useState(hasGroups)

  if (budgetSessionKey !== sessionKey) {
    setBudgetSessionKey(sessionKey)
    setHadGroups(hasGroups)
    setRenderBudget(FIRST_PAINT_BUDGET)
    setFillBudget(0)
  } else if (hadGroups !== hasGroups) {
    setHadGroups(hasGroups)

    if (hasGroups) {
      setRenderBudget(FIRST_PAINT_BUDGET)
      setFillBudget(0)
    }
  }

  // One deferred trim per hide; a reveal cancels it. Nothing grows a hidden budget.
  useEffect(() => {
    if (!paneHidden) {
      return
    }

    const trim = () => startTransition(() => setRenderBudget(budget => Math.min(budget, paneBudget)))
    const timer = window.setTimeout(trim, HIDDEN_TRANSCRIPT_CLAMP_DELAY_MS)

    return () => window.clearTimeout(timer)
  }, [paneBudget, paneHidden])

  // Call before mounting an older page. A pane its rows no longer fill (it grew, or its share shrank) keeps that page:
  // released at the bottom, it would be asked for again at once, and the list would mount and unmount it forever.
  const keepUnfilledPage = useCallback(
    (growBudget: (budget: number, limit: number) => number) => {
      const el = scrollRef.current

      if (el && el.scrollHeight <= el.clientHeight) {
        setFillBudget(growBudget(paneBudget, HISTORY_PAGE_BUDGET))
      }
    },
    [paneBudget, scrollRef]
  )

  return { keepUnfilledPage, paneBudget, paneHidden, paneVisible, renderBudget, setFillBudget, setRenderBudget }
}

function useTranscriptPaneBudget() {
  useEffect(() => {
    $mountedTranscriptPanes.set($mountedTranscriptPanes.get() + 1)

    return () => $mountedTranscriptPanes.set($mountedTranscriptPanes.get() - 1)
  }, [])

  const mountedPanes = useStore($mountedTranscriptPanes)
  const finding = useStore($findInChat)
  const paneLifecycle = usePaneLifecycle()
  const paneVisible = usePaneVisible()
  // Hidden panes retain only a live-tail budget. Visible panes share the normal
  // screen budget; a reveal backfills older rows in bounded transition steps.
  const paneHidden = paneLifecycle === 'hot-hidden'

  return { paneHidden, paneShare: transcriptPaneBudget(mountedPanes, paneHidden, finding), paneVisible }
}
