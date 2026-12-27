import { type Dispatch, type RefObject, type SetStateAction, useLayoutEffect } from 'react'

import type { ThreadScrollState } from '@/store/thread-scroll'

/**
 * The next synchronous budget while the opening paint cannot show its final frame yet, or null once it can.
 *
 * The list's FIRST_PAINT_BUDGET is a cost floor, not a promise about height: two short turns cover a fraction of the pane, so the
 * chat painted as a fragment pinned to the TOP and jumped to its real, bottom-anchored place when the backfill landed.
 * The pane is covered once the mounted rows overflow it, and a remembered reading position once the rows reach that far
 * up. Measured against the whole pane, not the scroller: the scroller grows back whenever a row above the composer goes. Doubling keeps this to a few small commits, and a heavy
 * newest turn, which overflows on its own, spends none.
 */
export function firstPaintFillBudget(
  box: { paneHeight: number; scrollHeight: number },
  target: ThreadScrollState,
  renderBudget: number,
  paneBudget: number
): null | number {
  if (box.paneHeight <= 0 || renderBudget >= paneBudget) {
    return null
  }

  const covered =
    box.scrollHeight > box.paneHeight &&
    (target.kind === 'bottom' || box.scrollHeight >= target.fromBottom + box.paneHeight)

  return covered ? null : Math.min(paneBudget, renderBudget * 2)
}

/**
 * Grow the opening paint until it covers the pane. Call after the list's restore effect, which reads this load's
 * target. Each step commits synchronously before paint, so the first frame the user sees already holds a full pane at
 * its final position. Later pages stay with the interruptible backfill. A pane at its bottom that `paneBudget` cannot
 * cover (a tall window, short turns, a share split with other tabs) goes on up to `maxBudget`, and `setFillBudget`
 * keeps that much mounted: a reader at the bottom of an uncovered pane has nothing to scroll.
 */
export function useFirstPaintFill(
  /** The mounted rows' structure while older rows are held back in a visible pane; falsy when there is none to add. */
  growable: false | string,
  {
    initialScrollHeight,
    loadSettledRef,
    loadTargetRef,
    maxBudget,
    paneBudget,
    renderBudget,
    scrollRef,
    setFillBudget,
    setRenderBudget
  }: {
    initialScrollHeight?: () => null | number
    loadSettledRef: RefObject<boolean>
    loadTargetRef: RefObject<ThreadScrollState>
    maxBudget: number
    paneBudget: number
    renderBudget: number
    scrollRef: RefObject<HTMLElement | null>
    setFillBudget: Dispatch<SetStateAction<number>>
    setRenderBudget: Dispatch<SetStateAction<number>>
  }
): void {
  useLayoutEffect(() => {
    const el = scrollRef.current

    if (!el || !growable || loadSettledRef.current) {
      return
    }

    const paneHeight = el.closest('[data-slot="thread"]')?.clientHeight ?? el.clientHeight
    const scrollHeight = initialScrollHeight?.() ?? el.scrollHeight
    const target = loadTargetRef.current
    const limit = target.kind === 'bottom' ? Math.max(paneBudget, maxBudget) : paneBudget
    const budget = firstPaintFillBudget({ paneHeight, scrollHeight }, target, renderBudget, limit)

    if (budget !== null) {
      setRenderBudget(budget)

      if (budget > paneBudget) {
        setFillBudget(budget)
      }
    }
  }, [
    growable,
    initialScrollHeight,
    loadSettledRef,
    loadTargetRef,
    maxBudget,
    paneBudget,
    renderBudget,
    scrollRef,
    setFillBudget,
    setRenderBudget
  ])
}
