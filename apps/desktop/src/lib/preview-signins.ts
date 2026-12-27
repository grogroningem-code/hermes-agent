import type { PreviewSigninsResult } from '@/global'
import { readKey, writeKey } from '@/lib/storage'

/** The (connection, profile) a config record was read from: the same scope its toggle writes. */
export interface PreviewSigninsScope {
  connectionId?: null | string
  profile?: null | string
}

// Last `enabled` synced per scope, shared by the boot hook and the explicit Settings actions, so a toggle
// the panel already synced is not imported a second time when the cache update reaches the hook.
const lastSynced = new Map<string, boolean>()

/** Automatic imports that may fail in a row per scope. Each one starts a Hermes process and fails as long as the
 *  user's browser is open, so after this many only an explicit Settings toggle tries again. */
const MAX_AUTO_FAILURES = 5
const failuresKey = (key: string) => `hermes.desktop.previewSigninsFailures.${key}`

export const previewSigninsScopeKey = (scope: PreviewSigninsScope | undefined) =>
  `${(scope?.connectionId ?? '').trim()}::${(scope?.profile ?? '').trim() || 'default'}`

/** Ask Electron main to sign the in-app browser in (or out) for `scope`. Main re-checks that the backend is
 *  local and the backend re-checks consent; the reply carries counts only. Null off-Desktop. */
export async function syncPreviewSignins(
  enabled: boolean,
  scope: PreviewSigninsScope | undefined
): Promise<null | PreviewSigninsResult> {
  const bridge = window.hermesDesktop?.syncPreviewSignins

  if (!bridge) {
    return null
  }

  // Marked only once main has replied: until then, and after a failure, this scope counts as not synced (even
  // when it was before: the sign-ins may now be another profile's), so the next `syncPreviewSigninsIfChanged`
  // tries again.
  const key = previewSigninsScopeKey(scope)
  let done = false

  try {
    const result = await bridge({ connectionId: scope?.connectionId ?? null, enabled, profile: scope?.profile ?? null })

    done = Boolean(result) && result.status !== 'error'

    return result
  } finally {
    if (done) {
      lastSynced.set(key, enabled)
      writeKey(failuresKey(key), null)
    } else {
      lastSynced.delete(key)
      writeKey(failuresKey(key), String((Number(readKey(failuresKey(key))) || 0) + 1))
    }
  }
}

/** A Settings toggle / consent prompt is about to write `enabled` into the config cache: claim it so the boot
 *  hook does not race the save (the backend would still read the old value), then the caller syncs explicitly
 *  once the save has landed. Claim only when that sync will follow. The returned release puts the previous mark
 *  back: call it when the save fails (a failed sync clears the mark itself). */
export function claimPreviewSigninsSync(enabled: boolean, scope: PreviewSigninsScope | undefined): () => void {
  const key = previewSigninsScopeKey(scope)
  const previous = lastSynced.get(key)

  lastSynced.set(key, enabled)

  return () => {
    if (previous === undefined) {
      lastSynced.delete(key)
    } else {
      lastSynced.set(key, previous)
    }
  }
}

/** Sync only when `enabled` differs from what this window last synced for `scope` (boot, external edits).
 *  An import that keeps failing is given up; a clear is always tried, so revoked sign-ins never stay. */
export function syncPreviewSigninsIfChanged(enabled: boolean, scope: PreviewSigninsScope | undefined) {
  const key = previewSigninsScopeKey(scope)

  if (lastSynced.get(key) === enabled) {
    return null
  }

  if (enabled && Number(readKey(failuresKey(key))) >= MAX_AUTO_FAILURES) {
    return null
  }

  return syncPreviewSignins(enabled, scope)
}
