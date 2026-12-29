let reloadOffered = false;
let mlsReloadOffered = false;
const mlsErrors = new WeakSet<Error>();

// Browsers can cache a failed dynamic import until the page reloads.
function promptReload(part: string) {
  if (globalThis.confirm?.(`Ownly could not load ${part}. Reload the page to try again?`)) {
    globalThis.location.reload();
  }
}

export function offerReload({ payload }: VitePreloadErrorEvent) {
  // Optional highlighters and translations can be missing offline.
  if (payload?.message?.includes('/assets/optional/')) return;

  // Vite reports an import error before the OpenMLS loader can catch it.
  setTimeout(() => {
    if (reloadOffered || mlsErrors.has(payload)) return;
    reloadOffered = true;
    promptReload('part of the app');
  }, 0);
}

export function offerMlsReload(error: Error) {
  mlsErrors.add(error);
  if (mlsReloadOffered) return;
  mlsReloadOffered = true;
  promptReload('the encryption module');
}
