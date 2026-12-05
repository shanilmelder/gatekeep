// Story 6.2: the browser side of "Save your recovery codes": the codes saved as a text file, and a hook that drops them
// when the page is hidden for good or put in the back-forward cache, so Back after Continue never shows them again; a page
// restored from that cache asks the server again, which answers the codes only while they are still unconfirmed.

/** The file "Download .txt" saves: `{tenant}-recovery-codes.txt`, the Tenant's name kept to characters a file name may hold. */
export function recoveryCodesFileName(tenant: string): string {
  const name = tenant
    .trim()
    .replace(/[^\p{L}\p{N}._-]+/gu, '-')
    .replace(/^-+|-+$/g, '');
  return `${name === '' ? 'gatekeep' : name}-recovery-codes.txt`;
}

/** "Download .txt": the codes, one per line, saved through a link that is clicked once and removed, its URL revoked soon after. */
export function downloadRecoveryCodes(tenant: string, codes: readonly string[]): void {
  const url = URL.createObjectURL(new Blob([codes.join('\n') + '\n'], { type: 'text/plain;charset=utf-8' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = recoveryCodesFileName(tenant);
  link.hidden = true;
  document.body.append(link);
  link.click();
  link.remove();
  // Some browsers start the download a little after the click: the URL is revoked a second later, never kept.
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * Calls `hidden` on pagehide and `restored` on a pageshow from the back-forward cache; returns the function that stops
 * listening.
 */
export function onPageLifecycle(hidden: () => void, restored: () => void): () => void {
  const onShow = (event: PageTransitionEvent) => {
    if (event.persisted) restored();
  };
  addEventListener('pagehide', hidden);
  addEventListener('pageshow', onShow);
  return () => {
    removeEventListener('pagehide', hidden);
    removeEventListener('pageshow', onShow);
  };
}
