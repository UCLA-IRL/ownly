export type RecoveryScope = {
  known: boolean;
  pending: number;
  missingSessions: string[];
  receivedAt: number;
  pendingDocuments: number;
  hasContent: boolean;
};

export type RecoveryStatus = {
  title: string;
  message: string;
  warning: boolean;
};

export function describeRecovery(state: {
  connected: boolean;
  joined: boolean;
  master: boolean;
  scopes: RecoveryScope[];
}): RecoveryStatus {
  if (!state.connected) {
    return { title: 'Offline', message: 'Showing content already available on this device.', warning: true };
  }
  if (!state.joined) {
    return state.master
      ? { title: 'Preparing workspace encryption', message: 'Secure group setup has not completed.', warning: true }
      : { title: 'Waiting for device admission', message: 'Keep the owner’s master device online to admit this device. Older content may still be visible.', warning: true };
  }
  if (state.scopes.some((scope) => !scope.known)) {
    return { title: 'Recovery status unavailable', message: 'This runtime does not provide transport recovery diagnostics.', warning: true };
  }
  const pending = state.scopes.reduce((count, scope) => count + scope.pending, 0);
  const documents = state.scopes.reduce((count, scope) => count + scope.pendingDocuments, 0);
  if (pending > 0) {
    const waitingForKeys = state.scopes.some((scope) => scope.missingSessions.length > 0);
    return { title: 'Encrypted updates pending', message: `${pending} updates ${waitingForKeys ? 'await encryption keys' : 'are waiting to be applied'}. Available updates continue to load.${documents ? ' Some document history is also missing.' : ''}`, warning: true };
  }
  if (documents > 0) {
    return { title: 'Content incomplete', message: 'Some document updates depend on history that has not arrived yet.', warning: true };
  }
  if (state.scopes.some((scope) => !scope.hasContent)) {
    return { title: 'Recovering content', message: 'This device has joined the secure group and is waiting for content.', warning: false };
  }
  if (!state.scopes.every((scope) => scope.receivedAt > 0)) {
    return { title: 'Listening for updates', message: 'Showing saved content while checking for incoming updates.', warning: false };
  }
  return { title: 'Received updates applied', message: 'No received updates are waiting. Other devices may have newer changes.', warning: false };
}
