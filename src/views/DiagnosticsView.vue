<template>
  <div class="diagnostics p-4">
    <div class="diagnostics-header mb-4">
      <h1 class="title is-4 mb-0">Diagnostics</h1>
      <button class="button is-primary" :class="{ 'is-loading': exporting }" :disabled="!workspace || exporting" @click="downloadSnapshot">
        Download snapshot
      </button>
    </div>
    <p v-if="error" class="notification is-warning is-light" role="alert">{{ error }}</p>
    <p v-if="!report && !error">Loading diagnostics…</p>
    <template v-if="report">
      <p class="is-size-7 mb-4">
        Live observations refresh every two seconds. This sample was collected between
        {{ date(report.startedAt) }} and {{ date(report.finishedAt) }}; updates may arrive during collection.
      </p>

      <section class="box">
        <h2 class="title is-5">Sync Failures</h2>
        <p v-if="!report.history.available">Fetch observations are unavailable in this runtime.</p>
        <template v-else>
          <p class="mb-3">Unresolved failed object fetches observed by the active workspace client (up to {{ report.history.limit }} objects). A successful fetch or a history snapshot covering the publication clears the entry. A timeout does not prove that data is permanently lost.</p>
          <p v-if="report.history.truncated" class="has-text-warning">Older observations were omitted to keep this list bounded.</p>
          <p v-if="!report.history.failures.length">No unresolved fetch failures in the retained observations.</p>
          <h3 class="title is-6 mt-4 mb-2">Sync Publications</h3>
          <p v-if="!historyRows.publications.length">No publication fetch failures observed.</p>
          <div v-else class="table-container">
            <table class="table is-fullwidth is-size-7">
              <thead><tr><th>Sync group</th><th>Username / publisher</th><th>SeqNo</th><th>Details</th></tr></thead>
              <tbody><tr v-for="{ failure, publication } in historyRows.publications" :key="failure.name">
                <td :title="publication.group">{{ publication.groupName }}</td><td>{{ publication.username }}</td><td>{{ publication.seq }}</td>
                <td><details><summary>{{ failure.failures }} failure(s)</summary>
                  <p>Publisher boot epoch: <code>{{ publication.boot }}</code></p>
                  <p>First: {{ date(failure.first_failed) }}<br />Last: {{ date(failure.last_failed) }}</p>
                  <p>{{ failure.error }}</p><code>{{ failure.name }}</code>
                </details></td>
              </tr></tbody>
            </table>
          </div>
          <h3 class="title is-6 mt-4 mb-2">Other objects (full names)</h3>
          <p class="is-size-7 mb-2">Certificates, blobs, snapshots, and names not recognized as Sync publications.</p>
          <p v-if="!historyRows.objects.length">No other object fetch failures observed.</p>
          <div v-else class="table-container">
            <table class="table is-fullwidth is-size-7">
              <thead><tr><th>Object name</th><th>Last error</th><th>Details</th></tr></thead>
              <tbody><tr v-for="failure in historyRows.objects" :key="failure.name">
                <td class="object-name"><code>{{ failure.name }}</code></td><td>{{ failure.error }}</td>
                <td><details><summary>{{ failure.failures }} failure(s)</summary>
                  <p>First: {{ date(failure.first_failed) }}<br />Last: {{ date(failure.last_failed) }}</p>
                </details></td>
              </tr></tbody>
            </table>
          </div>
        </template>
        <div class="table-container mt-4">
          <table class="table is-fullwidth is-size-7">
            <thead><tr><th>Sync group</th><th>Last publication received</th></tr></thead>
            <tbody><tr v-for="scope in report.scopes" :key="scope.uuid">
              <td>{{ scope.uuid === 'root' ? scope.name : `Project: ${scope.name}` }}</td>
              <td>{{ scope.known ? date(scope.receivedAt) : 'Unavailable' }}</td>
            </tr></tbody>
          </table>
        </div>
      </section>
      <section class="box">
        <h2 class="title is-5">MLS State</h2>
        <p v-if="report.mls.error" class="has-text-danger">{{ report.mls.error }}</p>
        <dl>
          <dt>Group</dt><dd>{{ report.mls.joined ? 'Joined' : 'Not joined' }}</dd>
          <dt>Current session</dt><dd><code>{{ report.mls.sessionId ?? 'None' }}</code></dd>
          <dt>Join request</dt><dd>{{ report.mls.joinRequested ? 'Pending' : 'None pending' }}</dd>
          <dt>Last request</dt><dd>{{ date(report.mls.joinRequestedAt) }}</dd>
          <dt>Join attempts</dt><dd>{{ report.mls.joinAttempts }}</dd>
          <dt>Pending KeyPackage</dt><dd>{{ report.mls.pendingKeyPackage ? 'Present' : 'None' }}</dd>
          <dt>Queued commits</dt><dd>{{ report.mls.pendingCommits }}</dd>
        </dl>
        <details class="mt-3">
          <summary>Available MLS session key IDs ({{ report.mls.availableSessions.length }})</summary>
          <ul><li v-for="session in report.mls.availableSessions" :key="session"><code>{{ session }}</code></li></ul>
          <p v-if="!report.mls.availableSessions.length">No MLS session keys are available locally.</p>
        </details>
        <div class="table-container mt-4">
          <table class="table is-fullwidth is-size-7">
            <thead><tr><th>Sync group</th><th>Encrypted updates queued</th><th>Missing MLS session keys</th></tr></thead>
            <tbody><tr v-for="scope in report.scopes" :key="scope.uuid">
              <td>{{ scope.uuid === 'root' ? scope.name : `Project: ${scope.name}` }}</td>
              <td>{{ scope.known ? scope.pending : 'Unknown' }}</td>
              <td><template v-if="scope.missingSessions.length"><code v-for="session in scope.missingSessions" :key="session" class="session">{{ session }}</code></template><template v-else>{{ scope.known ? 'None observed' : 'Unknown' }}</template></td>
            </tr></tbody>
          </table>
        </div>
        <p class="is-size-7 mt-3">Missing MLS session keys are keys required by queued encrypted publications that are unavailable locally.</p>
        <p class="is-size-7 mt-3">Only session identifiers are shown; key material is excluded.</p>
      </section>

      <section class="box">
        <h2 class="title is-5">Yjs Content</h2>
        <p class="mb-3">Loaded YDocs refresh while this page is open. The last opened file is captured before leaving its editor and labeled with its capture time. YDocs are internal Yjs shared state for chat, membership, project lists, file trees, and file content.</p>
        <details v-for="scope in yjsScopes" :key="scope.uuid" class="scope" open>
          <summary><strong>{{ scope.uuid === 'root' ? scope.name : `Project: ${scope.name}` }}</strong></summary>
          <dl class="my-3">
            <dt>{{ scope.uuid === 'root' ? 'Scope ID' : 'Project ID' }}</dt><dd><code>{{ scope.uuid }}</code></dd>
          </dl>
          <div class="table-container">
            <table class="table is-fullwidth is-size-7">
              <thead><tr><th>YDoc</th><th>Yjs client IDs</th><th>Missing dependency: client / next clock</th><th>Pending update bytes</th><th>Pending delete bytes</th></tr></thead>
              <tbody>
                <tr v-for="doc in scope.documents" :key="doc.uuid">
                  <td>{{ ydocName(scope.uuid, doc.path) }}<br /><span>YDoc ID: <code>{{ doc.uuid }}</code></span><br />
                    <span class="is-size-7">{{ doc.capturedAt ? `Last opened YDoc — captured at ${date(doc.capturedAt)}` : 'Loaded · live' }}</span>
                  </td>
                  <td>{{ doc.integratedClients }}</td>
                  <td><div v-for="missing in doc.missing" :key="missing.client"><code>{{ missing.client }} / {{ missing.clock }}</code></div><span v-if="!doc.missing.length">None observed</span></td>
                  <td>{{ doc.pendingStructBytes }}</td><td>{{ doc.pendingDeleteBytes }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </details>
        <p class="is-size-7 mt-3">Yjs client IDs count distinct editing IDs in integrated history, not people or online devices. Missing dependencies only describe received updates that Yjs cannot yet integrate. History that has not arrived may not appear here; an empty pending list does not prove that every edit has arrived.</p>
      </section>

      <p class="is-size-7">Download snapshot saves the existing raw stored-data export. Live observations on this page are not included in that ZIP.</p>
    </template>
  </div>
</template>

<script setup lang="ts">
import { computed, onUnmounted, shallowRef, ref, watch } from 'vue';
import { useRoute, useRouter } from 'vue-router';
import { Workspace } from '@/services/workspace';
import { downloadWorkspaceSnapshot } from '@/services/diagnostics/download';
import { parseHistoryPublication } from '@/services/diagnostics/history';
import { formTabName } from '@/utils';
import { Toast } from '@/utils/toast';

const route = useRoute();
const router = useRouter();
const workspace = shallowRef<Workspace | null>(null);
const report = shallowRef<Awaited<ReturnType<Workspace['getDiagnostics']>> | null>(null);
const error = ref('');
const exporting = ref(false);
let timer: ReturnType<typeof setInterval> | undefined;
let disposed = false;
let refreshing = false;

const yjsScopes = computed(() => {
  const current = report.value;
  const scopes = (current?.scopes ?? []).map((scope) => ({
    uuid: scope.uuid,
    name: scope.name,
    documents: scope.documents.map((doc) => ({ ...doc, capturedAt: null as number | null })),
  }));
  const captured = current?.lastOpenedYDoc;
  if (captured) {
    let scope = scopes.find((scope) => scope.uuid === captured.projectUuid);
    if (!scope) {
      scope = { uuid: captured.projectUuid, name: captured.projectName, documents: [] };
      scopes.push(scope);
    }
    if (!scope.documents.some((doc) => doc.uuid === captured.document.uuid)) {
      scope.documents.push({ ...captured.document, capturedAt: captured.capturedAt });
    }
  }
  return scopes;
});

const historyRows = computed(() => {
  const current = report.value;
  const failures = current?.history.failures ?? [];
  const projects = current?.projects ?? current?.scopes.filter((scope) => scope.uuid !== 'root') ?? [];
  const publications = failures.flatMap((failure) => {
    const publication = parseHistoryPublication(failure.name, current?.workspace ?? '', projects);
    return publication ? [{ failure, publication }] : [];
  });
  publications.sort(({ publication: a }, { publication: b }) =>
    a.group.localeCompare(b.group) || a.username.localeCompare(b.username) ||
    Number(BigInt(a.boot) - BigInt(b.boot)) || Number(BigInt(a.seq) - BigInt(b.seq)));
  const names = new Set(publications.map(({ failure }) => failure.name));
  return { publications, objects: failures.filter((failure) => !names.has(failure.name)) };
});

function ydocName(scope: string, path: string) {
  if (scope === 'root') return ({ chat: 'Chat state', proj: 'Project list', invite: 'Membership and owner devices' } as Record<string, string>)[path] ?? path;
  return path === 'root' ? 'File tree' : path;
}

function date(value: number | null) {
  return value ? new Date(value).toLocaleString() : 'Not observed';
}

async function refresh() {
  const current = workspace.value;
  if (!current || refreshing) return;
  refreshing = true;
  try {
    const next = await current.getDiagnostics();
    if (!disposed && current === workspace.value) {
      report.value = next;
      error.value = '';
    }
  } catch (err) {
    if (!disposed && current === workspace.value) error.value = `Could not refresh diagnostics: ${err}`;
  } finally {
    refreshing = false;
  }
}

watch(() => route.params.space, async (space) => {
  clearInterval(timer);
  workspace.value = null;
  report.value = null;
  error.value = '';
  const current = await Workspace.setupOrRedir(router);
  if (disposed || space !== route.params.space || !current) return;
  workspace.value = current;
  document.title = formTabName(`${current.metadata.label} · Diagnostics`);
  await refresh();
  if (!disposed && current === workspace.value) timer = setInterval(() => void refresh(), 2000);
}, { immediate: true });

onUnmounted(() => {
  disposed = true;
  clearInterval(timer);
});

async function downloadSnapshot() {
  const current = workspace.value;
  if (!current || exporting.value) return;
  exporting.value = true;
  const progress = Toast.loading('Collecting workspace snapshot...');
  try {
    const fileName = await downloadWorkspaceSnapshot(current.metadata.name, current.username);
    await progress.success(`Saved ${fileName}`);
  } catch (err) {
    await progress.error(`Failed to export snapshot: ${err}`);
  } finally {
    exporting.value = false;
  }
}
</script>

<style scoped>
.diagnostics { overflow: auto; }
.diagnostics-header { display: flex; align-items: center; justify-content: space-between; gap: 1rem; flex-wrap: wrap; }
dl { display: grid; grid-template-columns: minmax(8rem, 1fr) minmax(0, 3fr); gap: 0.4rem 1rem; }
dt { font-weight: 600; }
dd, code { overflow-wrap: anywhere; }
.scope + .scope { margin-top: 1rem; }
.session { display: block; }
.table-container { max-width: 100%; }
.object-name { min-width: 15rem; max-width: 35rem; }
@media (max-width: 600px) {
  dl { grid-template-columns: 1fr; gap: 0.2rem; }
  dd { margin-bottom: 0.5rem; }
}
</style>
