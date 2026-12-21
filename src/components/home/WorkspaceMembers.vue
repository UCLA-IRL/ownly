<template>
  <ModalComponent :show="show" content-class="workspace-members-modal" @close="emit('close')">
    <div class="title is-5 mb-1">Workspace members</div>
    <p class="mb-4">
      Members of the active workspace are listed below. A workspace key (wkspKey)
      can be revoked to drop the member's Sync publications; the underlying identity
      key (idKey) is never revoked by the application. To remove a member from MLS,
      use the People &amp; access panel.
    </p>

    <div v-if="loading" class="has-text-centered my-4">
      <LoadingSpinner text="Loading revocations ..." />
    </div>

    <div v-else>
      <article class="card-block">
        <header class="card-head">
          <div>
            <p class="is-size-6 has-text-weight-semibold">Stored revocation records</p>
            <p class="is-size-7">
              {{ revocations.length === 0
                ? 'No revocation records are stored locally for this workspace.'
                : `${revocations.length} record${revocations.length === 1 ? '' : 's'} stored.` }}
            </p>
          </div>
        </header>

        <table v-if="revocations.length" class="table is-fullwidth is-hoverable wide-table">
          <thead>
            <tr>
              <th>Workspace key name</th>
              <th>Reason</th>
              <th>Status</th>
              <th>NotBefore</th>
              <th>Cert hash</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="rec in revocations" :key="rec.certName">
              <td>
                <code :title="rec.certName || 'unknown'">
                  {{ shortName(rec.certName) || '(unknown cert)' }}
                </code>
              </td>
              <td>{{ reasonLabel(rec.reason) }}</td>
              <td>{{ revocationStatusLabel(rec.status) }}</td>
              <td>{{ formatInvalidity(rec.invalidityTime) }}</td>
              <td><code class="hash-cell" :title="rec.certHash">{{ shortHash(rec.certHash) }}</code></td>
            </tr>
          </tbody>
        </table>
        <p v-else class="has-text-grey">No revocations yet.</p>
      </article>

      <article v-if="canRevoke" class="card-block">
        <header class="card-head">
          <div>
            <p class="is-size-6 has-text-weight-semibold">Revoke a workspace key</p>
            <p class="is-size-7">
              Paste the exact final member certificate name for this workspace,
              ending in <code>/KEY/&lt;key-id&gt;/anchor/v=&lt;version&gt;</code>.
              Personal identity and ephemeral certificates are excluded.
            </p>
          </div>
        </header>

        <div class="field">
          <label class="label is-small">wkspKey name</label>
          <div class="control">
            <input
              v-model="certNameInput"
              class="input"
              type="text"
              placeholder="/ndn/alice@example.com/research/ndn/bob@example.com/KEY/&lt;kid&gt;/anchor/v=1"
              :disabled="busy"
            />
          </div>
        </div>

        <div class="field">
          <label class="label is-small">Reason</label>
          <div class="control">
            <div class="select is-small">
              <select v-model.number="reasonInput" :disabled="busy">
                <option :value="ReasonCode.PrivilegeWithdrawn">Revoked by owner</option>
                <option :value="ReasonCode.KeyCompromise">Key compromise</option>
                <option :value="ReasonCode.CessationOfOperation">Cessation of operation</option>
                <option :value="ReasonCode.Unspecified">Unspecified</option>
              </select>
            </div>
          </div>
        </div>

        <div class="field is-grouped is-grouped-right">
          <p class="control">
            <button
              class="button is-warning"
              :class="{ 'is-loading': busy }"
              :disabled="!canSubmit || busy"
              @click="onRevoke"
            >
              Publish revocation
            </button>
          </p>
        </div>
        <p v-if="revokeError" class="help is-danger mt-2">{{ revokeError }}</p>
      </article>

      <article v-else class="card-block">
        <p class="has-text-grey is-size-7">
          You must be the master device of this workspace to publish revocations.
        </p>
      </article>
    </div>
  </ModalComponent>
</template>

<script setup lang="ts">
import { computed, onUnmounted, ref, watch } from 'vue';

import LoadingSpinner from '@/components/LoadingSpinner.vue';
import ModalComponent from '@/components/ModalComponent.vue';
import ndn from '@/services/ndn';
import {
  ReasonCode,
  reasonLabel,
  revocationRecord,
  revocationStatusLabel,
  registerOnCertRevoked,
  type RevocationRecord,
} from '@/services/revocation';
import { Toast } from '@/utils/toast';

const props = defineProps({
  show: {
    type: Boolean,
    required: true,
  },
});

const emit = defineEmits(['close']);

const loading = ref(true);
const busy = ref(false);
const revokeError = ref('');
const certNameInput = ref('');
const reasonInput = ref<number>(ReasonCode.PrivilegeWithdrawn);
const isMasterDevice = computed(
  () => !!globalThis.ActiveWorkspace?.invite?.isMasterDevice(),
);

const revocations = ref<RevocationRecord[]>([]);

async function rehydrate() {
  const workspace = globalThis.ActiveWorkspace?.metadata.name;
  if (!workspace) { revocations.value = []; return; }
  try {
    const existing = await ndn.api.list_revocations(workspace);
    if (globalThis.ActiveWorkspace?.metadata.name === workspace) revocations.value = existing.map(revocationRecord);
  } catch (err) {
    revocations.value = [];
    revokeError.value = `Failed to load revocation records: ${String(err)}`;
    console.error('Failed to load revocations', err);
  }
}

const unregisterCertRevoked = registerOnCertRevoked(() => globalThis.ActiveWorkspace?.metadata.name, () => { void rehydrate(); });

watch(
  () => props.show,
  async (open) => {
    if (open) {
      loading.value = true;
      await rehydrate();
      loading.value = false;
    } else {
      revokeError.value = '';
      certNameInput.value = '';
    }
  },
);

onUnmounted(() => {
  unregisterCertRevoked();
});

const canRevoke = computed(() => isMasterDevice.value);

const canSubmit = computed(() => {
  const name = certNameInput.value.trim();
  if (!name) return false;
  return !!globalThis.ActiveWorkspace?.metadata.name && name.startsWith(`${globalThis.ActiveWorkspace.metadata.name}/`) && /\/KEY\/[^/]+\/anchor\/v=\d+$/.test(name);
});

function shortName(name: string): string {
  if (!name) return '';
  if (name.length <= 56) return name;
  return name.slice(0, 28) + '...' + name.slice(-24);
}

function shortHash(hash: string): string {
  if (!hash) return '';
  if (hash.length <= 16) return hash;
  return hash.slice(0, 8) + '...' + hash.slice(-8);
}

function formatInvalidity(t: number): string {
  if (!t) return 'absent';
  const d = new Date(t);
  if (Number.isNaN(d.getTime())) return 'now';
  return d.toISOString().slice(0, 10);
}

async function onRevoke() {
  const name = certNameInput.value.trim();
  if (!name) return;
  if (!confirm(`Publish a revocation for ${name}? Peers in the workspace will drop future Sync publications from this wkspKey.`)) {
    return;
  }
  busy.value = true;
  revokeError.value = '';
  try {
    const result = await ndn.api.revoke_cert(name, reasonInput.value, 0);
    if (!result.installed || !result.effective) Toast.warning(result.error ?? 'The stored record does not revoke this certificate.');
    else if (result.published) Toast.success(`Revocation installed and published for ${shortName(name)}`);
    else Toast.warning(`Revocation installed locally; publication is queued. ${result.error ?? ''}`);
    certNameInput.value = '';
    await rehydrate();
  } catch (err) {
    revokeError.value = String((err as Error)?.message ?? err);
    Toast.error(`Failed to revoke: ${revokeError.value}`);
  } finally {
    busy.value = false;
  }
}
</script>

<style scoped lang="scss">
.card-block {
  border: 1px solid #e5e5e5;
  border-radius: 8px;
  padding: 12px;
  margin-bottom: 18px;
  overflow: hidden;
  font-size: 1.05rem;
}

.card-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
  margin-bottom: 10px;
}

.wide-table {
  table-layout: auto;
}

.wide-table code {
  word-break: break-all;
  white-space: normal;
  display: inline-block;
}

.wide-table th {
  text-align: center !important;
}

.hash-cell {
  font-size: 0.85em;
  color: #4a4a4a;
}

:global(.workspace-members-modal) {
  width: 100vw;
  max-width: 1600px;
  min-width: 720px;
}

:global(.workspace-members-modal .box) {
  width: 100%;
  min-height: 50vh;
}
</style>
