<template>
  <div v-if="status" class="recovery-status px-3 py-2" :class="{ warning: status.warning }" role="status" aria-live="polite">
    <strong>{{ status.title }}</strong>
    <span class="ml-2">{{ status.message }}</span>
  </div>
</template>

<script setup lang="ts">
import { onMounted, onUnmounted, shallowRef } from 'vue';
import { useRoute } from 'vue-router';
import { escapeUrlName } from '@/utils';
import type { RecoveryStatus } from '@/services/recovery-status';

const route = useRoute();
const status = shallowRef<RecoveryStatus | null>(null);
let timer: ReturnType<typeof setInterval>;
let disposed = false;
let refreshing = false;

async function refresh() {
  if (refreshing) return;
  const workspace = globalThis.ActiveWorkspace;
  if (!workspace || escapeUrlName(workspace.metadata.name) !== route.params.space) {
    status.value = null;
    return;
  }
  refreshing = true;
  try {
    const next = await workspace.getRecoveryStatus();
    if (!disposed && workspace === globalThis.ActiveWorkspace && escapeUrlName(workspace.metadata.name) === route.params.space) {
      status.value = next;
    }
  } catch {
    if (!disposed && workspace === globalThis.ActiveWorkspace && escapeUrlName(workspace.metadata.name) === route.params.space) {
      status.value = { title: 'Recovery status unavailable', message: 'Content recovery could not be checked.', warning: true };
    }
  } finally {
    refreshing = false;
  }
}

onMounted(() => {
  void refresh();
  timer = setInterval(() => void refresh(), 1000);
});
onUnmounted(() => {
  disposed = true;
  clearInterval(timer);
});
</script>

<style scoped>
.recovery-status {
  flex: none;
  border-bottom: 1px solid var(--bulma-border);
  background: var(--bulma-scheme-main-ter);
  font-size: 0.8rem;
  overflow-wrap: anywhere;
}
.recovery-status.warning {
  border-left: 3px solid var(--bulma-warning);
}
</style>
