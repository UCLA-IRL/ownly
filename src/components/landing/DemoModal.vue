<template>
  <div class="box soft-if-dark demo-modal">
    <template v-if="generated">
      <div class="title is-6 mb-2">Generated invite links</div>
      <div class="invite-link-box">
        <div>
          <strong>sam@example.com</strong><br />
          <code>https://ownly.work/join/…#fj=…</code>
        </div>
        <button class="button invitee-list-action" title="Copy invite link">
          <FontAwesomeIcon :icon="faCopy" />
        </button>
      </div>
    </template>
    <template v-else>
      <div class="title is-5 mb-4">People &amp; access for Lab Notes</div>
      <p>Enter an email address or NDN name below</p>
      <div class="field has-addons mt-2">
        <div class="control is-expanded">
          <input class="input" type="text" value="sam@example.com" readonly />
        </div>
        <div class="control">
          <button class="button is-primary">Add</button>
        </div>
      </div>
      <div class="has-text-right">
        <button class="button is-primary soft-if-dark">Invite</button>
      </div>
    </template>
  </div>
</template>

<script setup lang="ts">
import { FontAwesomeIcon } from '@fortawesome/vue-fontawesome';
import { faCopy } from '@fortawesome/free-solid-svg-icons';

defineProps<{ generated?: boolean }>();
</script>

<style scoped lang="scss">
.demo-modal {
  width: 450px;
  max-width: 100%;
  box-shadow: 0 4px 20px rgba(0, 0, 0, 0.25);
}

.invite-link-box {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.5rem;
  padding: 0.5rem;
  border-radius: 6px;
  background: rgba(0, 0, 0, 0.05);
  overflow-x: auto;

  code {
    background: transparent;
    padding: 0;
    word-break: break-all;
    font-size: 0.85rem;
  }

  .invitee-list-action {
    flex-shrink: 0;
    width: 2rem;
    height: 2rem;
    border-radius: 50%;
    display: flex;
    align-items: center;
    justify-content: center;
  }
}
</style>
