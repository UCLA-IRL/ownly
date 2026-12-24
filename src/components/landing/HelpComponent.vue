<template>
  <div class="content">
    <section id="creating-workspace" class="help-section">
      <h2>Creating a Workspace</h2>

      <StepItem :number="1" title="Open the dashboard">
        Select <strong>Dashboard</strong> in the sidebar to see your workspaces.
        <template #visual>
          <DemoSidebarHome :active-item="'dashboard'" />
        </template>
      </StepItem>

      <StepItem :number="2" title="Create a workspace">
        Select <strong>Create a new workspace</strong>.
        <template #visual>
          <DemoDashboard />
        </template>
      </StepItem>

      <StepItem :number="3" title="Name your workspace">
        Give the workspace a <strong>Dashboard Label</strong> such as Lab Notes.
        Use a short <strong>Name Identifier</strong> such as <code>lab-notes</code>,
        then select <strong>Create</strong>.
        <template #visual>
          <DemoCreateWorkspaceModal />
        </template>
      </StepItem>

      <StepItem :number="4" title="Open your first project">
        Open <strong>documents</strong> in the sidebar and select <strong>readme.md</strong>.
        Ownly also creates <strong>general</strong> and <strong>random</strong> for team discussions.
      </StepItem>
    </section>

    <section id="joining-workspace" class="help-section">
      <h2>Joining a Workspace</h2>

      <StepItem :number="1" title="Open your personal invitation">
        Open the link your teammate sent you. If prompted, sign in with the email address
        or domain they invited.
      </StepItem>

      <StepItem :number="2" title="Check your identity and join">
        Check the workspace label and the identity under <strong>Joining as</strong>.
        Select <strong>Join</strong>. If Ownly asks to generate an identity key, confirm to continue.
        <template #visual>
          <DemoJoinWorkspaceModal />
        </template>
      </StepItem>

      <StepItem :number="3" title="Wait for the workspace to sync">
        Ask the owner to keep the workspace open on their master device while you join.
        Each new device needs its own access, even if you already use Ownly on another device.
      </StepItem>

      <details>
        <summary>Joining with a workspace name and key instead?</summary>
        On the <strong>Dashboard</strong>, choose <strong>Join a workspace</strong>.
        Enter a <strong>Dashboard Label</strong> and the <strong>NDN Name</strong> and
        <strong>Pre-Shared Key</strong> from the owner, then select <strong>Join</strong>.
      </details>
    </section>

    <section id="inviting-others" class="help-section">
      <h2>Inviting Others</h2>

      <StepItem :number="1" title="Open People &amp; access">
        On the workspace owner's master device, select <strong>People &amp; access</strong>
        in the workspace sidebar.
        <template #visual>
          <DemoSidebarWorkspace />
        </template>
      </StepItem>

      <StepItem :number="2" title="Add your teammate">
        Enter their email address or NDN name and select <strong>Add</strong>.
        Select <strong>Invite</strong> to create a personal link for each person you added.
        <template #visual>
          <DemoModal />
        </template>
      </StepItem>

      <StepItem :number="3" title="Share each link privately">
        Under <strong>Generated invite links</strong>, copy the link beside your teammate's name
        and send it only to them. Ownly doesn't send an email. Keep the workspace open while they join.
        <template #visual>
          <DemoModal generated />
        </template>
      </StepItem>
    </section>

    <section id="editing-together" class="help-section">
      <h2>Editing Together</h2>

      <StepItem :number="1" title="Open the same file">
        Ask your teammate to open <strong>documents → readme.md</strong> with you.
      </StepItem>

      <StepItem :number="2" title="Try a live edit">
        Add a heading while your teammate types a line below it.
        You should see each other's edits without refreshing.
        <template #visual>
          <img src="@/assets/about/collaboration.png" alt="Two teammates editing the same Markdown file" />
        </template>
      </StepItem>
    </section>
  </div>
</template>

<script setup lang="ts">
import { onMounted, onUnmounted } from 'vue';
import DemoSidebarHome from './DemoSidebarHome.vue';
import DemoSidebarWorkspace from './DemoSidebarWorkspace.vue';
import DemoDashboard from './DemoDashboard.vue';
import DemoCreateWorkspaceModal from './DemoCreateWorkspaceModal.vue';
import DemoJoinWorkspaceModal from './DemoJoinWorkspaceModal.vue';
import DemoModal from './DemoModal.vue';
import StepItem from './StepItem.vue';
import { GlobalBus } from '@/services/event-bus';

const tocIds = ['creating-workspace', 'joining-workspace', 'inviting-others', 'editing-together'];

function handleScroll() {
  const sections = tocIds.map(id => document.getElementById(id)).filter(Boolean);
  const scrollPos = window.scrollY + 100;

  for (let i = sections.length - 1; i >= 0; i--) {
    const section = sections[i];
    if (section && section.offsetTop <= scrollPos) {
      const id = section.id;
      window.location.hash = id;
      GlobalBus.emit('help-toc-active', id);
      break;
    }
  }
}

function handleHashChange() {
  const hash = window.location.hash.slice(1);
  if (hash && tocIds.includes(hash)) {
    GlobalBus.emit('help-toc-active', hash);
  }
}

onMounted(() => {
  window.addEventListener('scroll', handleScroll);
  window.addEventListener('hashchange', handleHashChange);
  handleHashChange();
});

onUnmounted(() => {
  window.removeEventListener('scroll', handleScroll);
  window.removeEventListener('hashchange', handleHashChange);
});
</script>

<style scoped lang="scss">
.content {
  flex: 1;
  min-width: 0;
}

.help-section {
  padding: 1.5rem 0;
  border-bottom: 1px solid rgba(255, 255, 255, 0.1);

  h2 {
    font-size: 1.5rem;
    font-weight: 600;
    color: inherit;
    margin-bottom: 1rem;
  }

  summary {
    cursor: pointer;
    font-weight: 600;
    margin-bottom: 0.5rem;
  }

  strong {
    color: inherit;
    font-weight: 600;
  }

  code {
    background: rgba(255, 255, 255, 0.15);
    padding: 0.15em 0.4em;
    border-radius: 4px;
    font-size: 0.9em;
    color: inherit;
  }
}
</style>
