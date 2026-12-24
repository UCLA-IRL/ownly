<template>
  <div class="box demo-modal">
    <div class="title is-5 mb-4">Join Workspace</div>

    <div class="field">
      <label class="label">Dashboard Label</label>
      <div class="control">
        <input class="input" type="text" value="Lab Notes" readonly />
      </div>
      <p class="help">A readable label for the workspace on your dashboard</p>
    </div>

    <div class="identity p-3 mb-4">
      Joining as <code>/ndn/sam%40example.com</code>
    </div>

    <div class="field has-text-right">
      <div class="control">
        <button class="button mr-2">Cancel</button>
        <button class="button is-primary">Join</button>
      </div>
    </div>
  </div>
</template>

<style scoped lang="scss">
.identity {
  border: 1px solid rgba(127, 127, 127, 0.24);
  border-radius: 6px;
  overflow-wrap: anywhere;
}

.demo-modal {
  width: 400px;
  max-width: 100%;
  box-shadow: 0 4px 20px rgba(0, 0, 0, 0.25);
}
</style>
