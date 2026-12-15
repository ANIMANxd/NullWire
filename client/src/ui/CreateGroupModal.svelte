<script lang="ts">
  import type { ChatStore } from '../state/chatStore.svelte';
  import Icon from './icons/Icon.svelte';

  interface Props {
    open: boolean;
    store: ChatStore;
    onClose: () => void;
    onCreated: (groupIdHex: string) => void;
  }

  let { open, store, onClose, onCreated }: Props = $props();

  let name = $state('');
  let selected = $state<Set<string>>(new Set());
  let busy = $state(false);
  let error = $state<string | null>(null);

  // Reset the form each time the modal opens.
  $effect(() => {
    if (open) {
      name = '';
      selected = new Set();
      error = null;
    }
  });

  const users = $derived(store.groupableUsers);
  const canCreate = $derived(name.trim().length > 0 && selected.size > 0 && store.isConnected && !busy);

  function toggle(userIdHex: string): void {
    const next = new Set(selected);
    if (next.has(userIdHex)) next.delete(userIdHex);
    else next.add(userIdHex);
    selected = next;
  }

  async function submit(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (!canCreate) return;
    busy = true;
    error = null;
    try {
      const groupIdHex = await store.createGroup(name.trim(), [...selected]);
      onCreated(groupIdHex);
    } catch (e) {
      error = e instanceof Error ? e.message : 'Could not create the group.';
    } finally {
      busy = false;
    }
  }
</script>

{#if open}
  <div
    class="fixed inset-0 z-50 flex items-end justify-center md:items-center"
    style="background: rgba(0,0,0,0.65)"
    role="dialog"
    aria-modal="true"
    aria-label="Create group"
  >
    <form
      class="flex max-h-[min(94dvh,calc(100dvh-env(safe-area-inset-top)))] [&>*]:shrink-0 w-full flex-col gap-lg overflow-y-auto rounded-t-xl border border-outline bg-surface p-lg md:max-w-[28rem] md:rounded-xl"
      style="padding-bottom: max(env(safe-area-inset-bottom), 16px)"
      onsubmit={submit}
    >
      <header class="sticky -top-lg z-10 -my-lg flex items-center bg-surface py-lg justify-between gap-sm">
        <div class="flex flex-col gap-xs">
          <h2 class="font-headline text-headline-lg text-on-surface">Create group</h2>
          <span class="font-body text-body-sm text-on-surface-muted">
            Client-side fan-out E2EE — every member device gets its own ratchet copy.
          </span>
        </div>
        <button
          type="button"
          aria-label="Close create group"
          onclick={onClose}
          class="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-full border border-outline bg-surface-elevated text-on-surface transition-colors hover:bg-surface-card active:scale-95"
        >
          <Icon name="x" size={18} />
        </button>
      </header>

      <div class="flex flex-col gap-xs">
        <label class="font-label text-label-md text-on-surface" for="group-name">Group name</label>
        <input
          id="group-name"
          class="w-full rounded-md border border-outline bg-surface px-md py-sm font-body text-body-sm text-on-surface placeholder:text-on-surface-muted focus:border-on-surface-muted focus:outline-none"
          type="text"
          maxlength="40"
          placeholder="e.g. Weekend Goa Crew"
          bind:value={name}
          required
        />
      </div>

      <div class="flex flex-col gap-xs">
        <span class="font-label text-label-md text-on-surface" id="group-members-label">Members</span>
        {#if users.length === 0}
          <p class="rounded-md border border-outline bg-surface-elevated p-md font-body text-body-sm text-on-surface-muted">
            Add a friend first — groups are built from your contacts. People with linked devices
            are messaged on every device automatically.
          </p>
        {:else}
          <div
            role="group"
            aria-labelledby="group-members-label"
            class="flex max-h-[40dvh] flex-col divide-y divide-outline-subtle overflow-y-auto rounded-md border border-outline bg-surface-elevated"
          >
            {#each users as user (user.userIdHex)}
              <label class="flex min-h-[52px] cursor-pointer items-center gap-md px-md py-sm hover:bg-surface-card">
                <input
                  type="checkbox"
                  class="h-5 w-5 shrink-0 accent-primary"
                  checked={selected.has(user.userIdHex)}
                  onchange={() => toggle(user.userIdHex)}
                />
                <span class="min-w-0 flex-1">
                  <span class="block truncate font-body text-body-md text-on-surface">{user.displayName}</span>
                  <span class="block font-mono text-mono-sm text-on-surface-muted tabular-nums">
                    {user.deviceCount} linked {user.deviceCount === 1 ? 'device' : 'devices'}
                  </span>
                </span>
              </label>
            {/each}
          </div>
        {/if}
        <span class="font-mono text-mono-sm text-on-surface-muted tabular-nums">
          {selected.size} selected • you are always a member
        </span>
      </div>

      {#if !store.isConnected}
        <p role="status" class="font-body text-body-sm text-on-surface-muted">Waiting for a connection to send invitations…</p>
      {:else if error !== null}
        <p role="alert" class="font-body text-body-sm text-danger">{error}</p>
      {/if}

      <button
        type="submit"
        disabled={!canCreate}
        class="inline-flex min-h-[44px] w-full items-center justify-center gap-xs rounded-full bg-primary font-label text-label-md text-on-primary active:scale-[0.98] disabled:opacity-50"
      >
        <Icon name="users" size={16} />
        <span>{busy ? 'Creating…' : 'Create group'}</span>
      </button>
    </form>
  </div>
{/if}
