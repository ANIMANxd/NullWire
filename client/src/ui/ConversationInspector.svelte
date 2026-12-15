<script lang="ts">
  import type { ChatStore } from '../state/chatStore.svelte';
  import { shortDeviceId } from '../state/contactCard';
  import { memberColorClass } from './format';
  import Icon from './icons/Icon.svelte';
  import MediaImage from './MediaImage.svelte';
  import RelayStatusPill from './RelayStatusPill.svelte';
  import SafetyNumberPanel from './SafetyNumberPanel.svelte';

  interface Props {
    store: ChatStore;
    onClose: () => void;
  }

  let { store, onClose }: Props = $props();

  let error = $state<string | null>(null);
  let removingUserId = $state<string | null>(null);
  let sendingInvites = $state(false);
  let inviteStatus = $state('');
  let inviteGroupId = $state('');

  async function resendInvites(id: string): Promise<void> {
    sendingInvites = true;
    inviteGroupId = id;
    inviteStatus = '';
    try {
      const missed = await store.resendGroupInvites(id);
      inviteStatus = missed ? 'Some invites could not be queued. Try again when everyone is online.' : 'Invitations queued. Chat history stays on each device.';
    } catch {
      inviteStatus = 'Could not resend invitations. Check your connection and try again.';
    } finally {
      sendingInvites = false;
    }
  }

  let editingName = $state(false);
  let draftName = $state('');
  const active = $derived(store.activeConversation);
  const groupMeta = $derived(active?.kind === 'group' ? store.activeGroup : null);
  const isCreator = $derived(
    groupMeta !== null && store.ownUserIdHex !== null &&
      groupMeta.creatorUserIdHex.toLowerCase() === store.ownUserIdHex.toLowerCase(),
  );

  const memberDeviceIds = $derived.by(() => {
    const ids = new Set<string>();
    if (groupMeta === null || store.deviceDirectory === null) return ids;
    for (const member of groupMeta.members) {
      const entry = store.deviceDirectory.users.find(
        (u) => u.userIdHex.toLowerCase() === member.userIdHex.toLowerCase(),
      );
      for (const device of entry?.devices ?? []) ids.add(device.deviceIdHex.toLowerCase());
    }
    return ids;
  });

  const activeTransfers = $derived(
    Object.values(store.transfers).filter(
      (snap) =>
        memberDeviceIds.has(snap.peerHex.toLowerCase()) &&
        (snap.state === 'transferring' || snap.state === 'negotiating' || snap.state === 'waiting'),
    ),
  );

  const sharedMedia = $derived.by(() => {
    const seen = new Set<string>();
    const out: typeof store.messages = [];
    for (const msg of store.messages) {
      if (msg.kind !== 'image' || msg.mediaHash === null || msg.mediaHash === undefined) continue;
      if (seen.has(msg.mediaHash)) continue;
      seen.add(msg.mediaHash);
      out.push(msg);
      if (out.length >= 6) break;
    }
    return out;
  });

  function transferPercent(snap: (typeof activeTransfers)[number]): number {
    if (snap.totalSize <= 0) return 0;
    const done = snap.direction === 'out' ? snap.sentBytes : snap.receivedBytes;
    return Math.min(100, Math.round((done / snap.totalSize) * 100));
  }

  function memberVerified(userIdHex: string): boolean {
    const dir = store.deviceDirectory;
    return store.contacts.some((c) => {
      const resolved =
        dir?.users.find((u) => u.devices.some((d) => d.deviceIdHex.toLowerCase() === c.peerUserId.toLowerCase()))?.userIdHex.toLowerCase() ??
        c.peerUserId.toLowerCase();
      return resolved === userIdHex.toLowerCase() && c.verified;
    });
  }

  function startRename(): void {
    draftName = active?.title ?? '';
    editingName = true;
  }

  function saveRename(): void {
    const name = draftName.trim();
    if (name.length === 0) {
      error = 'Choose a display name (1–40 characters).';
      return;
    }
    error = null;
    void store
      .renameActiveContact(name)
      .then(() => {
        editingName = false;
      })
      .catch(() => {
        error = 'Could not rename this contact.';
      });
  }

  function toggleVerified(verified: boolean): void {
    error = null;
    void store.setActiveVerified(verified).catch(() => {
      error = 'Could not save the verification state.';
    });
  }

  function removeMember(userIdHex: string): void {
    if (groupMeta === null) return;
    error = null;
    void store.removeGroupMember(groupMeta.groupIdHex, userIdHex).catch(() => {
      error = 'Could not remove that member.';
      removingUserId = null;
    });
  }
</script>

<div class="flex min-h-0 flex-1 flex-col gap-lg overflow-y-auto p-lg [&>*]:shrink-0" style="padding-bottom: max(env(safe-area-inset-bottom), 16px); padding-top: max(env(safe-area-inset-top), 16px)">
  <div class="sticky top-0 z-10 flex items-center justify-between gap-sm bg-surface-sidebar py-xs">
    <h2 class="font-title text-title-md text-on-surface">Conversation</h2>
    <button
      type="button"
      aria-label="Close conversation info"
      onclick={onClose}
      class="inline-flex h-9 w-9 items-center justify-center rounded-full border border-outline bg-surface-elevated text-on-surface transition-colors hover:bg-surface-card active:scale-95"
    >
      <Icon name="x" size={18} />
    </button>
  </div>

  <section aria-label="Encryption status" class="flex flex-col gap-sm">
    <h3 class="font-label text-label-sm tracking-wider text-on-surface-muted uppercase">Encryption Status</h3>
    <div class="flex flex-col gap-md rounded-md border border-outline-outgoing bg-bubble-outgoing p-md">
      <div class="flex items-start gap-sm">
        <Icon name="shield-check" size={20} filled class="shrink-0 text-primary" />
        <div class="flex flex-col gap-xs">
          <span class="font-label text-label-md text-on-surface">Double Ratchet E2EE Active</span>
          <span class="font-mono text-mono-sm text-on-surface-muted tabular-nums">X25519 • XChaCha20-Poly1305</span>
          {#if groupMeta !== null}
            <span class="font-mono text-mono-sm text-on-surface-muted tabular-nums">
              Epoch {groupMeta.epoch} • Client Fan-Out E2EE
            </span>
          {/if}
        </div>
      </div>
      <div class="flex items-center justify-between gap-sm">
        <span class="font-mono text-mono-sm text-on-surface-muted">RELAY</span>
        <RelayStatusPill
          connected={store.isConnected}
          connecting={store.isConnecting}
          rttMs={store.rttMs}
        />
      </div>
    </div>
  </section>

  {#if groupMeta !== null}
    <section aria-label="Active P2P Transfers" class="flex flex-col gap-sm">
      <h3 class="font-label text-label-sm tracking-wider text-on-surface-muted uppercase">Active P2P Transfers</h3>
      <div class="flex flex-col gap-sm rounded-md border border-outline bg-bubble-incoming p-md">
        {#if activeTransfers.length === 0}
          <span class="font-body text-body-sm text-on-surface-muted">No active transfers in this group.</span>
        {:else}
          <span class="font-mono text-mono-sm text-on-surface-muted tabular-nums">Direct ICE • Zero Relay Load</span>
          {#each activeTransfers as snap (snap.transferId)}
            <div class="flex items-center justify-between gap-xs">
              <span class="min-w-0 flex-1 truncate font-body text-body-sm text-on-surface-muted">{snap.filename}</span>
              <span class="shrink-0 font-mono text-mono-sm text-primary tabular-nums">{transferPercent(snap)}%</span>
            </div>
            <div
              class="h-1.5 w-full overflow-hidden rounded-full border border-outline-outgoing bg-surface"
              role="progressbar"
              aria-valuenow={transferPercent(snap)}
              aria-valuemin={0}
              aria-valuemax={100}
              aria-label="{snap.filename} transfer progress"
            >
              <div class="h-full bg-primary" style="width: {transferPercent(snap)}%"></div>
            </div>
          {/each}
        {/if}
      </div>
    </section>

    <section aria-label="Members" class="flex flex-col gap-sm">
      <h3 class="font-label text-label-sm tracking-wider text-on-surface-muted uppercase">
        Members ({groupMeta.members.length})
      </h3>
      <ul class="divide-y divide-outline-subtle rounded-md border border-outline bg-bubble-incoming">
        {#each groupMeta.members as member, idx (member.userIdHex)}
          {@const isOwn = member.userIdHex === store.ownUserIdHex || member.userIdHex === store.own?.deviceIdHex}
          <li class="flex items-center justify-between gap-sm px-md py-sm">
            <span class="flex min-w-0 items-center gap-xs">
              <span class="truncate font-body text-body-sm {memberColorClass(idx)}">
                {member.displayName}{isOwn ? ' (You)' : ''}
              </span>
              {#if memberVerified(member.userIdHex) || isOwn}
                <Icon name="shield-check" size={14} filled class="shrink-0 text-primary" />
              {/if}
            </span>
            <span class="flex shrink-0 items-center gap-xs">
              <span class="font-mono text-mono-sm text-on-surface-muted tabular-nums">
                {store.deviceCountForUser(member.userIdHex)} {store.deviceCountForUser(member.userIdHex) === 1 ? 'device' : 'devices'}
              </span>
              {#if isCreator && !isOwn}
                {#if removingUserId === member.userIdHex}
                  <button
                    type="button"
                    class="font-label text-label-sm text-danger active:scale-95"
                    onclick={() => removeMember(member.userIdHex)}
                  >
                    Confirm?
                  </button>
                  <button
                    type="button"
                    aria-label="Cancel removal"
                    class="font-label text-label-sm text-on-surface-muted active:scale-95"
                    onclick={() => (removingUserId = null)}
                  >
                    Keep
                  </button>
                {:else}
                  <button
                    type="button"
                    aria-label="Remove {member.displayName} from group"
                    class="font-label text-label-sm text-on-surface-muted hover:text-danger active:scale-95"
                    onclick={() => (removingUserId = member.userIdHex)}
                  >
                    Remove
                  </button>
                {/if}
              {/if}
            </span>
          </li>
        {/each}
      </ul>
      {#if isCreator}
        {@const groupId = groupMeta.groupIdHex}
        <button type="button" class="min-h-[44px] rounded-full border border-outline bg-surface-elevated font-label text-label-md text-on-surface disabled:opacity-50"
          disabled={sendingInvites || !store.isConnected} onclick={() => resendInvites(groupId)}>
          {sendingInvites ? 'Resending…' : 'Resend invitations'}
        </button>
        <p role="status" class="font-body text-body-sm text-on-surface-muted">
          {!store.isConnected ? 'Waiting for connection…' : inviteGroupId === groupId && inviteStatus ? inviteStatus : 'Use this if a member can’t see the group.'}
        </p>
      {/if}
    </section>

    <section aria-label="Shared Encrypted Media" class="flex flex-col gap-sm">
      <h3 class="font-label text-label-sm tracking-wider text-on-surface-muted uppercase">Shared Encrypted Media</h3>
      {#if sharedMedia.length === 0}
        <p class="font-body text-body-sm text-on-surface-muted">No shared photos in the loaded window yet.</p>
      {:else}
        <div class="grid grid-cols-3 gap-xs">
          {#each sharedMedia as msg (msg.id)}
            <div class="aspect-square overflow-hidden rounded-sm border border-outline [&_img]:h-full [&_img]:w-full [&_img]:object-cover">
              <MediaImage {store} {msg} overlay={false} />
            </div>
          {/each}
        </div>
      {/if}
    </section>
  {:else}
    <section aria-label="Contact name" class="flex flex-col gap-sm">
      <h3 class="font-label text-label-sm tracking-wider text-on-surface-muted uppercase">Contact</h3>
      <div class="flex flex-col gap-sm rounded-md border border-outline bg-surface-elevated p-md">
        <span class="min-w-0 truncate font-title text-title-md text-on-surface">{active?.title ?? '—'}</span>
        {#if editingName}
          <div class="flex flex-wrap items-center gap-xs">
            <input
              type="text"
              aria-label="New contact name"
              maxlength="40"
              autocomplete="off"
              class="h-9 min-w-0 flex-1 rounded-md border border-outline bg-surface px-sm font-body text-body-sm text-on-surface placeholder:text-on-surface-muted focus:border-on-surface-muted focus:outline-none"
              placeholder="Contact name"
              bind:value={draftName}
              onkeydown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  saveRename();
                } else if (e.key === 'Escape') {
                  e.preventDefault();
                  editingName = false;
                }
              }}
            />
            <button
              type="button"
              onclick={saveRename}
              class="inline-flex h-9 shrink-0 items-center justify-center rounded-full bg-primary px-md font-label text-label-md text-on-primary active:scale-95"
            >
              Save
            </button>
            <button
              type="button"
              aria-label="Cancel rename"
              onclick={() => (editingName = false)}
              class="inline-flex h-9 shrink-0 items-center justify-center rounded-full border border-outline bg-surface-card px-md font-label text-label-md text-on-surface active:scale-95"
            >
              Cancel
            </button>
          </div>
          <span class="font-body text-body-sm text-on-surface-muted">Stored only on this device — never sent to the relay.</span>
        {:else}
          <button
            type="button"
            onclick={startRename}
            class="inline-flex min-h-[40px] w-full items-center justify-center gap-xs rounded-full border border-outline bg-surface-card px-md font-label text-label-md text-on-surface transition-colors hover:bg-surface-active-row active:scale-95"
          >
            <Icon name="compose" size={15} />
            <span>Rename contact</span>
          </button>
        {/if}
      </div>
    </section>

    <SafetyNumberPanel
      digits={store.activeSafetyDigits}
      verified={active?.verified ?? false}
      peerName={active?.title ?? 'this contact'}
      onToggleVerified={toggleVerified}
    />

    <section aria-label="Peer device" class="flex flex-col gap-sm">
      <h3 class="font-label text-label-sm tracking-wider text-on-surface-muted uppercase">Peer Device</h3>
      <div class="rounded-md border border-outline bg-surface-elevated p-md">
        <span class="font-mono text-mono-sm break-all text-on-surface-muted tabular-nums">
          {active !== undefined && active !== null ? shortDeviceId(active.peerDeviceIdHex) : '—'}
        </span>
        <p class="mt-sm font-body text-body-sm text-on-surface-muted">
          Messages are encrypted on your device, relayed as opaque ciphertext, and stored only in
          this encrypted vault.
        </p>
      </div>
    </section>
  {/if}

  {#if error !== null}
    <p role="alert" class="font-body text-body-sm text-danger">{error}</p>
  {/if}
</div>
