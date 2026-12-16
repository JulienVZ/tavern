<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  import { api, type CommandError, type Friend, type FriendLists } from "../lib/api";
  import ConfirmDialog from "../lib/ConfirmDialog.svelte";
  import { friends, refreshFriends } from "../lib/friends.svelte";
  import { errorMessage, formatDate, isMessageKey, t, type MessageKey } from "../lib/i18n";
  import { guarded, session } from "../lib/session.svelte";

  type Tab = keyof FriendLists;
  type Action = "accept" | "decline" | "cancel" | "block" | "unblock" | "remove";

  const TABS: Tab[] = ["friends", "received", "sent", "blocked"];

  let tab = $state<Tab>("friends");
  let handle = $state("");
  let sending = $state(false);
  /** What the last request led to, or why it failed. */
  let added = $state<string | null>(null);
  let addError = $state<string | null>(null);
  /** An action under way: the rows' buttons wait for it. */
  let working = $state(false);
  let done = $state<string | null>(null);
  let actionError = $state<CommandError | null>(null);
  /** An action that asks first: removing a friend, blocking. */
  let asking = $state<{ action: "block" | "remove"; user: Friend } | null>(null);

  const tabButtons: Record<string, HTMLButtonElement> = {};

  /** The first letter of a name, for an avatar. */
  function initial(name: string): string {
    return [...name.trim()][0]?.toLocaleUpperCase() ?? "?";
  }

  /** The message of a failed request: the form's own, if it has one. */
  function addErrorText(error: CommandError): string {
    const own = `friends.add.error.${error.code}`;
    return isMessageKey(own) ? t(own) : errorMessage(error);
  }

  async function send(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    const typed = handle.trim();
    added = null;
    addError = null;
    if (typed === "") {
      return;
    }
    if (typed.toLowerCase() === session.account?.handle) {
      addError = t("friends.add.self");
      return;
    }
    sending = true;
    const result = await guarded(() => api.sendFriendRequest(typed));
    sending = false;
    if (result.ok) {
      added = t(result.value.outcome === "friends" ? "friends.add.friends" : "friends.add.sent", {
        handle: typed.toLowerCase(),
      });
      handle = "";
      await refreshFriends();
    } else {
      addError = addErrorText(result.error);
    }
  }

  function call(action: Action, userId: string): Promise<void> {
    switch (action) {
      case "accept":
        return api.acceptFriendRequest(userId);
      case "decline":
      case "cancel":
        return api.removeFriendRequest(userId);
      case "block":
        return api.block(userId);
      case "unblock":
        return api.unblock(userId);
      case "remove":
        return api.removeFriend(userId);
    }
  }

  async function act(action: Action, user: Friend): Promise<void> {
    asking = null;
    working = true;
    done = null;
    actionError = null;
    const result = await guarded(() => call(action, user.userId));
    if (result.ok) {
      done = t(`friends.done.${action}`, { name: user.displayName });
    } else {
      actionError = result.error;
    }
    // Read again either way: a refusal often means the list moved on.
    await refreshFriends();
    working = false;
  }

  /** Arrow keys move between the tabs (the tab list's own keyboard pattern). */
  function onTabKey(event: KeyboardEvent): void {
    const at = TABS.indexOf(tab);
    let next: number;
    if (event.key === "ArrowRight") {
      next = (at + 1) % TABS.length;
    } else if (event.key === "ArrowLeft") {
      next = (at + TABS.length - 1) % TABS.length;
    } else if (event.key === "Home") {
      next = 0;
    } else if (event.key === "End") {
      next = TABS.length - 1;
    } else {
      return;
    }
    event.preventDefault();
    tab = TABS[next] ?? "friends";
    tabButtons[tab]?.focus();
  }

  function actionsOf(current: Tab): { action: Action; style: string }[] {
    switch (current) {
      case "friends":
        return [
          { action: "remove", style: "" },
          { action: "block", style: "text-alarm" },
        ];
      case "received":
        return [
          { action: "accept", style: "primary" },
          { action: "decline", style: "" },
          { action: "block", style: "text-alarm" },
        ];
      case "sent":
        return [{ action: "cancel", style: "" }];
      case "blocked":
        return [{ action: "unblock", style: "" }];
    }
  }

  function press(action: Action, user: Friend): void {
    if (action === "block" || action === "remove") {
      asking = { action, user };
    } else {
      void act(action, user);
    }
  }

  const sinceKey: Record<Tab, MessageKey> = {
    friends: "friends.since.friends",
    received: "friends.since.received",
    sent: "friends.since.sent",
    blocked: "friends.since.blocked",
  };
</script>

<div class="friends stack">
  <h1>{t("friends.title")}</h1>

  <section class="card-block">
    <form class="stack" onsubmit={send}>
      <label class="title" for="add-handle">{t("friends.add.title")}</label>
      <div class="add">
        <input
          id="add-handle"
          type="text"
          autocomplete="off"
          autocapitalize="none"
          spellcheck="false"
          placeholder={t("friends.add.placeholder")}
          aria-describedby="add-hint add-outcome"
          aria-invalid={addError !== null}
          bind:value={handle}
        />
        <button class="primary" type="submit" disabled={sending || handle.trim() === ""}>
          {t("friends.add.submit")}
        </button>
      </div>
      <p id="add-hint" class="muted small">{t("friends.add.hint")}</p>
      <div id="add-outcome">
        <div role="status">
          {#if added !== null}
            <p class="alert">{added}</p>
          {/if}
        </div>
        <div role="alert">
          {#if addError !== null}
            <p class="alert error">{addError}</p>
          {/if}
        </div>
      </div>
    </form>
  </section>

  <div class="tabs" role="tablist" aria-label={t("friends.tabs")}>
    {#each TABS as each (each)}
      <button
        bind:this={tabButtons[each]}
        id="tab-{each}"
        class="tab"
        type="button"
        role="tab"
        aria-selected={tab === each}
        aria-controls="panel-{each}"
        tabindex={tab === each ? 0 : -1}
        onclick={() => (tab = each)}
        onkeydown={onTabKey}
      >
        {t(`friends.tab.${each}`)}
        <span
          class="count"
          class:accent={each === "received" && friends.lists.received.length > 0}
        >
          {friends.lists[each].length}
        </span>
      </button>
    {/each}
  </div>

  <div role="status">
    {#if done !== null}
      <p class="alert">{done}</p>
    {/if}
  </div>
  <div role="alert">
    {#if actionError !== null}
      <p class="alert error">{errorMessage(actionError)}</p>
    {:else if friends.error !== null}
      <p class="alert error">{errorMessage(friends.error)}</p>
    {/if}
  </div>

  <div id="panel-{tab}" role="tabpanel" aria-labelledby="tab-{tab}">
    {#if friends.loading}
      <p class="muted" role="status">{t("common.loading")}</p>
    {:else if friends.lists[tab].length === 0}
      <p class="muted">{t(`friends.empty.${tab}`)}</p>
    {:else}
      <ul class="plain rows">
        {#each friends.lists[tab] as user (user.userId)}
          <li class="person">
            <span class="avatar" aria-hidden="true">{initial(user.displayName)}</span>
            <span class="who">
              <bdi class="name">{user.displayName}</bdi>
              <span class="muted small">
                <bdi>@{user.handle}</bdi> · {t(sinceKey[tab], { date: formatDate(user.sinceMs) })}
              </span>
            </span>
            <span class="actions">
              {#each actionsOf(tab) as { action, style } (action)}
                <button
                  class={style}
                  type="button"
                  disabled={working}
                  aria-label={t("friends.action_for", {
                    action: t(`friends.${action}`),
                    name: user.displayName,
                  })}
                  onclick={() => press(action, user)}
                >
                  {t(`friends.${action}`)}
                </button>
              {/each}
            </span>
          </li>
        {/each}
      </ul>
    {/if}
  </div>
</div>

{#if asking !== null}
  {@const { action, user } = asking}
  <ConfirmDialog
    title={t(`friends.${action}.title`, { name: user.displayName })}
    message={t(`friends.${action}.confirm`)}
    confirmLabel={t(`friends.${action}`)}
    onconfirm={() => act(action, user)}
    oncancel={() => (asking = null)}
  />
{/if}

<style>
  .friends {
    width: min(100%, 56rem);
    padding: 2rem 2rem 3rem;
  }

  .card-block {
    padding: 1.5rem;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 0.75rem;
  }

  .title {
    font-size: 1.125rem;
    font-weight: 600;
    color: var(--text);
  }

  .add {
    display: flex;
    gap: 0.75rem;
  }

  .add input {
    flex: 1;
  }

  .tabs {
    display: flex;
    flex-wrap: wrap;
    gap: 0.5rem;
    border-bottom: 1px solid var(--border);
  }

  .tab {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    padding: 0.625rem 1rem;
    font-weight: 500;
    color: var(--text-2);
    background: none;
    border: none;
    border-bottom: 2px solid transparent;
    border-radius: 0;
  }

  .tab[aria-selected="true"] {
    font-weight: 600;
    color: var(--text);
    border-bottom-color: var(--accent);
  }

  .count {
    min-width: 1.5rem;
    padding: 0 0.375rem;
    font-size: 0.875rem;
    color: var(--text);
    text-align: center;
    background: var(--chip);
    border-radius: 999px;
  }

  .count.accent {
    color: var(--on-accent);
    background: var(--accent);
  }

  .rows {
    display: flex;
    flex-direction: column;
    gap: 0.5rem;
  }

  .person {
    display: flex;
    align-items: center;
    gap: 1rem;
    padding: 0.75rem 1rem;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 0.75rem;
  }

  .avatar {
    display: grid;
    place-items: center;
    flex: none;
    width: 2.75rem;
    height: 2.75rem;
    font-weight: 700;
    color: var(--accent-text);
    background: var(--accent-tint);
    border-radius: 999px;
  }

  .who {
    display: flex;
    flex: 1;
    flex-direction: column;
    min-width: 0;
    line-height: 1.3;
  }

  .name {
    font-weight: 600;
  }

  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: 0.5rem;
  }

  .text-alarm {
    color: var(--alarm-text);
    background: none;
    border-color: transparent;
  }
</style>
