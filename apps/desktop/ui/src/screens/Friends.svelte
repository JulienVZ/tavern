<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  import { api, type CommandError, type Friend, type FriendLists } from "../lib/api";
  import ConfirmDialog from "../lib/ConfirmDialog.svelte";
  import { initial } from "../lib/conversation";
  import { openDm } from "../lib/conversations.svelte";
  import { friends, refreshFriends } from "../lib/friends.svelte";
  import {
    errorMessage,
    formatDate,
    isMessageKey,
    t,
    withoutDirectionControls,
    type MessageKey,
  } from "../lib/i18n";
  import { guarded, session } from "../lib/session.svelte";
  import Tabs from "../lib/Tabs.svelte";

  type Tab = keyof FriendLists;
  /** What changes the lists, as opposed to opening a DM. */
  type Change = "accept" | "decline" | "cancel" | "block" | "unblock" | "remove";
  type Action = Change | "message";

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

  function call(action: Change, userId: string): Promise<void> {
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

  async function act(action: Change, user: Friend): Promise<void> {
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

  function actionsOf(current: Tab): { action: Action; style: string }[] {
    switch (current) {
      case "friends":
        return [
          { action: "message", style: "primary" },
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

  /** Opens the DM with a friend: the one that exists, or a new one. */
  async function message(user: Friend): Promise<void> {
    working = true;
    done = null;
    actionError = null;
    actionError = await openDm(user.userId);
    working = false;
  }

  function press(action: Action, user: Friend): void {
    if (action === "message") {
      void message(user);
    } else if (action === "block" || action === "remove") {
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

  <Tabs
    label={t("friends.tabs")}
    prefix="friends"
    tabs={TABS.map((id) => ({
      id,
      label: t(`friends.tab.${id}`),
      count: friends.lists[id].length,
      accent: id === "received" && friends.lists.received.length > 0,
    }))}
    bind:selected={tab}
  >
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

    {#if friends.loading}
      <p class="muted" role="status">{t("common.loading")}</p>
    {:else if friends.lists[tab].length === 0}
      <p class="muted">{t(`friends.empty.${tab}`)}</p>
    {:else}
      <ul class="plain rows">
        {#each friends.lists[tab] as user (user.userId)}
          {@const name = withoutDirectionControls(user.displayName)}
          {@const handle = withoutDirectionControls(user.handle)}
          <li class="person">
            <span class="avatar" aria-hidden="true">{initial(user.displayName)}</span>
            <span class="who">
              <bdi class="name" title={name}>{name}</bdi>
              <span class="muted small" title="@{handle}">
                <bdi>@{handle}</bdi> · {t(sinceKey[tab], { date: formatDate(user.sinceMs) })}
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
  </Tabs>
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

  /* A long name or handle ends with an ellipsis, in full on hover. */
  .who > * {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .name {
    font-weight: 600;
  }

  .actions {
    display: flex;
    flex: none;
    flex-wrap: wrap;
    gap: 0.5rem;
  }

  .text-alarm {
    color: var(--alarm-text);
    background: none;
    border-color: transparent;
  }
</style>
