<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- The conversations of the panel (task 12): latest activity first. -->
<script lang="ts">
  import { excerpt, initial, peerName } from "../lib/conversation";
  import { conversations } from "../lib/conversations.svelte";
  import { errorMessage, t } from "../lib/i18n";
  import { nav, openConversation } from "../lib/nav.svelte";
  import { session } from "../lib/session.svelte";
  import { listTime } from "../lib/time";

  const now = $derived.by(() => {
    void conversations.list;
    return Date.now();
  });
</script>

<nav class="conversations" aria-label={t("list.title")}>
  {#if conversations.error !== null}
    <p class="alert error small" role="alert">{errorMessage(conversations.error)}</p>
  {/if}
  {#if !conversations.loading && conversations.list.length === 0}
    <p class="muted small empty">{t("list.empty")}</p>
  {:else}
    <ul class="list">
      {#each conversations.list as item (item.conversation.conversationId)}
        {@const name = peerName(item.conversation)}
        {@const selected =
          nav.view === "conversations" && nav.conversation === item.conversation.conversationId}
        <li>
          <button
            class="row"
            class:selected
            type="button"
            aria-current={selected ? "page" : undefined}
            onclick={() => openConversation(item.conversation.conversationId)}
          >
            <span class="avatar" aria-hidden="true">{initial(name)}</span>
            <span class="text">
              <span class="line">
                <bdi class="name">{name}</bdi>
                {#if item.last !== null}
                  <span class="time">{listTime(item.last.sentAtMs, now)}</span>
                {/if}
              </span>
              <span class="line">
                <span class="excerpt">
                  {item.last === null ? "" : excerpt(item.last, session.account?.userId)}
                </span>
                {#if item.unread > 0}
                  <span class="badge count" aria-hidden="true">{item.unread}</span>
                  <span class="visually-hidden">{t("list.unread", { count: item.unread })}</span>
                {/if}
              </span>
            </span>
          </button>
        </li>
      {/each}
    </ul>
  {/if}
</nav>

<style>
  .conversations {
    padding: 0.5rem 0.75rem;
  }

  .empty {
    padding: 0.5rem;
  }

  .list {
    display: flex;
    flex-direction: column;
    gap: 0.125rem;
    margin: 0;
    padding: 0;
    list-style: none;
  }

  .row {
    display: flex;
    align-items: center;
    gap: 0.75rem;
    width: 100%;
    padding: 0.5rem 0.625rem;
    color: var(--text);
    text-align: left;
    background: none;
    border: 1px solid transparent;
    border-radius: 0.625rem;
  }

  .row.selected {
    background: var(--raised);
    border-color: var(--border);
  }

  .avatar {
    display: grid;
    place-items: center;
    flex: none;
    width: 2.5rem;
    height: 2.5rem;
    font-weight: 700;
    color: var(--accent-text);
    background: var(--accent-tint);
    border-radius: 999px;
  }

  .text {
    display: flex;
    flex: 1;
    flex-direction: column;
    min-width: 0;
  }

  .line {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    min-width: 0;
  }

  .name {
    flex: 1;
    overflow: hidden;
    font-weight: 600;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .time {
    flex: none;
    font-size: 0.8125rem;
    color: var(--text-2);
  }

  .excerpt {
    flex: 1;
    overflow: hidden;
    font-size: 0.875rem;
    color: var(--text-2);
    text-overflow: ellipsis;
    white-space: nowrap;
  }
</style>
