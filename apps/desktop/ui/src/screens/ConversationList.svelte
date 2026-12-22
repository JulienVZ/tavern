<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- The conversations of the panel (task 12): latest activity first. -->
<script lang="ts">
  import { banner } from "../lib/banner";
  import { excerpt, initial, peerName } from "../lib/conversation";
  import { conversations } from "../lib/conversations.svelte";
  import { errorMessage, t, withoutDirectionControls } from "../lib/i18n";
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
        {@const state = banner(item.conversation)}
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
                {#if item.conversation.peerHandle !== null && item.conversation.peerDisplayName !== null}
                  <bdi class="handle">@{withoutDirectionControls(item.conversation.peerHandle)}</bdi>
                {/if}
                {#if item.last !== null}
                  <span class="time">{listTime(item.last.sentAtMs, now)}</span>
                {/if}
              </span>
              <span class="line">
                {#if state !== null && state.pill !== null}
                  <span class="pill {state.level}">{t(`pill.${state.pill}`)}</span>
                {:else}
                  <bdi class="excerpt">
                    {item.last === null ? "" : excerpt(item.last, session.account?.userId)}
                  </bdi>
                {/if}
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

  /* The name and the handle share the line, each cut by an ellipsis. */
  .name,
  .handle {
    flex: 0 1 auto;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .name {
    font-weight: 600;
  }

  .handle {
    color: var(--text-2);
    font-size: 0.8125rem;
  }

  .time {
    flex: none;
    margin-left: auto;
    font-size: 0.8125rem;
    color: var(--text-2);
  }

  /* The state of a conversation in place of its excerpt, in its level's colours. */
  .pill {
    overflow: hidden;
    padding: 0 0.5rem;
    font-size: 0.75rem;
    font-weight: 600;
    line-height: 1.25rem;
    text-overflow: ellipsis;
    white-space: nowrap;
    border: 1px solid;
    border-radius: 999px;
  }

  .pill.alarm {
    color: var(--alarm-text);
    background: var(--alarm-tint);
    border-color: var(--alarm-border);
  }

  .pill.warn {
    color: var(--warn-text);
    background: var(--warn-tint);
    border-color: var(--warn-border);
  }

  .pill.info {
    color: var(--info-text);
    background: var(--info-tint);
    border-color: var(--info-border);
  }

  .pill.neutral {
    color: var(--text-2);
    background: var(--surface);
    border-color: var(--border);
  }

  .excerpt {
    flex: 1;
    overflow: hidden;
    font-size: 0.875rem;
    color: var(--text-2);
    /* Isolated (`<bdi>`), a text written right to left keeps its place. */
    text-align: left;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
</style>
