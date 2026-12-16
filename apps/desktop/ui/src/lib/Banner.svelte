<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!--
  A banner (task 12, plan §3): a frame on its level's tint, a dot, a title
  in bold, a sentence, and its actions on the right. An alarm is announced
  at once (`alert`), the other levels politely (`status`).
-->
<script lang="ts">
  import type { Snippet } from "svelte";

  import type { Level } from "./banner";

  interface Props {
    level: Level;
    title: string;
    body?: string | undefined;
    /** A line under the sentence, quieter. */
    note?: string | undefined;
    actions?: Snippet | undefined;
  }

  let { level, title, body, note, actions }: Props = $props();
</script>

<section class="banner {level}" role={level === "alarm" ? "alert" : "status"}>
  <span class="dot" aria-hidden="true"></span>
  <div class="text">
    <p class="title">{title}</p>
    {#if body !== undefined}
      <p>{body}</p>
    {/if}
    {#if note !== undefined}
      <p class="note">{note}</p>
    {/if}
  </div>
  {#if actions !== undefined}
    <div class="actions">{@render actions()}</div>
  {/if}
</section>

<style>
  .banner {
    display: flex;
    align-items: center;
    gap: 0.875rem;
    padding: 0.75rem 1rem;
    border: 1px solid;
    border-radius: 0.75rem;
  }

  .dot {
    flex: none;
    width: 0.625rem;
    height: 0.625rem;
    border-radius: 999px;
  }

  .text {
    flex: 1;
    min-width: 0;
  }

  .text p {
    margin: 0;
  }

  .title {
    font-weight: 700;
  }

  .note {
    margin-top: 0.25rem;
    font-size: 0.875rem;
  }

  .actions {
    display: flex;
    flex: none;
    flex-wrap: wrap;
    gap: 0.5rem;
  }

  .alarm {
    color: var(--alarm-text);
    background: var(--alarm-tint);
    border-color: var(--alarm-border);
  }

  .alarm .dot {
    background: var(--alarm-button);
  }

  .alarm :global(button) {
    color: var(--on-accent);
    background: var(--alarm-button);
    border-color: var(--alarm-button);
  }

  .warn {
    color: var(--warn-text);
    background: var(--warn-tint);
    border-color: var(--warn-border);
  }

  .warn .dot {
    background: var(--warn-dot);
  }

  .warn :global(button) {
    color: var(--on-accent);
    background: var(--warn-button);
    border-color: var(--warn-button);
  }

  .info {
    color: var(--info-text);
    background: var(--info-tint);
    border-color: var(--info-border);
  }

  .info .dot {
    background: var(--info-button);
  }

  .info :global(button) {
    color: var(--on-accent);
    background: var(--info-button);
    border-color: var(--info-button);
  }

  .neutral {
    color: var(--text);
    background: var(--surface);
    border-color: var(--border);
  }

  .neutral .note {
    color: var(--text-2);
  }

  .neutral .dot {
    background: var(--neutral-dot);
  }

  .neutral :global(button) {
    color: var(--on-accent);
    background: var(--accent);
    border-color: var(--accent);
  }

  /* A secondary action: the outline of its level. */
  .actions :global(button.secondary) {
    color: inherit;
    background: transparent;
    border-color: currentColor;
  }
</style>
