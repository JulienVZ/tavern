<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!--
  Tabs with one panel shown (task 12): the WAI-ARIA tab pattern. The tab
  chosen is the only one in the Tab order; the arrow keys, Home and End move
  between the tabs and choose them. The panel is the `children` snippet,
  labelled by its tab.
-->
<script lang="ts" generics="Id extends string">
  import type { Snippet } from "svelte";

  interface Tab {
    id: Id;
    label: string;
    /** A count shown beside the label, if any. */
    count?: number;
    /** The count drawn in the accent (requests waiting, for example). */
    accent?: boolean;
  }

  interface Props {
    /** The name of the tab list, for screen readers. */
    label: string;
    /** Prefix of the ids of the tabs and panel, unique in the page. */
    prefix: string;
    tabs: Tab[];
    selected: Id;
    children: Snippet;
  }

  let { label, prefix, tabs, selected = $bindable(), children }: Props = $props();

  const buttons: Record<string, HTMLButtonElement> = {};

  function onkeydown(event: KeyboardEvent): void {
    const at = tabs.findIndex((tab) => tab.id === selected);
    let next: number;
    if (event.key === "ArrowRight") {
      next = (at + 1) % tabs.length;
    } else if (event.key === "ArrowLeft") {
      next = (at + tabs.length - 1) % tabs.length;
    } else if (event.key === "Home") {
      next = 0;
    } else if (event.key === "End") {
      next = tabs.length - 1;
    } else {
      return;
    }
    event.preventDefault();
    const tab = tabs[next];
    if (tab !== undefined) {
      selected = tab.id;
      buttons[tab.id]?.focus();
    }
  }
</script>

<div class="tabs" role="tablist" aria-label={label}>
  {#each tabs as tab (tab.id)}
    <button
      bind:this={buttons[tab.id]}
      id="{prefix}-tab-{tab.id}"
      class="tab"
      type="button"
      role="tab"
      aria-selected={selected === tab.id}
      aria-controls="{prefix}-panel"
      tabindex={selected === tab.id ? 0 : -1}
      onclick={() => (selected = tab.id)}
      {onkeydown}
    >
      {tab.label}
      {#if tab.count !== undefined}
        <span class="count" class:accent={tab.accent === true}>{tab.count}</span>
      {/if}
    </button>
  {/each}
</div>

<div id="{prefix}-panel" role="tabpanel" aria-labelledby="{prefix}-tab-{selected}">
  {@render children()}
</div>

<style>
  /* One line: scrolled sideways when the window is too narrow for it. */
  .tabs {
    display: flex;
    gap: 0.25rem;
    overflow-x: auto;
    margin-bottom: 1rem;
    border-bottom: 1px solid var(--border);
  }

  .tab {
    display: flex;
    flex: none;
    align-items: center;
    gap: 0.5rem;
    padding: 0.625rem 0.875rem;
    white-space: nowrap;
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
</style>
