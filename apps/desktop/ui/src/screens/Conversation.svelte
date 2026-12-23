<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!--
  A DM (task 12): its header, a window of its rows read with its state in
  one transaction, the messages of this device not yet numbered, and the
  composer. Everything shown is text: no markup is ever parsed, no link
  made, names isolated by <bdi>.
-->
<script lang="ts">
  import { tick, untrack } from "svelte";

  import {
    api,
    type CommandError,
    type ConversationInfo,
    type MessageRow,
    type Outgoing,
    type TrustLevel,
  } from "../lib/api";
  import BannerView from "../lib/Banner.svelte";
  import { banner, type Action, type Banner } from "../lib/banner";
  import ConfirmDialog from "../lib/ConfirmDialog.svelte";
  import {
    MAX_TEXT_BYTES,
    SHOW_BYTES_FROM,
    canSend,
    initial,
    peerDevices,
    peerLabel,
    peerName,
    utf8Bytes,
  } from "../lib/conversation";
  import { conversations } from "../lib/conversations.svelte";
  import { errorMessage, formatDate, t, withoutDirectionControls } from "../lib/i18n";
  import { openConversation, openTrust } from "../lib/nav.svelte";
  import {
    EMPTY_WINDOW,
    PAGE,
    WINDOW_MAX,
    lastRead,
    latest,
    pending,
    reread,
    rereadFrom,
    withNewer,
    withOlder,
    type RowWindow,
  } from "../lib/rows";
  import { guarded, session } from "../lib/session.svelte";
  import { clock, dayLabel, sameDay } from "../lib/time";

  interface Props {
    id: string;
  }

  let { id: given }: Props = $props();
  // The DM this view was opened on, for all its life: once it is closed, the
  // property already names the next one.
  const id = untrack(() => given);
  /** The view was closed: nothing is read, marked or tried again. */
  let closed = false;

  let info = $state<ConversationInfo | null>(null);
  let win = $state<RowWindow>(EMPTY_WINDOW);
  let loading = $state(true);
  let error = $state<CommandError | null>(null);

  let text = $state("");
  let sending = $state(false);
  let sendError = $state<CommandError | null>(null);
  /** The outcome of an action on a message. */
  let done = $state<string | null>(null);
  let actionError = $state<CommandError | null>(null);
  /** A message whose deletion awaits confirmation. */
  let deleting = $state<Outgoing | null>(null);
  /** The recreation of the conversation awaits confirmation. */
  let recreating = $state(false);

  let scroller = $state<HTMLElement | null>(null);
  /** The view sits at the end of the conversation: it follows what arrives. */
  let stuck = true;
  /** The user asked for the last message: the next reading goes there. */
  let toLast = false;
  /** The conversation's last row, in the window or not, as last read. */
  let newest = $state(-1);
  /** The last row there was when the view was last at the bottom. */
  let reached = $state(-1);
  /** Rows arrived below since: offered until the bottom is reached. */
  const newBelow = $derived(newest > reached);
  /** The last number this view marked as read. */
  let marked = -1;

  const name = $derived(info === null ? t("conversation.unknown") : peerName(info));
  /** The banners, alarms included, name the user with their handle. */
  const label = $derived(info === null ? t("conversation.unknown") : peerLabel(info));
  const devices = $derived(info === null ? null : peerDevices(info));
  const waiting = $derived(info === null || !win.atEnd ? [] : pending(info.outgoing, win.rows));
  const bytes = $derived(utf8Bytes(text));
  const sendable = $derived(info !== null && canSend(info));
  /** The actions a banner offers here. */
  const ACTIONS: Action[] = [
    "view_trust",
    "retry_resync",
    "recreate",
    "open_continuation",
    "retry_creation",
  ];
  const shown = $derived<Banner | null>(info === null ? null : banner(info));

  /** Where this device stands with the other user's key; read with the rows. */
  let level = $state<TrustLevel | null>(null);
  const peer = $derived(info?.peerId ?? null);

  $effect(() => {
    const user = peer;
    void conversations.changes[id];
    void session.reloads;
    if (user === null) {
      level = null;
      return;
    }
    void guarded(() => api.userTrust(user)).then((result) => {
      // A user without a key trusted here shows no level: the banner says why.
      level = result.ok ? result.value.level : null;
    });
  });
  /** The banner's action, when this view offers it. */
  const offered = $derived(
    shown !== null && shown.action !== null && ACTIONS.includes(shown.action) ? shown.action : null,
  );

  function own(row: MessageRow): boolean {
    return row.localId !== null || row.senderUserId === session.account?.userId;
  }

  // --- Reading ---------------------------------------------------------------

  let reading = false;
  let readAgain = false;

  /** The rows in sight and where each stands in the view, before a change. */
  function sight(): Map<string, number> {
    const seen = new Map<string, number>();
    if (scroller !== null) {
      const view = scroller.getBoundingClientRect();
      for (const row of scroller.querySelectorAll<HTMLElement>("[data-row]")) {
        const { top, bottom } = row.getBoundingClientRect();
        if (bottom > view.top && top < view.bottom) {
          seen.set(row.dataset.row ?? "", top - view.top);
        }
      }
    }
    return seen;
  }

  /**
   * After a change of the rows: at the bottom when stuck, else the first row
   * in sight before that is still there goes back where it stood. Never from
   * the height of the content: a full window drops at one end what it gains
   * at the other.
   */
  async function settle(before: Map<string, number>): Promise<void> {
    await tick();
    if (scroller === null) {
      return;
    }
    if (stuck) {
      scroller.scrollTop = scroller.scrollHeight;
      return;
    }
    const top = scroller.getBoundingClientRect().top;
    for (const row of scroller.querySelectorAll<HTMLElement>("[data-row]")) {
      const stood = before.get(row.dataset.row ?? "");
      if (stood !== undefined) {
        scroller.scrollTop += row.getBoundingClientRect().top - top - stood;
        look();
        return;
      }
    }
    // Nothing seen is left (the latest rows took the place of old ones).
    if (before.size > 0 && win.atEnd) {
      scroller.scrollTop = scroller.scrollHeight;
    }
    look();
  }

  /** Whether the view sits at the bottom of its rows, the last ones or not. */
  function atBottom(): boolean {
    return (
      scroller !== null && scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight < 48
    );
  }

  /** Notes whether the end of the conversation is in sight: read then. */
  function look(): void {
    stuck = win.atEnd && atBottom();
    if (stuck) {
      reached = newest;
      markRead();
    }
  }

  /** Reads the window again: the latest rows when stuck, else from its first row. */
  async function read(): Promise<void> {
    if (reading) {
      readAgain = true;
      return;
    }
    reading = true;
    do {
      readAgain = false;
      const from = stuck || toLast ? null : rereadFrom(win);
      const first = win.rows[0]?.seq;
      const limit =
        from === null ? Math.min(WINDOW_MAX, Math.max(PAGE, win.rows.length)) : WINDOW_MAX;
      const page = from === null ? { before: null } : { after: from };
      const result = await guarded(() => api.conversationWindow(id, page, limit));
      if (closed) {
        return;
      }
      loading = false;
      if (!result.ok) {
        error = result.error;
        continue;
      }
      error = null;
      if (result.value === null) {
        info = null;
        win = EMPTY_WINDOW;
        continue;
      }
      if (win.rows[0]?.seq !== first) {
        // Older or newer rows came meanwhile: the window moved.
        readAgain = true;
        continue;
      }
      const before = sight();
      info = result.value.conversation;
      win =
        from === null
          ? latest(result.value.messages, limit)
          : reread(win, result.value.messages, limit);
      if (from === null && toLast) {
        // Whatever the wheel did while it was read.
        stuck = true;
        toLast = false;
      }
      newest = result.value.lastSeq ?? -1;
      if (stuck) {
        reached = newest;
      }
      await settle(before);
      markRead();
    } while (readAgain);
    reading = false;
    toLast = false;
  }

  let paging = false;

  async function older(): Promise<void> {
    const first = win.rows[0];
    if (paging || win.atStart || first === undefined) {
      return;
    }
    paging = true;
    stuck = false;
    const result = await guarded(() => api.messages(id, { before: first.seq }, PAGE));
    if (result.ok) {
      // Unless other rows took the place of those it continues.
      if (win.rows[0]?.seq === first.seq) {
        const before = sight();
        win = withOlder(win, result.value, PAGE);
        await settle(before);
      }
    } else {
      error = result.error;
    }
    paging = false;
  }

  async function newer(): Promise<void> {
    const last = win.rows[win.rows.length - 1];
    if (paging || win.atEnd || last === undefined) {
      return;
    }
    paging = true;
    const result = await guarded(() => api.messages(id, { after: last.seq }, PAGE));
    if (result.ok) {
      if (win.rows[win.rows.length - 1]?.seq === last.seq) {
        const before = sight();
        win = withNewer(win, result.value, PAGE);
        await settle(before);
      }
    } else {
      error = result.error;
    }
    paging = false;
  }

  /** The window is shown and in front: what is at the bottom is seen. */
  function inFront(): boolean {
    return document.visibilityState === "visible" && document.hasFocus();
  }

  /** A marking sent and not answered yet. */
  let marking = false;
  /** The wait before a failed marking is tried again. */
  let markRetry: ReturnType<typeof setTimeout> | null = null;
  let markDelay = 1000;

  /**
   * The rows seen at the bottom, the window in front, are read: the cursor
   * moves (never back), counted done once the core took it.
   */
  function markRead(): void {
    const seq = lastRead(win);
    if (
      closed ||
      !stuck ||
      !inFront() ||
      marking ||
      seq === null ||
      seq <= marked ||
      info === null ||
      info.unread === 0
    ) {
      return;
    }
    marking = true;
    // Not an action of the user: a failure is tried again, quietly.
    void guarded(() => api.markRead(id, seq)).then((result) => {
      marking = false;
      if (closed) {
        return;
      }
      if (result.ok) {
        marked = Math.max(marked, seq);
        markDelay = 1000;
        markRead();
      } else if (markRetry === null) {
        markRetry = setTimeout(() => {
          markRetry = null;
          markRead();
        }, markDelay);
        markDelay = Math.min(markDelay * 2, 60_000);
      }
    });
  }

  // Seen again when the window comes to the front.
  $effect(() => {
    const again = (): void => markRead();
    window.addEventListener("focus", again);
    document.addEventListener("visibilitychange", again);
    return () => {
      window.removeEventListener("focus", again);
      document.removeEventListener("visibilitychange", again);
      closed = true;
      if (markRetry !== null) {
        clearTimeout(markRetry);
        markRetry = null;
      }
    };
  });

  function onscroll(): void {
    if (scroller === null) {
      return;
    }
    look();
    if (!win.atEnd && atBottom()) {
      void newer();
    }
    if (scroller.scrollTop < 96) {
      void older();
    }
  }

  function toBottom(): void {
    if (win.atEnd) {
      if (scroller !== null) {
        scroller.scrollTop = scroller.scrollHeight;
      }
      look();
    } else {
      toLast = true;
      void read();
    }
  }

  // Read on arrival, on each event of this conversation, each connection
  // and each `reload`.
  $effect(() => {
    void conversations.changes[id];
    void session.reloads;
    // Untracked: the rows it reads are not what makes it read again.
    untrack(() => void read());
  });

  // --- Sending ----------------------------------------------------------------

  async function send(): Promise<void> {
    const body = text;
    if (body.trim() === "" || sending || !sendable || bytes > MAX_TEXT_BYTES) {
      return;
    }
    sending = true;
    sendError = null;
    const result = await guarded(() => api.sendText(id, body));
    sending = false;
    if (result.ok) {
      text = "";
      stuck = true;
      await read();
    } else {
      sendError = result.error;
    }
  }

  function onkeydown(event: KeyboardEvent): void {
    // Enter sends, Shift+Enter makes a new line; never while an input
    // method composes (Safari reports it by keyCode 229 only).
    if (
      event.key === "Enter" &&
      !event.shiftKey &&
      !event.isComposing &&
      event.keyCode !== 229
    ) {
      event.preventDefault();
      void send();
    }
  }

  function onsubmit(event: SubmitEvent): void {
    event.preventDefault();
    void send();
  }

  // --- Messages not sent ------------------------------------------------------

  async function act(action: () => Promise<void>, message: string): Promise<void> {
    done = null;
    actionError = null;
    const result = await guarded(action);
    if (result.ok) {
      done = message;
    } else {
      actionError = result.error;
    }
    await read();
  }

  function retry(entry: Outgoing): void {
    stuck = true;
    void act(() => api.retryMessage(id, entry.localId), "");
  }

  function remove(): void {
    const entry = deleting;
    deleting = null;
    if (entry !== null) {
      void act(() => api.discardMessage(id, entry.localId), t("conversation.deleted"));
    }
  }

  function copy(entry: Outgoing): void {
    void act(() => api.copyText(entry.text), t("conversation.copied"));
  }

  function onaction(action: Action): void {
    switch (action) {
      case "retry_resync":
        void act(() => api.retryConversation(id), t("banner.done.retry"));
        return;
      case "recreate":
        recreating = true;
        return;
      case "open_continuation":
        if (info?.continuedBy != null) {
          openConversation(info.continuedBy);
        }
        return;
      case "retry_creation":
        void act(() => api.retryCreation(id), t("banner.done.retry"));
        return;
      case "view_trust":
        openTrust(id);
        return;
    }
  }

  function recreate(): void {
    recreating = false;
    void act(() => api.recreateConversation(id), t("banner.done.recreate"));
  }

  /** The banner's sentence, with the names and the date it needs. */
  function bannerBody(shown: Banner, info: ConversationInfo): string {
    if (shown.row === "client_outdated") {
      return info.messagesLostFromMs === null
        ? t("banner.client_outdated.body_undated")
        : t("banner.client_outdated.body", { date: formatDate(info.messagesLostFromMs) });
    }
    return t(`banner.${shown.row}.body`, { name: label });
  }

  // --- Rows -------------------------------------------------------------------

  type Item = { kind: "day"; key: string; label: string } | { kind: "row"; key: string; row: MessageRow };

  const items = $derived.by(() => {
    const now = Date.now();
    const out: Item[] = [];
    let previous: number | null = null;
    for (const row of win.rows) {
      if (previous === null || !sameDay(previous, row.sentAtMs)) {
        out.push({ kind: "day", key: `day-${row.seq}`, label: dayLabel(row.sentAtMs, now) });
      }
      previous = row.sentAtMs;
      out.push({ kind: "row", key: `row-${row.seq}`, row });
    }
    return out;
  });

  function generationTitle(cause: string | null): string {
    return cause === null
      ? t("conversation.generation.title")
      : t("conversation.generation.title_cause", {
          cause: t(`conversation.generation.cause.${cause as "restore" | "dead_group" | "user_request"}`),
        });
  }

  function generationBody(
    cause: "restore" | "dead_group" | "user_request" | null,
    backup: number | null,
  ): string | null {
    switch (cause) {
      case "restore":
        return backup === null
          ? t("conversation.generation.restore_undated")
          : t("conversation.generation.restore", { date: formatDate(backup) });
      case "dead_group":
        return t("conversation.generation.dead_group");
      case "user_request":
        return t("conversation.generation.user_request");
      case null:
        return null;
    }
  }
</script>

{#snippet bannerAction()}
  {#if offered !== null}
    {@const action = offered}
    <button type="button" onclick={() => onaction(action)}>{t(`banner.action.${action}`)}</button>
  {/if}
{/snippet}

<div class="conversation">
  <header class="head">
    <span class="avatar" aria-hidden="true">{initial(name)}</span>
    <div class="who">
      <h1 title={name}><bdi>{name}</bdi></h1>
      {#if info !== null && info.peerHandle !== null}
        {@const handle = withoutDirectionControls(info.peerHandle)}
        <p class="muted small" title="@{handle}">
          <bdi>@{handle}</bdi>{#if devices !== null}{` · ${
              devices === 1
                ? t("conversation.devices.one")
                : t("conversation.devices.many", { count: devices })
            }`}{/if}
        </p>
      {/if}
    </div>
    {#if level !== null}
      <span class="level {level}">{t(`trust.level.${level}`)}</span>
    {/if}
    {#if peer !== null}
      <button id="security-{id}" class="security" type="button" onclick={() => openTrust(id)}>
        <svg viewBox="0 0 24 24" width="16" height="16" aria-hidden="true">
          <path
            d="M12 3l7 3v5c0 4.5-3 8.5-7 10-4-1.5-7-5.5-7-10V6z"
            fill="none"
            stroke="currentColor"
            stroke-width="2"
            stroke-linejoin="round"
          />
        </svg>
        {t("trust.open")}
      </button>
    {/if}
  </header>

  <div role="alert" class="notices">
    {#if error !== null}
      <p class="alert error">{errorMessage(error)}</p>
    {/if}
  </div>

  {#if info !== null && shown !== null}
    <div class="banner">
      <BannerView
        level={shown.level}
        title={t(`banner.${shown.row}.title`, { name: label })}
        body={bannerBody(shown, info)}
        note={info.stalled ? t("banner.stalled") : undefined}
        actions={offered === null ? undefined : bannerAction}
      />
    </div>
  {:else if info !== null && info.stalled}
    <p class="stalled small" role="status">{t("banner.stalled")}</p>
  {/if}

  {#if info !== null && info.continuationOf !== null}
    <p class="continuation small">
      {t("conversation.continuation")}
      <button
        class="link"
        type="button"
        onclick={() => openConversation(info?.continuationOf ?? id)}
      >
        {t("conversation.continuation.open")}
      </button>
    </p>
  {/if}

  <div class="scroller" bind:this={scroller} {onscroll}>
    {#if loading}
      <p class="muted center" role="status">{t("common.loading")}</p>
    {:else}
      {#if !win.atStart}
        <div class="center">
          <button type="button" onclick={older}>{t("conversation.older")}</button>
        </div>
      {:else if info !== null && info.historyFromSeq > 0}
        <!-- A device added later (ADR 0006): neutral, not an error. -->
        <p class="muted small center">{t("conversation.history_unavailable")}</p>
      {:else}
        <p class="muted small center">{t("conversation.start")}</p>
      {/if}

      <ol class="rows" role="log" aria-label={t("conversation.messages", { name })}>
        {#each items as item (item.key)}
          {#if item.kind === "day"}
            <li class="day"><span>{item.label}</span></li>
          {:else if item.row.kind === "text"}
            <li class="message" class:own={own(item.row)} data-row={item.key}>
              <p class="bubble">{item.row.text}</p>
              <span class="time">
                {own(item.row)
                  ? t("conversation.sent", { time: clock(item.row.sentAtMs) })
                  : clock(item.row.sentAtMs)}
              </span>
            </li>
          {:else if item.row.kind === "unreadable"}
            <li class="message" class:own={own(item.row)} data-row={item.key}>
              <p class="bubble unreadable">{t("conversation.unreadable")}</p>
              <span class="time">{clock(item.row.sentAtMs)}</span>
            </li>
          {:else if item.row.kind === "gap"}
            <li class="gap" data-row={item.key}>
              <span class="gap-box">
                <svg viewBox="0 0 24 24" aria-hidden="true">
                  <path d="M12 3 2 21h20zM12 10v5M12 18v.01" />
                </svg>
                <span><strong>{t("conversation.gap.title")}</strong> {t("conversation.gap.body")}</span>
              </span>
            </li>
          {:else}
            {@const body = generationBody(item.row.cause, item.row.backupTakenAtMs)}
            <li class="generation" data-row={item.key}>
              <strong>{generationTitle(item.row.cause)}</strong>
              {#if body !== null}
                <span class="muted small">{body}</span>
              {/if}
            </li>
          {/if}
        {/each}

        {#each waiting as entry (entry.localId)}
          {#if entry.status === "sending" || entry.status === "waiting"}
            <li class="message own" data-row="local-{entry.localId}">
              <p class="bubble">{entry.text}</p>
              <span class="time">
                {entry.status === "waiting"
                  ? t("conversation.waiting")
                  : session.offline
                    ? t("conversation.offline")
                    : t("conversation.sending")}
              </span>
            </li>
          {:else}
            <li class="message own" data-row="local-{entry.localId}">
              <p class="bubble failed" aria-describedby="why-{entry.localId}">{entry.text}</p>
              <span class="failed-line small">
                <span id="why-{entry.localId}">
                  <strong class="alarm">{t("conversation.not_sent")}</strong>
                  ·
                  {#if entry.status === "expired"}
                    {t("conversation.expired")}
                  {:else if entry.failure !== null}
                    {t(`conversation.failure.${entry.failure}`)}
                  {/if}
                </span>
                {#if entry.status === "failed" && entry.failure !== "refused_permanently"}
                  <button class="link" type="button" onclick={() => retry(entry)}>
                    {t("conversation.retry")}
                  </button>
                {:else}
                  <button class="link" type="button" onclick={() => copy(entry)}>
                    {t("conversation.copy")}
                  </button>
                {/if}
                <button class="link quiet" type="button" onclick={() => (deleting = entry)}>
                  {t("conversation.delete")}
                </button>
              </span>
            </li>
          {/if}
        {/each}
      </ol>

      {#if !win.atEnd}
        <div class="center">
          <button type="button" onclick={newer}>{t("conversation.newer")}</button>
        </div>
      {/if}
    {/if}
  </div>

  {#if newBelow}
    <div class="center below">
      <button class="primary" type="button" onclick={toBottom}>
        {t("conversation.new_messages")}
      </button>
    </div>
  {/if}

  <div role="status" class="notices">
    {#if done !== null && done !== ""}
      <p class="alert">{done}</p>
    {/if}
  </div>
  <div role="alert" class="notices">
    {#if actionError !== null}
      <p class="alert error">{errorMessage(actionError)}</p>
    {/if}
  </div>

  <form class="composer" {onsubmit}>
    <label class="visually-hidden" for="composer-{id}">{t("composer.label", { name })}</label>
    <textarea
      id="composer-{id}"
      rows="2"
      placeholder={t("composer.placeholder", { name })}
      disabled={!sendable}
      aria-describedby="composer-help-{id}"
      aria-invalid={bytes > MAX_TEXT_BYTES}
      bind:value={text}
      {onkeydown}
    ></textarea>
    <button
      class="primary"
      type="submit"
      disabled={!sendable || sending || text.trim() === "" || bytes > MAX_TEXT_BYTES}
    >
      {t("composer.send")}
    </button>
  </form>
  <div id="composer-help-{id}" class="composer-help small">
    {#if info !== null && !sendable}
      <p class="muted">{t("composer.blocked")}</p>
    {:else if shown?.sending === "waiting"}
      <p class="muted">{t("composer.waiting")}</p>
    {/if}
    {#if bytes >= SHOW_BYTES_FROM}
      <p class:alarm={bytes > MAX_TEXT_BYTES}>
        {t("composer.bytes", { used: bytes, max: MAX_TEXT_BYTES })}
      </p>
    {/if}
    <div role="alert">
      {#if sendError !== null}
        <p class="alert error">{errorMessage(sendError)}</p>
      {/if}
    </div>
  </div>
</div>

{#if recreating}
  <ConfirmDialog
    title={t("banner.recreate.title")}
    message={t("banner.recreate.confirm")}
    confirmLabel={t("banner.action.recreate")}
    onconfirm={recreate}
    oncancel={() => (recreating = false)}
  />
{/if}

{#if deleting !== null}
  <ConfirmDialog
    title={t("conversation.delete.title")}
    message={t("conversation.delete.confirm")}
    confirmLabel={t("conversation.delete")}
    onconfirm={remove}
    oncancel={() => (deleting = null)}
  />
{/if}

<style>
  .conversation {
    display: flex;
    flex-direction: column;
    height: 100%;
    min-height: 0;
  }

  .head {
    display: flex;
    align-items: center;
    gap: 0.875rem;
    padding: 0.875rem 1.5rem;
    background: var(--surface);
    border-bottom: 1px solid var(--border);
  }

  .head .who {
    flex: 1;
    min-width: 0;
  }

  .level {
    flex: none;
    padding: 0.125rem 0.625rem;
    font-size: 0.8125rem;
    font-weight: 600;
    border: 1px solid;
    border-radius: 999px;
  }

  .level.verified {
    color: var(--accent-text);
    background: var(--accent-tint);
    border-color: var(--accent-tint);
  }

  .level.unverified {
    color: var(--text-2);
    background: var(--surface);
    border-color: var(--border);
  }

  .level.key_changed {
    color: var(--alarm-text);
    background: var(--alarm-tint);
    border-color: var(--alarm-border);
  }

  .level.repinned {
    color: var(--warn-text);
    background: var(--warn-tint);
    border-color: var(--warn-border);
  }

  .security {
    display: inline-flex;
    flex: none;
    align-items: center;
    gap: 0.375rem;
  }

  /* A long name or handle ends with an ellipsis, in full on hover. */
  .head h1,
  .head .who p {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .head h1 {
    margin: 0;
    font-size: 1.125rem;
  }

  .head p {
    margin: 0;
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

  .who {
    min-width: 0;
  }

  .notices:empty {
    display: none;
  }

  .notices {
    padding: 0 1.5rem;
  }

  .notices p {
    margin: 0.5rem 0 0;
  }

  .banner {
    padding: 0.75rem 1.5rem 0;
  }

  .stalled {
    margin: 0;
    padding: 0.5rem 1.5rem 0;
    color: var(--text-2);
  }

  .continuation {
    margin: 0;
    padding: 0.5rem 1.5rem;
    color: var(--text-2);
    border-bottom: 1px solid var(--border);
  }

  .scroller {
    flex: 1;
    min-height: 0;
    padding: 1rem 1.5rem;
    overflow-y: auto;
    /* The view keeps the row in sight in place itself (settle): the
       browser's own anchoring, on by default in WebView2, would add to it. */
    overflow-anchor: none;
  }

  .center {
    text-align: center;
  }

  .rows {
    margin: 0;
    padding: 0;
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: 0.5rem;
  }

  .day {
    align-self: center;
    margin: 0.5rem 0;
  }

  .day span {
    padding: 0.125rem 0.75rem;
    font-size: 0.8125rem;
    color: var(--text-2);
    background: var(--chip);
    border-radius: 999px;
  }

  .message {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    max-width: min(75%, 40rem);
  }

  .message.own {
    align-self: flex-end;
    align-items: flex-end;
  }

  .bubble {
    margin: 0;
    padding: 0.5rem 0.875rem;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    color: var(--text);
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 1rem;
  }

  .own .bubble {
    color: var(--on-accent);
    background: var(--accent);
    border-color: var(--accent);
  }

  .bubble.unreadable,
  .own .bubble.unreadable {
    font-style: italic;
    color: var(--text-2);
    background: var(--raised);
    border: 1px dashed var(--text-3);
  }

  .own .bubble.failed {
    color: var(--text);
    background: var(--surface);
    border: 1px solid var(--alarm-button);
  }

  .time {
    margin-top: 0.125rem;
    font-size: 0.8125rem;
    color: var(--text-2);
  }

  .failed-line {
    display: flex;
    flex-wrap: wrap;
    justify-content: flex-end;
    gap: 0.25rem 0.75rem;
    margin-top: 0.25rem;
    color: var(--text-2);
  }

  .alarm {
    color: var(--alarm-text);
  }

  .quiet {
    color: var(--text-2);
  }

  .gap {
    align-self: center;
  }

  .gap-box {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    padding: 0.5rem 0.875rem;
    color: var(--warn-text);
    background: var(--warn-tint);
    border: 1px dashed var(--warn-dot);
    border-radius: 0.625rem;
  }

  .gap svg {
    flex: none;
    width: 1.125rem;
    height: 1.125rem;
    fill: none;
    stroke: currentColor;
    stroke-width: 2;
    stroke-linecap: round;
    stroke-linejoin: round;
  }

  .generation {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 0.125rem;
    margin: 0.75rem 0;
    padding: 0.5rem 0;
    text-align: center;
    border-top: 1px solid var(--border);
    border-bottom: 1px solid var(--border);
  }

  .below {
    padding: 0.5rem;
  }

  .composer {
    display: flex;
    align-items: flex-end;
    gap: 0.75rem;
    padding: 0.75rem 1.5rem 0.25rem;
  }

  .composer textarea {
    flex: 1;
    resize: none;
    font: inherit;
  }

  .composer-help {
    padding: 0 1.5rem 0.75rem;
  }

  .composer-help p {
    margin: 0.25rem 0 0;
  }
</style>
