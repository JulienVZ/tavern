<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  import { api, type CommandError, type SecurityNotice } from "../lib/api";
  import Banner from "../lib/Banner.svelte";
  import ConfirmDialog from "../lib/ConfirmDialog.svelte";
  import {
    forgetConversations,
    refreshConversations,
    totalUnread,
  } from "../lib/conversations.svelte";
  import {
    acknowledgeStoreReset,
    eraseThisDevice,
    refreshAccountAlarm,
    refreshStoreReset,
  } from "../lib/device.svelte";
  import { forgetFriends, friends, refreshFriends } from "../lib/friends.svelte";
  import { errorMessage, formatDate, t } from "../lib/i18n";
  import { nav, openSettings, show, type View } from "../lib/nav.svelte";
  import { guarded, session } from "../lib/session.svelte";
  import Conversation from "./Conversation.svelte";
  import ConversationList from "./ConversationList.svelte";
  import Friends from "./Friends.svelte";
  import Settings from "./Settings.svelte";
  import Trust from "./Trust.svelte";

  /** An acknowledgement that the instance did not receive. */
  let error = $state<CommandError | null>(null);
  /** Erasing this device, the way out of an instance gone back, awaits confirmation. */
  let erasing = $state(false);
  let working = $state(false);

  async function erase(): Promise<void> {
    erasing = false;
    working = true;
    error = await eraseThisDevice();
    working = false;
  }

  async function acknowledgeReset(): Promise<void> {
    error = await acknowledgeStoreReset();
  }

  /** The instance's address without its scheme, as the user reads it. */
  const host = $derived(session.instanceUrl.replace(/^https?:\/\//, "").replace(/\/$/, ""));

  /** The first letter of a name, for an avatar. */
  function initial(name: string): string {
    return [...name.trim()][0]?.toLocaleUpperCase() ?? "?";
  }

  /** A notice's text; a restore's gives the date of the backup, if known. */
  function noticeText(notice: SecurityNotice): string {
    if (notice.kind === "instance_restored" || notice.kind === "instance_restored_admin") {
      return notice.backupTakenAtMs === undefined
        ? t(`notice.${notice.kind}_undated`)
        : t(`notice.${notice.kind}`, { backup: formatDate(notice.backupTakenAtMs) });
    }
    return t(`notice.${notice.kind}`, { date: formatDate(notice.createdAtMs) });
  }

  async function acknowledgeDevices(): Promise<void> {
    error = null;
    const result = await guarded(() => api.ackNewDevices());
    if (result.ok) {
      session.newDevices = [];
    } else {
      error = result.error;
    }
  }

  async function acknowledgeNotice(notice: SecurityNotice): Promise<void> {
    error = null;
    const result = await guarded(() => api.ackSecurityNotices([notice.noticeId]));
    if (result.ok) {
      session.securityNotices = session.securityNotices.filter(
        (other) => other.noticeId !== notice.noticeId,
      );
    } else {
      error = result.error;
    }
  }

  function go(view: View): void {
    show(view);
  }

  // The friend list, read on arrival and again on each connection and
  // `reload`; forgotten when the window signs out.
  $effect(() => {
    void session.reloads;
    void refreshFriends();
    void refreshConversations();
    void refreshAccountAlarm();
    void refreshStoreReset();
  });
  $effect(() => () => {
    forgetFriends();
    forgetConversations();
    nav.conversation = null;
    nav.trust = null;
  });

  const unread = $derived(totalUnread());

  const received = $derived(friends.lists.received.length);

  /**
   * Whether a banner is shown: their container is drawn only then, never
   * an empty band at the top of the window.
   */
  const banners = $derived(
    session.serverOutdated ||
      session.instanceWentBack ||
      session.accountAlarm ||
      session.offline ||
      session.clockSkew ||
      session.storeResetAtMs !== null ||
      session.newDevices.length > 0 ||
      session.securityNotices.length > 0 ||
      error !== null ||
      session.showHistoryNotice,
  );
</script>

{#if session.account !== null}
  <div class="window">
    {#if banners}
      <div class="banners stack">
        {#if session.instanceWentBack}
          <Banner level="alarm" title={t("global.went_back.title")} body={t("global.went_back.body")}>
            {#snippet actions()}
              <button type="button" disabled={working} onclick={() => (erasing = true)}>
                {t("devices.erase.submit")}
              </button>
            {/snippet}
          </Banner>
        {/if}
        {#if session.accountAlarm}
          <Banner
            level="alarm"
            title={t("global.account_alarm.title")}
            body={t("global.account_alarm.body")}
          >
            {#snippet actions()}
              <button type="button" onclick={() => openSettings("account", "account-alarm-title")}>
                {t("global.account_alarm.view")}
              </button>
            {/snippet}
          </Banner>
        {/if}
        {#if session.offline && !session.instanceWentBack}
          <Banner level="warn" title={t("global.offline.title")} body={t("global.offline.body")} />
        {/if}
        {#if session.clockSkew}
          <Banner level="warn" title={t("global.clock.title")} body={t("global.clock.body")} />
        {/if}
        {#if session.storeResetAtMs !== null}
          <Banner
            level="info"
            title={t("global.store_reset.title")}
            body={t("global.store_reset.body")}
          >
            {#snippet actions()}
              <button type="button" onclick={acknowledgeReset}>{t("global.store_reset.ack")}</button>
            {/snippet}
          </Banner>
        {/if}
        {#if session.serverOutdated}
          <Banner level="warn" title={t("instance.outdated")} />
        {/if}

        {#if session.newDevices.length > 0}
          <section class="alert warn stack" role="alert" aria-labelledby="newdevice-title">
            <h2 id="newdevice-title">{t("newdevice.title")}</h2>
            <p>
              {session.newDevices.length === 1
                ? t("newdevice.body.one")
                : t("newdevice.body.many", { count: session.newDevices.length })}
            </p>
            <div class="row">
              <button class="primary" type="button" onclick={() => openSettings("devices", "devices-title")}>
                {t("newdevice.review")}
              </button>
              <button type="button" onclick={acknowledgeDevices}>{t("newdevice.ack")}</button>
            </div>
          </section>
        {/if}

        {#each session.securityNotices as notice (notice.noticeId)}
          <section class="alert warn stack" role="alert">
            <p>{noticeText(notice)}</p>
            <div>
              <button type="button" onclick={() => acknowledgeNotice(notice)}>
                {t("notice.ack")}
              </button>
            </div>
          </section>
        {/each}

        {#if error !== null}
          <p class="alert error" role="alert">{errorMessage(error)}</p>
        {/if}

        {#if session.showHistoryNotice}
          <section class="alert stack" aria-labelledby="history-title">
            <h2 id="history-title">{t("history.title")}</h2>
            <p>{t("history.body")}</p>
            <div>
              <button type="button" onclick={() => (session.showHistoryNotice = false)}>
                {t("history.dismiss")}
              </button>
            </div>
          </section>
        {/if}
      </div>
    {/if}

    <div class="columns">
      <nav class="servers" aria-label={t("nav.servers")}>
        <button
          class="server"
          type="button"
          aria-current="page"
          title={t("nav.direct_messages")}
          aria-label={t("nav.direct_messages")}
          onclick={() => go("conversations")}
        >
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <path d="M5 5h14v10H9l-4 4z" />
          </svg>
        </button>
        <hr />
      </nav>

      <aside class="panel">
        <header class="panel-head">
          <h2>{t("nav.direct_messages")}</h2>
          <p class="muted small"><bdi>{host}</bdi></p>
        </header>
        <nav class="sections" aria-label={t("nav.sections")}>
          <button
            class="entry"
            class:active={nav.view === "conversations"}
            type="button"
            aria-current={nav.view === "conversations" ? "page" : undefined}
            onclick={() => go("conversations")}
          >
            <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 5h14v10H9l-4 4z" /></svg>
            {t("nav.conversations")}
            {#if unread > 0}
              <span class="badge count" aria-hidden="true">{unread}</span>
              <span class="visually-hidden">{t("nav.unread", { count: unread })}</span>
            {/if}
          </button>
          <button
            class="entry"
            class:active={nav.view === "friends"}
            type="button"
            aria-current={nav.view === "friends" ? "page" : undefined}
            onclick={() => go("friends")}
          >
            <svg viewBox="0 0 24 24" aria-hidden="true">
              <circle cx="12" cy="8" r="4" />
              <path d="M4 20c1-4 4.5-6 8-6s7 2 8 6" />
            </svg>
            {t("nav.friends")}
            {#if received > 0}
              <span class="badge count" aria-hidden="true">{received}</span>
              <span class="visually-hidden">{t("nav.received", { count: received })}</span>
            {/if}
          </button>
        </nav>
        <div class="list"><ConversationList /></div>
        <footer class="me">
          <span class="avatar" aria-hidden="true">{initial(session.account.displayName)}</span>
          <span class="who">
            <bdi class="name">{session.account.displayName}</bdi>
            <bdi class="muted small">@{session.account.handle}</bdi>
          </span>
          <button
            class="gear"
            class:active={nav.view === "settings"}
            type="button"
            aria-label={t("nav.settings")}
            title={t("nav.settings")}
            aria-current={nav.view === "settings" ? "page" : undefined}
            onclick={() => go("settings")}
          >
            <svg viewBox="0 0 24 24" aria-hidden="true">
              <circle cx="12" cy="12" r="3" />
              <path
                d="M12 2v3M12 19v3M2 12h3M19 12h3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M4.9 19.1 7 17M17 7l2.1-2.1"
              />
            </svg>
          </button>
        </footer>
      </aside>

      <main class="view">
        {#if nav.view === "settings"}
          <Settings />
        {:else if nav.view === "friends"}
          <Friends />
        {:else if nav.conversation !== null}
          {#key nav.conversation}
            {#if nav.trust === nav.conversation}
              <Trust id={nav.conversation} />
            {:else}
              <Conversation id={nav.conversation} />
            {/if}
          {/key}
        {:else}
          <p class="muted empty">{t("conversation.none")}</p>
        {/if}
      </main>
    </div>
  </div>
{/if}

{#if erasing}
  <ConfirmDialog
    title={t("devices.erase")}
    message={t("devices.erase.confirm")}
    confirmLabel={t("devices.erase.submit")}
    onconfirm={erase}
    oncancel={() => (erasing = false)}
  />
{/if}

<style>
  .window {
    display: flex;
    flex-direction: column;
    height: 100%;
  }

  .banners {
    padding: 0.75rem 1rem;
  }

  .columns {
    display: flex;
    flex: 1;
    min-height: 0;
  }

  .servers {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 0.75rem;
    width: 4.5rem;
    padding: 0.75rem 0;
    background: var(--bg);
  }

  .servers hr {
    width: 2rem;
    margin: 0;
    border: none;
    border-top: 2px solid var(--border);
  }

  .server {
    display: grid;
    place-items: center;
    width: 3rem;
    height: 3rem;
    padding: 0;
    color: var(--on-accent);
    background: var(--accent);
    border: none;
    border-radius: 0.875rem;
  }

  svg {
    width: 1.375rem;
    height: 1.375rem;
    fill: none;
    stroke: currentColor;
    stroke-width: 1.75;
    stroke-linecap: round;
    stroke-linejoin: round;
  }

  .panel {
    display: flex;
    flex-direction: column;
    width: 18rem;
    min-width: 15rem;
    background: var(--surface);
    border-right: 1px solid var(--border);
  }

  .panel-head {
    padding: 1.25rem 1.25rem 0.5rem;
  }

  .panel-head h2 {
    margin: 0;
    font-size: 1.25rem;
  }

  .panel-head p {
    margin: 0;
  }

  .sections {
    display: flex;
    flex-direction: column;
    gap: 0.25rem;
    padding: 0.5rem 0.75rem 0.75rem;
    border-bottom: 1px solid var(--border);
  }

  .entry {
    display: flex;
    align-items: center;
    gap: 0.75rem;
    width: 100%;
    padding: 0.5rem 0.625rem;
    font-weight: 500;
    color: var(--text-2);
    text-align: left;
    background: none;
    border: none;
  }

  .entry.active {
    color: var(--accent-text);
    background: var(--accent-tint);
  }

  .entry .count {
    margin-left: auto;
  }

  .list {
    flex: 1;
    overflow-y: auto;
  }

  .me {
    display: flex;
    align-items: center;
    gap: 0.75rem;
    padding: 0.75rem 1rem;
    background: var(--raised);
    border-top: 1px solid var(--border);
  }

  .avatar {
    display: grid;
    place-items: center;
    flex: none;
    width: 2.5rem;
    height: 2.5rem;
    font-weight: 700;
    color: var(--on-accent);
    background: var(--accent);
    border-radius: 999px;
  }

  .who {
    display: flex;
    flex: 1;
    flex-direction: column;
    min-width: 0;
    line-height: 1.25;
  }

  .who bdi {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .name {
    font-weight: 600;
  }

  .gear {
    display: grid;
    place-items: center;
    padding: 0.5rem;
    color: var(--text-2);
    background: none;
    border: none;
  }

  .gear.active {
    color: var(--accent-text);
    background: var(--accent-tint);
  }

  .view {
    flex: 1;
    min-width: 0;
    overflow-y: auto;
    background: var(--bg);
  }

  .empty {
    padding: 2rem;
  }
</style>
