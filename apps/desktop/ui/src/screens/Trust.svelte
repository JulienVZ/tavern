<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!--
  The trust screen of a DM (task 12, plan §2.4): the conversation's alarm
  and what to do about it, the safety number and its QR code, the other
  user's devices pinned on this device, and the history of trust kept here.
  Everything is read again after each action and each event, never taken
  from an action's `Ok`.
-->
<script lang="ts">
  import {
    api,
    type AlarmItem,
    type CommandError,
    type ConversationInfo,
    type PinnedDevice,
    type QrMatrix,
    type TrustEvent,
    type UserTrust,
  } from "../lib/api";
  import ConfirmDialog from "../lib/ConfirmDialog.svelte";
  import { peerLabel, peerName } from "../lib/conversation";
  import { conversations } from "../lib/conversations.svelte";
  import { errorMessage, formatDate, formatDateTime, t } from "../lib/i18n";
  import { closeTrust } from "../lib/nav.svelte";
  import QrCode from "../lib/QrCode.svelte";
  import { guarded, session } from "../lib/session.svelte";

  interface Props {
    id: string;
  }

  let { id }: Props = $props();

  let info = $state<ConversationInfo | null>(null);
  let trust = $state<UserTrust | null>(null);
  let qr = $state<QrMatrix | null>(null);
  let devices = $state<PinnedDevice[]>([]);
  let history = $state<TrustEvent[]>([]);
  let alarms = $state<AlarmItem[]>([]);
  let error = $state<CommandError | null>(null);
  let actionError = $state<CommandError | null>(null);
  let done = $state<string | null>(null);
  let working = $state(false);
  let verifying = $state(false);

  const name = $derived(info === null ? t("conversation.unknown") : peerName(info));
  /** Wherever trust is spoken of: the name with the handle, never cut. */
  const label = $derived(info === null ? t("conversation.unknown") : peerLabel(info));
  const open = $derived(alarms.filter((alarm) => !alarm.lifted));
  /** The alarm the card is about: a changed key first, then the oldest. */
  const alarm = $derived(
    open.find((one) => one.kind === "identity_changed") ??
      open.find((one) => one.kind === "device_changed") ??
      open[0] ??
      null,
  );
  /** The safety number in its 12 groups of 5 digits. */
  const groups = $derived(trust === null ? [] : (trust.safetyNumber.match(/\d{5}/g) ?? []));
  const verifiedAt = $derived(history.find((event) => event.kind === "verified")?.atMs ?? null);

  let reading = false;
  let again = false;

  /** Reads everything again; one reading at a time, one more if asked meanwhile. */
  async function read(): Promise<void> {
    if (reading) {
      again = true;
      return;
    }
    reading = true;
    do {
      again = false;
      const shown = await guarded(() => api.conversation(id));
      if (!shown.ok) {
        error = shown.error;
        continue;
      }
      info = shown.value;
      const peer = info?.peerId ?? null;
      const [kept, user, matrix, pinned, events] = await Promise.all([
        guarded(() => api.conversationAlarms(id)),
        peer === null ? null : guarded(() => api.userTrust(peer)),
        peer === null ? null : guarded(() => api.trustQr(peer)),
        peer === null ? null : guarded(() => api.userDevices(peer)),
        peer === null ? null : guarded(() => api.trustHistory(peer)),
      ]);
      error = null;
      for (const result of [kept, user, matrix, pinned, events]) {
        if (result !== null && !result.ok) {
          error = result.error;
        }
      }
      alarms = kept.ok ? kept.value : [];
      trust = user?.ok === true ? user.value : null;
      qr = matrix?.ok === true ? matrix.value : null;
      devices = pinned?.ok === true ? pinned.value : [];
      history = events?.ok === true ? events.value : [];
    } while (again);
    reading = false;
  }

  // Read on arrival, on each event of the conversation, each connection,
  // and when the account's alarm changes.
  $effect(() => {
    void conversations.changes[id];
    void session.reloads;
    void session.accountAlarm;
    void read();
  });

  async function act(action: () => Promise<unknown>, message: string): Promise<void> {
    working = true;
    done = null;
    actionError = null;
    const result = await guarded(action);
    if (result.ok) {
      done = message;
    } else {
      actionError = result.error;
    }
    await read();
    working = false;
  }

  function keep(): void {
    const one = alarm;
    const peer = info?.peerId ?? null;
    if (one === null || peer === null) {
      return;
    }
    if (one.kind !== "identity_changed" && one.kind !== "device_changed") {
      return;
    }
    const kind = one.kind;
    void act(() => api.keepPinnedKey(id, peer, kind), t("trust.alarm.kept"));
  }

  function lift(): void {
    void act(() => api.liftAlarm(id), t("trust.alarm.lifted"));
  }

  function verify(): void {
    verifying = false;
    const peer = info?.peerId ?? null;
    if (peer !== null) {
      void act(() => api.markVerified(peer), t("trust.verified"));
    }
  }

  /** The first 8 hexadecimal digits of a device's identifier. */
  function short(deviceId: string): string {
    return deviceId.replaceAll("-", "").slice(0, 8);
  }

  function otherAlarmText(one: AlarmItem): string {
    const date = formatDateTime(one.atMs);
    switch (one.kind) {
      case "leaf":
      case "policy":
      case "unknown_proposal":
      case "invalid_commit":
        return t(`trust.alarm.${one.kind}`, { date });
      default:
        return t("trust.alarm.invalid_commit", { date });
    }
  }

  function historyText(event: TrustEvent): string {
    const device = event.deviceId === null ? "" : short(event.deviceId);
    return t(`trust.history.${event.kind}`, { name: label, id: device });
  }
</script>

<div class="trust">
  <header class="head">
    <button
      id="trust-back-{id}"
      class="link back"
      type="button"
      title={t("trust.back", { name })}
      onclick={() => closeTrust(id)}
    >
      <span aria-hidden="true">‹</span>
      {t("trust.back", { name })}
    </button>
    <h1>{t("trust.title", { name: label })}</h1>
  </header>

  <div class="body stack">
    <div role="alert">
      {#if error !== null}
        <p class="alert error">{errorMessage(error)}</p>
      {/if}
      {#if actionError !== null}
        <p class="alert error">{errorMessage(actionError)}</p>
      {/if}
    </div>
    <div role="status">
      {#if done !== null}
        <p class="alert">{done}</p>
      {/if}
    </div>

    {#if alarm !== null}
      <section class="alarm stack" aria-labelledby="trust-alarm-title">
        {#if alarm.kind === "identity_changed" || alarm.kind === "device_changed"}
          <h2 id="trust-alarm-title">
            <span aria-hidden="true">⚠</span>
            {alarm.kind === "identity_changed"
              ? t("trust.alarm.identity.title", { name: label })
              : t("trust.alarm.device.title", { name: label })}
          </h2>
          <p>
            {alarm.kind === "identity_changed"
              ? t("trust.alarm.identity.body", { date: formatDateTime(alarm.atMs) })
              : t("trust.alarm.device.body", { date: formatDateTime(alarm.atMs) })}
          </p>
          <p>{t("trust.alarm.keep_help", { name: label })}</p>
          <div class="row">
            <button class="danger" type="button" disabled={working} onclick={keep}>
              {t("trust.alarm.keep")}
            </button>
            <span>{t("trust.alarm.tell_admin")}</span>
          </div>
        {:else}
          <h2 id="trust-alarm-title">
            <span aria-hidden="true">⚠</span>
            {t("trust.alarm.other.title")}
          </h2>
          <p>{otherAlarmText(alarm)}</p>
          <p>{t("trust.alarm.other.help")}</p>
          <div>
            <button class="danger" type="button" disabled={working} onclick={lift}>
              {t("trust.alarm.lift")}
            </button>
          </div>
        {/if}
      </section>
    {:else if info !== null && info.recreatePinned}
      <section class="pending" role="status">
        <p>
          {info.creationFailed ? t("trust.alarm.waiting") : t("trust.alarm.recreating")}
        </p>
      </section>
    {/if}

    {#if trust !== null}
      <section class="card-block number-card" aria-labelledby="trust-number-title">
        <div class="number-text stack">
          <h2 id="trust-number-title">{t("trust.number.title")}</h2>
          <p class="muted">{t("trust.number.help", { name: label })}</p>
          <ul class="number" aria-label={t("trust.number.label", { name: label })}>
            {#each groups as group, index (index)}
              <li>{group}</li>
            {/each}
          </ul>
          {#if session.accountAlarm}
            <p class="alert warn">{t("trust.note.account_alarm")}</p>
          {:else if trust.level === "key_changed"}
            <p class="muted small">{t("trust.note.key_changed")}</p>
          {:else if trust.level === "verified"}
            <p class="muted small">
              {verifiedAt === null
                ? t("trust.note.verified_undated")
                : t("trust.note.verified", { date: formatDate(verifiedAt) })}
            </p>
          {:else if trust.level === "repinned"}
            <p class="muted small">{t("trust.note.repinned")}</p>
          {/if}
          {#if !session.accountAlarm && (trust.level === "unverified" || trust.level === "repinned")}
            <div>
              <button
                class="primary"
                type="button"
                disabled={working}
                onclick={() => (verifying = true)}
              >
                {t("trust.verify")}
              </button>
            </div>
          {/if}
        </div>
        {#if qr !== null}
          <figure class="qr">
            <QrCode matrix={qr} label={t("trust.qr.label", { name: label })} />
            <figcaption class="muted small">{t("trust.qr.caption")}</figcaption>
          </figure>
        {/if}
      </section>
    {/if}

    {#if info !== null && info.peerId !== null}
      <section class="card-block stack" aria-labelledby="trust-devices-title">
        <h2 id="trust-devices-title">{t("trust.devices.title", { name: label })}</h2>
        {#if devices.length === 0}
          <p class="muted">{t("trust.devices.none", { name: label })}</p>
        {:else}
          <ul class="devices" aria-labelledby="trust-devices-title">
            {#each devices as device (device.deviceId)}
              <li>
                <span>{t("trust.devices.device", { id: short(device.deviceId) })}</span>
                <span class="muted">
                  {t("trust.devices.pinned", { date: formatDate(device.pinnedAtMs) })}{#each device.changesSeenAtMs as at (at)}{` · ${t(
                      "trust.devices.changed",
                      { date: formatDate(at) },
                    )}`}{/each}
                </span>
              </li>
            {/each}
          </ul>
        {/if}
      </section>

      <section class="card-block stack" aria-labelledby="trust-history-title">
        <h2 id="trust-history-title">{t("trust.history.title")}</h2>
        <p class="muted">{t("trust.history.help")}</p>
        <ol class="history" aria-labelledby="trust-history-title">
          {#each history as event, index (index)}
            <li>
              <span>{historyText(event)}</span>
              <span class="muted small">{formatDateTime(event.atMs)}</span>
            </li>
          {/each}
        </ol>
      </section>
    {/if}
  </div>
</div>

{#if verifying}
  <ConfirmDialog
    title={t("trust.verify.title", { name: label })}
    message={t("trust.verify.confirm", { name: label })}
    confirmLabel={t("trust.verify")}
    onconfirm={verify}
    oncancel={() => (verifying = false)}
  />
{/if}

<style>
  .trust {
    display: flex;
    flex-direction: column;
    height: 100%;
    min-height: 0;
  }

  .head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 1.5rem;
    padding: 0.875rem 1.5rem;
    background: var(--surface);
    border-bottom: 1px solid var(--border);
  }

  /* The way back may end with an ellipsis, in full on hover. */
  .back {
    max-width: 100%;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  /* The title names the user with their handle: never cut, it wraps. */
  .head h1 {
    min-width: 0;
    max-width: 100%;
    margin: 0;
    font-size: 1.125rem;
    overflow-wrap: anywhere;
  }

  .back {
    font-weight: 600;
  }

  .body {
    overflow-wrap: anywhere;
    flex: 1;
    overflow-y: auto;
    padding: 1.5rem;
  }

  h2 {
    margin: 0;
    font-size: 1.0625rem;
  }

  p {
    margin: 0;
  }

  .alarm {
    padding: 1.25rem 1.5rem;
    color: var(--alarm-text);
    background: var(--alarm-tint);
    border: 1px solid var(--alarm-border);
    border-radius: 0.75rem;
  }

  .danger {
    color: var(--on-accent);
    background: var(--alarm-button);
    border-color: var(--alarm-button);
  }

  .pending {
    padding: 1rem 1.5rem;
    color: var(--info-text);
    background: var(--info-tint);
    border: 1px solid var(--info-border);
    border-radius: 0.75rem;
  }

  .card-block {
    padding: 1.5rem;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 0.75rem;
  }

  .number-card {
    display: flex;
    flex-wrap: wrap;
    gap: 1.5rem;
    align-items: flex-start;
  }

  .number-text {
    flex: 1;
    min-width: 18rem;
    overflow-wrap: anywhere;
  }

  .number {
    display: grid;
    /* Four groups a line, fewer when narrow: never cut. */
    grid-template-columns: repeat(auto-fit, minmax(4.5rem, max-content));
    gap: 0.5rem 1.5rem;
    max-width: 25.5rem;
    margin: 0;
    padding: 1rem 1.5rem;
    font-family: ui-monospace, "SF Mono", Menlo, Consolas, "Liberation Mono", monospace;
    font-size: 1.25rem;
    letter-spacing: 0.08em;
    list-style: none;
    background: var(--raised);
    border-radius: 0.5rem;
  }

  .qr {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 0.5rem;
    width: 13rem;
    margin: 0;
    text-align: center;
  }

  .devices,
  .history {
    margin: 0;
    padding: 0;
    list-style: none;
  }

  .devices li {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    gap: 0.5rem;
    padding: 0.375rem 0;
  }

  .history li {
    display: flex;
    flex-direction: column;
    margin-top: 0.625rem;
    padding-left: 0.75rem;
    border-left: 2px solid var(--border);
  }
</style>
