<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!--
  The account's alarm in the settings (task 12, plan §2.4): when the
  instance served another key for this account, and the lifting, which
  reads the key again and is refused while the instance still serves
  another. Read again after the lifting, never taken from its `Ok`.
-->
<script lang="ts">
  import { api, type AlarmItem, type CommandError } from "../lib/api";
  import { refreshAccountAlarm } from "../lib/device.svelte";
  import { errorMessage, formatDateTime, t } from "../lib/i18n";
  import { guarded, session } from "../lib/session.svelte";

  let open = $state<AlarmItem | null>(null);
  let error = $state<CommandError | null>(null);
  let done = $state<string | null>(null);
  let working = $state(false);

  async function read(): Promise<void> {
    const result = await guarded(() => api.accountAlarms());
    if (result.ok) {
      // The latest open one: the list is oldest first.
      const opened = result.value.filter((alarm) => !alarm.lifted);
      open = opened[opened.length - 1] ?? null;
    } else {
      error = result.error;
    }
  }

  $effect(() => {
    void session.accountAlarm;
    void session.reloads;
    void read();
  });

  async function lift(): Promise<void> {
    working = true;
    error = null;
    done = null;
    const result = await guarded(() => api.liftAccountAlarm());
    await refreshAccountAlarm();
    await read();
    if (!result.ok) {
      error = result.error;
    } else if (open === null) {
      done = t("account_alarm.lifted");
    }
    working = false;
  }
</script>

<div role="status">
  {#if done !== null}
    <p class="alert">{done}</p>
  {/if}
</div>
{#if open !== null}
  <section class="alarm stack" aria-labelledby="account-alarm-title">
    <h2 id="account-alarm-title">{t("account_alarm.title")}</h2>
    <p>{t("account_alarm.body", { date: formatDateTime(open.atMs) })}</p>
    <div role="alert">
      {#if error !== null}
        <p class="alert error">{errorMessage(error)}</p>
      {/if}
    </div>
    <div>
      <button type="button" disabled={working} onclick={lift}>{t("account_alarm.lift")}</button>
    </div>
  </section>
{/if}

<style>
  .alarm {
    padding: 1.25rem 1.5rem;
    color: var(--alarm-text);
    background: var(--alarm-tint);
    border: 1px solid var(--alarm-border);
    border-radius: 0.75rem;
  }

  h2 {
    margin: 0;
    font-size: 1.0625rem;
  }

  p {
    margin: 0;
  }

  button {
    color: var(--on-accent);
    background: var(--alarm-button);
    border-color: var(--alarm-button);
  }
</style>
