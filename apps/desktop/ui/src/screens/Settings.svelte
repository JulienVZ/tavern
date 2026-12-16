<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  import { api, toCommandError, type CommandError, type Theme } from "../lib/api";
  import ConfirmDialog from "../lib/ConfirmDialog.svelte";
  import { errorMessage, t } from "../lib/i18n";
  import { nav, openSettings, type SettingsTab } from "../lib/nav.svelte";
  import { erased, guarded, session, signedOut } from "../lib/session.svelte";
  import Tabs from "../lib/Tabs.svelte";
  import { appearance, chooseTheme } from "../lib/theme.svelte";
  import Admin from "./Admin.svelte";
  import Credentials from "./Credentials.svelte";
  import Devices from "./Devices.svelte";
  import Security from "./Security.svelte";

  const THEMES: Theme[] = ["light", "dark", "system"];

  /** The tabs: administration for an administrator only. */
  const tabs = $derived(
    (["account", "devices", "appearance", "admin"] as SettingsTab[])
      .filter((id) => id !== "admin" || session.account?.isAdmin === true)
      .map((id) => ({ id, label: t(`settings.tab.${id}`) })),
  );

  // A tab this account does not have (another account's administration).
  $effect(() => {
    if (!tabs.some((tab) => tab.id === nav.settingsTab)) {
      nav.settingsTab = "account";
    }
  });

  let themeError = $state<CommandError | null>(null);
  let deviceError = $state<CommandError | null>(null);
  let working = $state(false);
  /** Erasing this device awaits confirmation. */
  let erasing = $state(false);

  /** The instance's address without its scheme, as the user reads it. */
  const host = $derived(session.instanceUrl.replace(/^https?:\/\//, "").replace(/\/$/, ""));

  async function pick(theme: Theme): Promise<void> {
    themeError = null;
    try {
      await chooseTheme(theme);
    } catch (thrown: unknown) {
      themeError = toCommandError(thrown);
    }
  }

  async function logout(): Promise<void> {
    working = true;
    const result = await guarded(() => api.logout());
    working = false;
    // The local session is forgotten either way. If the instance was not
    // told, say so: the session stays valid there until it expires.
    signedOut(result.ok ? null : "ended.logout_unconfirmed");
  }

  async function erase(): Promise<void> {
    erasing = false;
    // Read now: the instance's revocation notice can sign the window out
    // before the command returns.
    const handle = session.account?.handle;
    if (handle === undefined) {
      return;
    }
    working = true;
    deviceError = null;
    const result = await guarded(() => api.eraseDevice());
    working = false;
    if (result.ok) {
      erased(handle, result.value);
    } else {
      // Nothing was erased: the device is still signed in and can retry.
      deviceError = result.error;
    }
  }
</script>

{#if session.account !== null}
  <div class="settings stack">
    <h1>{t("settings.title")}</h1>

    <Tabs label={t("settings.tabs")} prefix="settings" {tabs} bind:selected={nav.settingsTab}>
      <div class="stack">
        {#if nav.settingsTab === "account"}
          <section class="card-block" aria-labelledby="account-title">
            <h2 id="account-title">{t("settings.account")}</h2>
            <dl class="rows">
              <div class="line">
                <dt>{t("settings.handle")}</dt>
                <dd><bdi>@{session.account.handle}</bdi></dd>
              </div>
              <div class="line">
                <dt>{t("settings.instance")}</dt>
                <dd><bdi>{host}</bdi></dd>
              </div>
              <div class="line">
                <dt>{t("settings.password")}</dt>
                <dd>
                  <button type="button" onclick={() => openSettings("account", "credentials-title")}>
                    {t("settings.password.change")}
                  </button>
                </dd>
              </div>
              <div class="line">
                <dt>{t("settings.totp")}</dt>
                <dd>
                  <button
                    class="link strong"
                    type="button"
                    onclick={() => openSettings("account", "security-title")}
                  >
                    {session.account.totpEnabled ? t("settings.totp.on") : t("settings.totp.off")}
                  </button>
                </dd>
              </div>
            </dl>
          </section>
          <div class="card-block"><Security /></div>
          <div class="card-block"><Credentials /></div>
        {:else if nav.settingsTab === "devices"}
          <section class="card-block stack" aria-labelledby="device-title">
            <h2 id="device-title">{t("settings.device")}</h2>
            <div class="row">
              <button type="button" disabled={working} onclick={logout}>{t("home.logout")}</button>
              <button class="danger" type="button" disabled={working} onclick={() => (erasing = true)}>
                {t("devices.erase")}
              </button>
            </div>
            <div role="alert">
              {#if deviceError !== null}
                <p class="alert error">{errorMessage(deviceError)}</p>
              {/if}
            </div>
          </section>
          <div class="card-block"><Devices /></div>
        {:else if nav.settingsTab === "appearance"}
          <section class="card-block stack" aria-labelledby="appearance-title">
            <h2 id="appearance-title">{t("settings.appearance")}</h2>
            <fieldset>
              <legend class="muted">{t("settings.theme")}</legend>
              <div class="themes">
                {#each THEMES as theme (theme)}
                  <label class="theme" class:chosen={appearance.theme === theme}>
                    <span class="preview {theme}" aria-hidden="true">
                      <span class="side"></span>
                      <span class="pane">
                        <span class="bubble"></span>
                        <span class="sent"></span>
                      </span>
                    </span>
                    <span class="choice">
                      <input
                        type="radio"
                        name="theme"
                        value={theme}
                        checked={appearance.theme === theme}
                        onchange={() => pick(theme)}
                      />
                      {t(`settings.theme.${theme}`)}
                    </span>
                  </label>
                {/each}
              </div>
            </fieldset>
            <p class="muted small">{t("settings.theme.hint")}</p>
            <div role="alert">
              {#if themeError !== null}
                <p class="alert error">{errorMessage(themeError)}</p>
              {/if}
            </div>
          </section>
        {:else if session.account.isAdmin}
          <div class="card-block"><Admin /></div>
        {/if}
      </div>
    </Tabs>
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
  .settings {
    width: min(100%, 48rem);
    padding: 2rem 2rem 3rem;
  }

  .card-block {
    padding: 1.5rem;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 0.75rem;
  }

  fieldset {
    margin: 0;
    padding: 0;
    border: none;
  }

  legend {
    margin-bottom: 0.5rem;
  }

  .themes {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 0.75rem;
  }

  .theme {
    margin: 0;
    padding: 0.75rem;
    font-weight: 600;
    background: var(--raised);
    border: 1px solid var(--border);
    border-radius: 0.625rem;
    cursor: pointer;
  }

  .theme.chosen {
    border: 2px solid var(--accent);
    padding: calc(0.75rem - 1px);
  }

  .choice {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    margin-top: 0.5rem;
  }

  input[type="radio"] {
    accent-color: var(--accent);
    width: 1.125rem;
    height: 1.125rem;
    margin: 0;
  }

  /* The previews are drawn, not themed: they show each theme as it is. */
  .preview {
    display: flex;
    height: 4.5rem;
    overflow: hidden;
    border: 1px solid #e5e7eb;
    border-radius: 0.375rem;
  }

  .side {
    width: 28%;
  }

  .pane {
    position: relative;
    flex: 1;
  }

  .bubble,
  .sent {
    position: absolute;
    height: 0.625rem;
    border-radius: 999px;
  }

  .bubble {
    top: 0.75rem;
    left: 0.75rem;
    width: 40%;
  }

  .sent {
    right: 0.75rem;
    bottom: 0.75rem;
    width: 35%;
    background: #2563eb;
  }

  .preview.light .side,
  .preview.system .side {
    background: #ffffff;
  }

  .preview.light .pane {
    background: #f3f4f6;
  }

  .preview.light .bubble {
    background: #ffffff;
  }

  .preview.dark {
    border-color: #262b36;
  }

  .preview.dark .side {
    background: #171a21;
  }

  .preview.dark .pane {
    background: #0f1115;
  }

  .preview.dark .bubble {
    background: #1e222b;
  }

  .preview.system .pane {
    background: linear-gradient(to right, #f3f4f6 50%, #0f1115 50%);
  }

  .preview.system .bubble {
    background: #ffffff;
  }

  .rows {
    margin: 0;
  }

  .line {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 1rem;
    min-height: 3.5rem;
    border-top: 1px solid var(--border);
  }

  .line:first-child {
    border-top: none;
  }

  dt {
    color: var(--text-2);
  }

  dd {
    margin: 0;
    font-weight: 600;
  }

  .strong {
    font-weight: 600;
    text-decoration: none;
  }
</style>
