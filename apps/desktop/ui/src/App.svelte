<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script lang="ts">
  import { onMount } from "svelte";

  import {
    onAccountChanged,
    onClockSkew,
    onConversationChanged,
    onFriendsChanged,
    onGatewayEvent,
  } from "./lib/api";
  import { conversationChanged } from "./lib/conversations.svelte";
  import { refreshAccountAlarm } from "./lib/device.svelte";
  import { refreshFriends } from "./lib/friends.svelte";
  import { errorMessage } from "./lib/i18n";
  import { handleGatewayEvent, session, startUp } from "./lib/session.svelte";
  import { loadAppearance } from "./lib/theme.svelte";
  import Auth from "./screens/Auth.svelte";
  import Home from "./screens/Home.svelte";
  import Instance from "./screens/Instance.svelte";
  import Recovery from "./screens/Recovery.svelte";
  import Totp from "./screens/Totp.svelte";

  onMount(() => {
    // The profile's theme, before any sign-in.
    void loadAppearance();
    void startUp();
    const subscription = onGatewayEvent(handleGatewayEvent);
    // The instance says the friend list changed: read it again, signed in.
    const friendships = onFriendsChanged(() => {
      if (session.account !== null) {
        void refreshFriends();
      }
    });
    // A conversation changed: its view and the list read it again.
    const changes = onConversationChanged((id) => {
      if (session.account !== null) {
        conversationChanged(id);
      }
    });
    // The account's alarm changed: read it again.
    const account = onAccountChanged(() => {
      if (session.account !== null) {
        void refreshAccountAlarm();
      }
    });
    // Until the next connection, which clears it.
    const skew = onClockSkew(() => {
      if (session.account !== null) {
        session.clockSkew = true;
      }
    });
    return () => {
      void subscription.then((unlisten) => unlisten());
      void account.then((unlisten) => unlisten());
      void skew.then((unlisten) => unlisten());
      void friendships.then((unlisten) => unlisten());
      void changes.then((unlisten) => unlisten());
    };
  });
</script>

{#if session.screen === "starting"}
  <main aria-busy="true"></main>
{:else if session.screen === "locked"}
  <main>
    <p role="alert">{errorMessage(session.startupError ?? { code: "internal" })}</p>
  </main>
{:else if session.screen === "instance"}
  <Instance />
{:else if session.screen === "auth"}
  <Auth />
{:else if session.screen === "recovery"}
  <Recovery />
{:else if session.screen === "totp"}
  <Totp />
{:else}
  <Home />
{/if}
