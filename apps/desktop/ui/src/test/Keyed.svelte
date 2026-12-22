<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- A DM as the window shows it: another one replaces it (`Home.svelte`). -->
<script lang="ts">
  import Conversation from "../screens/Conversation.svelte";

  let { id }: { id: string } = $props();
</script>

{#key id}
  <Conversation {id} />
{/key}
