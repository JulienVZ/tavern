// SPDX-License-Identifier: AGPL-3.0-or-later

// Minimal message catalogue. English is the reference; every other locale
// must define exactly the same keys (checked by the type and by a test).
// `{name}` placeholders are replaced by `t(key, { name: value })`.

const en = {
  "app.name": "Tavern",
  "common.cancel": "Cancel",
  "common.continue": "Continue",
  "common.close": "Close",
  "common.loading": "Loading…",
  "common.copy": "Copy",
  "common.copied": "Copied",
  "common.yes": "Yes",
  "common.no": "No",

  "nav.servers": "Servers",
  "nav.direct_messages": "Direct messages",
  "nav.sections": "Sections",
  "nav.conversations": "Conversations",
  "nav.friends": "Friends",
  "nav.settings": "Settings",
  "nav.unread": ", unread: {count}",
  "nav.received": ", requests received: {count}",

  "time.today": "Today",
  "time.yesterday": "Yesterday",

  "list.title": "Conversations",
  "list.empty": "No conversation yet. Open one from your friends.",
  "list.you": "You: {text}",
  "list.unreadable": "Unreadable message",
  "list.gap": "Messages missed",
  "list.generation": "Conversation recreated",
  "list.unread": ", unread: {count}",

  "conversation.none": "Choose a conversation, or open one from your friends.",
  "conversation.unknown": "Conversation",
  "conversation.peer_label": "{name} (@{handle})",
  "conversation.devices.one": "1 device",
  "conversation.devices.many": "{count} devices",
  "conversation.continuation": "Continues the previous conversation.",
  "conversation.continuation.open": "Open the previous conversation",
  "conversation.messages": "Messages with {name}",
  "conversation.older": "Earlier messages",
  "conversation.newer": "Later messages",
  "conversation.new_messages": "New messages",
  "conversation.start": "The beginning of this conversation on this device.",
  "conversation.history_unavailable":
    "Messages from before this device was added are not available here.",
  "conversation.sent": "{time} · sent",
  "conversation.sending": "sending…",
  "conversation.offline": "waiting for the connection",
  "conversation.waiting": "waiting (conversation blocked)",
  "conversation.not_sent": "Not sent",
  "conversation.expired":
    "Never sent: older than the time the instance keeps messages.",
  "conversation.failure.refused_permanently": "The instance refused this message.",
  "conversation.failure.failed_transient": "Three attempts to send it failed.",
  "conversation.retry": "Retry",
  "conversation.delete": "Delete",
  "conversation.copy": "Copy the text",
  "conversation.copied": "Text copied.",
  "conversation.deleted": "Message deleted from this device.",
  "conversation.delete.title": "Delete this message?",
  "conversation.delete.confirm":
    "It is deleted from this device. It may have been received all the same: an attempt can reach the instance without its answer coming back.",
  "conversation.unreadable": "Unreadable message: this device could not decrypt it.",
  "conversation.gap.title": "Messages missed.",
  "conversation.gap.body": "This device could not read part of the conversation here.",
  "conversation.generation.title": "Conversation recreated",
  "conversation.generation.title_cause": "Conversation recreated · {cause}",
  "conversation.generation.cause.restore": "instance restored",
  "conversation.generation.cause.dead_group": "no member could move it forward",
  "conversation.generation.cause.user_request": "at your request",
  "conversation.generation.restore":
    "Backup of {date}. Messages sent after that date may be missing.",
  "conversation.generation.restore_undated":
    "Undated backup. Recent messages may be missing.",
  "conversation.generation.dead_group":
    "No device could move the encrypted group forward any more: it was recreated. Messages sent just before may be missing.",
  "conversation.generation.user_request":
    "Recreated at your request after too many desynchronisations. Messages sent just before may be missing.",
  "composer.label": "Message to {name}",
  "composer.placeholder": "Write to {name}…",
  "composer.send": "Send",
  "composer.bytes": "{used} / {max} bytes",
  "composer.blocked": "Nothing can be sent in this conversation.",
  "composer.waiting": "Your messages will go once the conversation is ready.",

  "banner.alarm_identity.title": "Security alarm",
  "banner.alarm_identity.body": "{name}'s key changed. Nothing is sent or read until you decide.",
  "banner.alarm_device.title": "Security alarm",
  "banner.alarm_device.body":
    "A device of {name} changed its key. Nothing is sent or read until you decide.",
  "banner.alarm_other.title": "Security alarm",
  "banner.alarm_other.body":
    "The instance let an invalid operation through. Nothing is sent or read until the alarm is lifted.",
  "banner.broken.title": "Broken conversation",
  "banner.broken.body": "Too many desynchronisations. Try to repair it.",
  "banner.broken_retry_failed.title": "Broken conversation",
  "banner.broken_retry_failed.body":
    "The new attempt failed. What remains is to recreate it; messages may be missing for the others.",
  "banner.broken_retry_failed_read_only.title": "Broken conversation",
  "banner.broken_retry_failed_read_only.body":
    "The new attempt failed. The conversation cannot be recreated while it is read-only.",
  "banner.instance_too_old.title": "Instance too old",
  "banner.instance_too_old.body": "Read only until the administrator updates the instance.",
  "banner.continued.title": "Conversation continued",
  "banner.continued.body": "After the instance was restored, this conversation continues elsewhere.",
  "banner.read_only.title": "Read only",
  "banner.read_only.body": "You are no longer friends: you can read, not write.",
  "banner.client_outdated.title": "Client to update",
  "banner.client_outdated.body":
    "A device of this conversation uses a later version of Tavern. Without an update, messages will be lost from {date}.",
  "banner.client_outdated.body_undated":
    "A device of this conversation uses a later version of Tavern.",
  "banner.keys_unavailable.title": "Key unavailable",
  "banner.keys_unavailable.body":
    "This device has no trusted key for {name} yet. The conversation waits.",
  "banner.waiting_instance_identity.title": "Waiting for the instance",
  "banner.waiting_instance_identity.body":
    "You kept {name}'s pinned key. The instance still serves another key: the recreation waits until it serves the right one again.",
  "banner.waiting_instance_device.title": "Waiting for the instance",
  "banner.waiting_instance_device.body":
    "You kept the pinned key of a device of {name}. The instance still serves another key for that device: the recreation waits.",
  "banner.waiting_instance.title": "Waiting for the instance",
  "banner.waiting_instance.body":
    "You kept the pinned key of {name} or of one of their devices. The instance still serves another key: the recreation waits until it serves the right one again.",
  "banner.recreating_pinned.title": "Preparing…",
  "banner.recreating_pinned.body": "Recreating with the pinned keys.",
  "banner.creation_failed.title": "Could not create",
  "banner.creation_failed.body": "The conversation with {name} could not be created.",
  "banner.being_removed.title": "Preparing…",
  "banner.being_removed.body":
    "Leaving the group: reading the last messages, then joining again.",
  "banner.unjoinable.title": "Cannot join",
  "banner.unjoinable.body":
    "This device cannot join the conversation for now; it waits for another device to recreate it.",
  "banner.outside.title": "Preparing…",
  "banner.outside.body": "Outside the group: joining again.",
  "banner.needs_recreation.title": "Preparing…",
  "banner.needs_recreation.body": "Recreating the encrypted group.",
  "banner.preparing.title": "Preparing…",
  "banner.preparing.body": "Connecting to the encrypted group.",
  "banner.no_device.title": "{name} has no device in this conversation yet",
  "banner.no_device.body":
    "Their devices will join it at their next connection. Messages sent before will not reach them.",
  "banner.stalled": "Operations keep failing on this device.",
  "banner.done.retry": "Trying again.",
  "banner.done.recreate": "Recreating the conversation.",
  "banner.action.view_trust": "View",
  "banner.action.retry_resync": "Retry",
  "banner.action.recreate": "Recreate",
  "banner.action.open_continuation": "Open the continuation",
  "banner.action.retry_creation": "Retry",
  "banner.recreate.title": "Recreate the conversation?",
  "banner.recreate.confirm":
    "A new encrypted group is created. Messages sent just before may be missing for the others.",
  "pill.alarm": "Security alarm",
  "pill.broken": "Broken conversation",
  "pill.instance_too_old": "Instance too old",
  "pill.read_only": "Read only",
  "pill.client_outdated": "Client to update",
  "pill.keys_unavailable": "Key unavailable",
  "pill.waiting_instance": "Waiting for the instance",
  "pill.preparing": "Preparing…",
  "pill.creation_failed": "Could not create",
  "pill.unjoinable": "Cannot join",

  "global.went_back.title": "The instance went back to an earlier backup",
  "global.went_back.body":
    "Nothing is sent or received any more. Tell the instance's administrator. The only way out: erase this device, then sign in again.",
  "global.account_alarm.title": "Account alarm",
  "global.account_alarm.body":
    "The instance serves another key for your own account. Tell the administrator, and mark no safety number as verified while the alarm is open.",
  "global.offline.title": "Connection lost",
  "global.offline.body": "Reconnecting… Your messages will go as soon as the connection is back.",
  "global.clock.title": "This computer's clock is off",
  "global.clock.body": "Set the time right: the instance refuses some operations while it is wrong.",
  "global.store_reset.title": "Local data reset",
  "global.store_reset.body":
    "Your friends' keys were pinned again. Compare the safety numbers again.",
  "global.store_reset.ack": "Understood",

  "trust.back": "Conversation with {name}",
  "trust.title": "Security · {name}",
  "trust.open": "Security",
  "trust.level.verified": "Verified on this device",
  "trust.level.unverified": "Not verified",
  "trust.level.key_changed": "Key change seen",
  "trust.level.repinned": "To verify again",
  "trust.alarm.identity.title": "The instance served another key for {name}",
  "trust.alarm.identity.body":
    "Change seen on {date}. The same person never changes key: it may be an error of the instance, or an attempt at interception. Nothing is sent or read in this conversation until you decide.",
  "trust.alarm.device.title": "A device of {name} changed its key",
  "trust.alarm.device.body":
    "Change seen on {date}. A device never changes key: it may be an error of the instance, or an attempt at interception. Nothing is sent or read in this conversation until you decide.",
  "trust.alarm.keep_help":
    "Keep the pinned key recreates this conversation with the key you know. If you have other conversations with {name}, do it in each of them.",
  "trust.alarm.keep": "Keep the pinned key",
  "trust.alarm.tell_admin": "And tell the instance's administrator.",
  "trust.alarm.recreating": "Recreating with the pinned keys.",
  "trust.alarm.waiting":
    "Waiting: the instance still serves the other key. The recreation resumes once it serves the one you know again.",
  "trust.alarm.other.title": "Security alarm",
  "trust.alarm.leaf":
    "Seen on {date}. A member of the group showed a key or a certificate that does not match its device.",
  "trust.alarm.policy":
    "Seen on {date}. The instance let through an operation the rules of this conversation forbid.",
  "trust.alarm.unknown_proposal":
    "Seen on {date}. The instance let through a change of the group this client does not accept.",
  "trust.alarm.invalid_commit": "Seen on {date}. The instance let through an invalid change of the group.",
  "trust.alarm.other.help":
    "Nothing is sent or read in this conversation until the alarm is lifted. Lift it once you have told the instance's administrator.",
  "trust.alarm.lift": "Lift the alarm",
  "trust.alarm.lifted": "Alarm lifted.",
  "trust.alarm.kept": "Pinned key kept: the conversation is recreated with it.",
  "trust.number.title": "Safety number",
  "trust.number.help":
    "Compare it with {name}, in person or by another way than Tavern. It is the same on all your devices.",
  "trust.number.label": "Safety number with {name}, in 12 groups of 5 digits",
  "trust.qr.label": "QR code of the safety number with {name}",
  "trust.qr.caption": "To scan from a phone (soon). On a computer, compare the digits.",
  "trust.note.key_changed":
    "Computed with the pinned key. The “verified” mark is suspended until the change is resolved.",
  "trust.note.verified": "Verified on this device on {date}.",
  "trust.note.verified_undated": "Verified on this device.",
  "trust.note.repinned": "Key pinned again after this device was reset: compare again.",
  "trust.note.account_alarm":
    "The account's alarm is open: this number is computed with your own pinned key, and the instance serves another. Mark nothing as verified before the alarm is lifted.",
  "trust.verify": "Mark as verified",
  "trust.verify.title": "Mark {name} as verified?",
  "trust.verify.confirm":
    "Only if the 60 digits match those {name} sees, compared in person or by another way than Tavern. The mark applies to this device.",
  "trust.verified": "Marked as verified on this device.",
  "trust.devices.title": "Devices of {name}",
  "trust.devices.device": "Device {id}",
  "trust.devices.pinned": "pinned on {date}",
  "trust.devices.changed": "key changed on {date}",
  "trust.devices.none": "No device of {name} pinned on this device yet.",
  "trust.history.title": "Security history",
  "trust.history.help":
    "Kept on this device, never erased. Only the latest verification is kept.",
  "trust.history.identity_pinned": "{name}'s key pinned",
  "trust.history.verified": "Number verified on this device",
  "trust.history.identity_change_seen": "Another key served by the instance (not accepted)",
  "trust.history.identity_change_kept": "Pinned key kept against the other key",
  "trust.history.device_pinned": "Device {id} pinned",
  "trust.history.device_change_seen": "Another key served for device {id} (not accepted)",
  "trust.history.device_change_kept": "Pinned key of device {id} kept",
  "error.trust_refused.keep_the_pinned_key":
    "A changed key is open in this conversation: keep the pinned key first.",
  "error.trust_refused.no_such_alarm": "This alarm is no longer open.",
  "error.trust_refused.key_served_differently":
    "The instance still serves another key: the alarm stays open.",
  "error.trust_refused.no_key_pinned": "This device has no key pinned for this user yet.",
  "error.trust_refused.instance_unreachable":
    "The instance cannot be reached: its key cannot be read again. Try again once connected.",
  "account_alarm.title": "Account alarm",
  "account_alarm.body":
    "On {date}, the instance served another key for your own account than the one this device pinned. Tell the administrator. While the alarm is open, mark no safety number as verified.",
  "account_alarm.lift": "Read the key again and lift",
  "account_alarm.lifted": "The instance serves the pinned key again: alarm lifted.",
  "global.account_alarm.view": "View",

  "friends.title": "Friends",
  "friends.add.title": "Add a friend",
  "friends.add.placeholder": "handle",
  "friends.add.submit": "Send the request",
  "friends.add.hint": "You need their exact handle on this instance.",
  "friends.add.sent": "Request sent to @{handle}.",
  "friends.add.friends": "@{handle} had sent you a request too: you are now friends.",
  "friends.add.self": "This is your own handle.",
  "friends.add.error.not_found": "No account has this handle on this instance.",
  "friends.add.error.already_exists": "You are already friends.",
  "friends.tabs": "Friend lists",
  "friends.tab.friends": "Friends",
  "friends.tab.received": "Requests received",
  "friends.tab.sent": "Requests sent",
  "friends.tab.blocked": "Blocked",
  "friends.since.friends": "friends since {date}",
  "friends.since.received": "received on {date}",
  "friends.since.sent": "sent on {date}",
  "friends.since.blocked": "blocked on {date}",
  "friends.empty.friends": "No friends yet: send a request above.",
  "friends.empty.received": "No request received.",
  "friends.empty.sent": "No request waiting for an answer.",
  "friends.empty.blocked": "You block no one.",
  "friends.accept": "Accept",
  "friends.decline": "Decline",
  "friends.cancel": "Cancel",
  "friends.block": "Block",
  "friends.unblock": "Unblock",
  "friends.remove": "Remove",
  "friends.message": "Message",
  "friends.action_for": "{action}: {name}",
  "friends.block.title": "Block {name}?",
  "friends.block.confirm":
    "They will not be told, and can no longer send you a request. Your conversation stays readable, but no one can write in it any more.",
  "friends.remove.title": "Remove {name} from your friends?",
  "friends.remove.confirm":
    "Your conversation stays readable, but no one can write in it until you are friends again.",
  "friends.done.accept": "You are now friends with {name}.",
  "friends.done.decline": "Request declined.",
  "friends.done.cancel": "Request cancelled.",
  "friends.done.remove": "{name} is no longer one of your friends.",
  "friends.done.block": "You now block {name}.",
  "friends.done.unblock": "You no longer block {name}.",

  "settings.title": "Settings",
  "settings.tabs": "Settings sections",
  "settings.tab.account": "Account",
  "settings.tab.devices": "Devices",
  "settings.tab.appearance": "Appearance",
  "settings.tab.admin": "Administration",
  "settings.appearance": "Appearance",
  "settings.theme": "Theme",
  "settings.theme.light": "Light",
  "settings.theme.dark": "Dark",
  "settings.theme.system": "System",
  "settings.theme.hint": "“System” follows the light or dark setting of your computer.",
  "settings.account": "Account",
  "settings.handle": "Handle",
  "settings.instance": "Instance",
  "settings.password": "Password",
  "settings.password.change": "Change",
  "settings.totp": "Two-factor authentication",
  "settings.totp.on": "On",
  "settings.totp.off": "Off",
  "settings.device": "This device",
  "settings.device.platform": "System",

  "instance.title": "Connect to an instance",
  "instance.intro":
    "Tavern is self-hosted. Enter the address of the instance run by you or by someone you trust.",
  "instance.url.label": "Instance address",
  "instance.url.placeholder": "chat.example.org",
  "instance.url.hint":
    "HTTPS is required. Plain HTTP is accepted only for a server running on this computer (localhost).",
  "instance.submit": "Connect",
  "instance.checking": "Checking…",
  "instance.unhealthy": "The instance answered, but reports a problem. Try again later.",
  "instance.change": "Use another instance",
  "instance.outdated":
    "This instance runs an older version of Tavern than this app. Some features will not work until its administrator updates it.",

  "auth.tab.login": "Sign in",
  "auth.tab.register": "Create an account",
  "auth.on": "On {instance}",
  "auth.handle": "Handle",
  "auth.password": "Password",
  "auth.login.submit": "Sign in",
  "auth.login.working": "Signing in…",
  "auth.login.slow": "Checking the password takes a moment: it never leaves this computer.",

  "register.invite": "Invitation code",
  "register.invite.hint": "Ask the administrator of this instance for a code.",
  "register.handle.hint":
    "2 to 32 characters: a–z, 0–9, _ and . Your handle is public and cannot be changed later.",
  "register.display_name": "Display name",
  "register.password.hint":
    "At least 12 characters. Your password never leaves this computer, and it also protects your identity key: choose a strong one.",
  "register.password.confirm": "Confirm the password",
  "register.password.mismatch": "The two passwords are different.",
  "register.strength": "Password strength",
  "register.strength.0": "Very weak",
  "register.strength.1": "Weak",
  "register.strength.2": "Fair",
  "register.strength.3": "Good",
  "register.strength.4": "Strong",
  "register.submit": "Create my account",
  "register.working": "Creating the account…",

  "recovery.title": "Save your recovery key",
  "recovery.intro":
    "This key is the only way to keep your identity if you forget your password. It is shown once and stored nowhere: not on this computer, not on the instance.",
  "recovery.where": "Write it down on paper or save it in a password manager.",
  "recovery.label": "Recovery key",
  "recovery.confirm": "I have saved my recovery key in a safe place.",
  "recovery.admin": "This account administers the instance.",

  "totp.title": "Two-factor authentication",
  "totp.intro": "Enter the 6-digit code from your authenticator app, or one of your recovery codes.",
  "totp.code": "Code",
  "totp.submit": "Verify",

  "home.signed_in_as": "Signed in as {name} (@{handle})",
  "home.admin_badge": "Administrator",
  "home.logout": "Sign out",

  "history.title": "This device starts without message history",
  "history.body":
    "Messages are end-to-end encrypted: the instance cannot read them, so it cannot hand them to a new device. This device will only see what is sent from now on. Earlier messages stay on your other devices.",
  "history.dismiss": "I understand",


  "auth.known.title": "Accounts on this computer",
  "auth.known.hint":
    "This computer is already a device of this account: signing in finds it again, with its local data.",

  "newdevice.title": "A new device signed in to your account",
  "newdevice.body.one":
    "A device was added to your account. If it was not you, revoke it and change your password.",
  "newdevice.body.many":
    "{count} devices were added to your account. If it was not you, revoke them and change your password.",
  "newdevice.ack": "It was me",
  "newdevice.review": "Review my devices",

  "notice.totp_disabled_by_admin":
    "An administrator disabled two-factor authentication on your account ({date}). Enable it again if you did not ask for this.",
  "notice.password_changed":
    "The password of your account was changed ({date}). If it was not you, recover your account with your recovery key.",
  "notice.account_recovered":
    "Your account was recovered with its recovery key ({date}): the password was replaced and every device was signed out. If it was not you, recover it again and create a new recovery key.",
  "notice.device_revoked":
    "A device was revoked from your account ({date}). If it was not you, change your password.",
  "notice.recovery_key_replaced":
    "The recovery key of your account was replaced ({date}); the previous one no longer works. If it was not you, change your password and create a new recovery key.",
  "notice.instance_restored":
    "This instance was restored from a backup of {backup}: everything done on it after that date is undone, and messages sent since may be missing. If you changed any of the following after {backup}, do it again now. First, change your password and create a new recovery key, if you had changed them. Then check your devices and revoke again those you had revoked, the people you block or removed from your friends, and your two-factor authentication.",
  "notice.instance_restored_undated":
    "This instance was restored from a backup: everything done on it after the backup is undone, and recent messages may be missing. If you changed any of the following recently, do it again now. First, change your password and create a new recovery key, if you had changed them. Then check your devices and revoke again those you had revoked, the people you block or removed from your friends, and your two-factor authentication.",
  "notice.instance_restored_admin":
    "As an administrator: the backup of {backup} also undid what administrators did after that date. Accounts disabled since are active again, and roles and two-factor authentication disabled by an administrator are as they were. Do these again now. Every invitation still valid was revoked: create new ones if needed.",
  "notice.instance_restored_admin_undated":
    "As an administrator: the restored backup also undid what administrators did after it. Accounts disabled since are active again, and roles and two-factor authentication disabled by an administrator are as they were. Do these again now. Every invitation still valid was revoked: create new ones if needed.",
  "notice.other":
    "A security-related change was made to your account ({date}). Update Tavern to see the details.",
  "notice.ack": "OK, noted",

  "devices.title": "Devices",
  "devices.intro": "Every computer signed in to your account. Revoke the ones you do not recognise.",
  "devices.this": "This device",
  "devices.added": "Added {date}",
  "devices.last_seen": "last active {date}",
  "devices.revoke": "Revoke",
  "devices.revoke.title": "Revoke this device",
  "devices.revoke.confirm": "Revoke this device? It will be signed out at once.",
  "devices.revoke.done": "Device revoked. It has been signed out.",
  "devices.erase": "Sign out and erase this device",
  "devices.erase.submit": "Erase this device",
  "devices.erase.confirm":
    "This revokes this device and deletes its keys and local data from this computer, including its message history. It cannot be undone. Signing in here again will enrol a new device, without history. To simply sign out and keep everything, use Sign out instead.",
  "devices.new": "New",
  "platform.windows": "Windows",
  "platform.macos": "macOS",
  "platform.linux": "Linux",

  "security.title": "Two-factor authentication",
  "security.totp.off": "Not enabled. A code from an authenticator app adds a second step at sign-in.",
  "security.totp.on": "Enabled.",
  "security.totp.enable": "Enable",
  "security.totp.disable": "Disable",
  "security.totp.setup":
    "Scan this QR code with your authenticator app, or enter the secret by hand. Then enter the code the app shows.",
  "security.totp.qr": "QR code to scan with your authenticator app",
  "security.totp.secret": "Secret",
  "security.totp.url": "Setup link",
  "security.totp.confirm": "Confirm",
  "security.totp.disable.prompt": "Enter a current code or a recovery code to disable.",
  "security.totp.codes.title": "Recovery codes",
  "security.totp.codes.body":
    "Each code replaces an authenticator code once. They are shown only now: save them.",
  "security.totp.codes.done": "I have saved them",
  "security.totp.disabled": "Two-factor authentication is now disabled.",

  "admin.title": "Administration",
  "admin.invites.title": "Invitations",
  "admin.invites.create": "Create an invitation",
  "admin.invites.created": "Give this code to the person you invite. It is shown only once.",
  "admin.invites.empty": "No invitation yet.",
  "admin.invites.uses": "{uses} of {max} used",
  "admin.invites.expires": "expires {date}",
  "admin.invites.revoked": "revoked",
  "admin.invites.grants_admin": "administrator",
  "admin.invites.revoke": "Revoke",
  "admin.invites.revoked.done": "Invitation revoked.",
  "admin.users.title": "Accounts",
  "admin.users.devices": "{count} device(s)",
  "admin.users.disabled": "disabled",
  "admin.users.totp": "2FA",
  "admin.users.disable": "Disable",
  "admin.users.enable": "Enable",
  "admin.users.disable.done": "@{handle} is disabled and signed out everywhere.",
  "admin.users.enable.done": "@{handle} can sign in again.",
  "admin.users.disable_totp": "Disable 2FA",
  "admin.users.disable_totp.done":
    "Two-factor authentication is disabled for @{handle}. Their devices are notified.",
  "admin.users.disable_totp.confirm":
    "Disable two-factor authentication for @{handle}? Do this only for someone who lost their authenticator and recovery codes. Their devices will be notified and the action is logged.",

  "auth.tab.recover": "Forgot password",
  "recover.intro":
    "Set a new password with the recovery key you saved when you created your account. Every device will be signed out.",
  "recover.key": "Recovery key",
  "recover.key.hint": "52 characters. Upper or lower case, with or without hyphens.",
  "recover.new_password": "New password",
  "recover.submit": "Set the new password",
  "recover.working": "Recovering…",
  "recover.done": "Your password was changed. Sign in with the new one.",
  "recover.totp_note":
    "If two-factor authentication is enabled, it stays enabled: you will still need a code to sign in.",

  "password.title": "Password and recovery key",
  "password.change": "Change password",
  "password.current": "Current password",
  "password.totp": "Two-factor code",
  "password.totp.hint": "Required because two-factor authentication is enabled.",
  "password.new": "New password",
  "password.change.note": "Your other devices will be signed out and must sign in again.",
  "password.change.submit": "Change the password",
  "password.changed": "Password changed. Your other devices were signed out.",
  "password.working": "Working…",
  "recoverykey.new": "New recovery key",
  "recoverykey.intro":
    "Generate a new recovery key if you lost yours or think someone else saw it. The current key stops working at once.",
  "recoverykey.submit": "Generate a new key",
  "recoverykey.shown":
    "This is your new recovery key. The previous one no longer works. It is shown only now.",
  "recoverykey.done": "I have saved it",

  "ended.revoked":
    "This device was revoked from another device. Its keys and local data were erased from this computer. Signing in again will add it as a new device, without history.",
  "ended.revoked_unfinished":
    "This device was revoked from another device. The data of this device could not be fully erased from this computer. Tavern will try again at the next start.",
  "ended.revoked_failed":
    "This device was revoked from another device. The data of this device could not be fully erased from this computer.",
  "ended.credentials_changed": "Your password was changed on another device. Sign in again.",
  "ended.account_disabled": "Your account was disabled by an administrator.",
  "ended.invalid": "Your session expired. Sign in again.",
  "ended.replaced": "This account is now connected from another window of this device.",
  "ended.erased":
    "The account @{handle} was erased from this device. Signing in to it here again will enrol a new device, without history.",
  "ended.erased_unfinished":
    "This device was revoked, but its data could not be fully erased from this computer. Restart Tavern to try again, especially before giving this computer away.",
  "ended.logout_unconfirmed":
    "You are signed out on this computer, but the instance could not be reached: the session stays valid there until it expires. To end it now, revoke this device from another one.",

  "error.invalid_url": "This is not a valid address.",
  "error.insecure_url":
    "The instance must be reached over HTTPS. Plain HTTP only works for localhost.",
  "error.unreachable": "The instance cannot be reached. Check the address and your connection.",
  "error.not_an_instance": "A server answered at this address, but it is not a Tavern instance.",
  "error.incompatible_server":
    "This instance is too old for this feature. Ask its administrator to update the server.",
  "error.client_too_old":
    "This instance requires a newer version of the app. Update Tavern, then try again.",
  "error.server_error":
    "The instance reported an error. Try again in a moment; if it persists, tell its administrator.",
  "error.unknown_endpoint":
    "This instance is too old for this feature. Ask its administrator to update the server.",
  "error.invalid_credentials": "Wrong handle or password.",
  "error.invalid_invite": "This invitation code is not valid, or it has expired or been used.",
  "error.handle_taken": "This handle is already taken.",
  "error.invalid_handle": "This handle is not valid.",
  "error.invalid_handle.too_short": "The handle is too short (2 characters minimum).",
  "error.invalid_handle.too_long": "The handle is too long (32 characters maximum).",
  "error.invalid_handle.invalid_character":
    "The handle can only contain a–z, 0–9, _ and . (no spaces, no accents).",
  "error.invalid_handle.misplaced_dot":
    "The handle cannot start or end with a dot, or contain two dots in a row.",
  "error.weak_password": "This password is too weak.",
  "error.weak_password.too_short": "The password is too short (12 characters minimum).",
  "error.weak_password.too_long": "The password is too long.",
  "error.weak_password.too_guessable":
    "This password is too easy to guess. Use a longer passphrase of unrelated words.",
  "error.totp_invalid": "This code is not valid.",
  "error.totp_required": "Enter your two-factor code.",
  "error.invalid_recovery_key":
    "This recovery key does not match this account. Check the handle and the key.",
  "error.invalid_proof": "The instance refused this change.",
  "error.exchange_expired": "This took too long. Start again.",
  "error.account_disabled": "This account is disabled. Contact the administrator.",
  "error.rate_limited": "Too many attempts. Wait a moment and try again.",
  "error.too_many_devices":
    "This account already has 10 devices. Revoke one from another device first.",
  "error.device_revoked":
    "The instance no longer knows this device: it was revoked from another device, or the instance was restored from a backup older than this device. Its keys and local data were erased from this computer. Sign in again to add it as a new device.",
  "error.device_revoked_unfinished":
    "The instance no longer knows this device: it was revoked from another device, or the instance was restored from a backup older than this device. The data of this device could not be fully erased from this computer. Tavern will try again at the next start.",
  "error.device_revoked_failed":
    "The instance no longer knows this device: it was revoked from another device, or the instance was restored from a backup older than this device. The data of this device could not be fully erased from this computer.",
  "error.session_ended": "Your session ended. Sign in again.",
  "error.forbidden": "You are not allowed to do this.",
  "error.invalid_argument": "The instance refused this request.",
  "error.already_exists": "This already exists.",
  "error.not_found": "Not found.",
  "error.unavailable": "The instance is busy. Try again in a moment.",
  "error.keychain_unavailable":
    "The system keychain is not available, so this device cannot stay signed in.",
  "error.local_store_unavailable":
    "This account's data on this computer cannot be opened (disk full or not writable?). Free some space or check the permissions, then try again.",
  "error.local_store_too_new":
    "This account's data on this computer was written by a newer version of Tavern. Update Tavern, then try again.",
  "error.untrusted_key_material":
    "The instance returned keys that do not match this account. Do not continue; contact the administrator.",
  "error.own_key_pin_wrong":
    "This device keeps another key for this account than the account's own, so it cannot be used any more. The only way out is to erase this device: it is signed out and its data on this computer deleted, and the next sign-in adds it again as a new device, without its history.",
  "error.profile_in_use":
    "Tavern is already open with this profile in another window. Use that window, or close it first.",
  "error.clock_skew":
    "This computer's clock is wrong by more than an hour. Set the date and time right, then try again.",
  "error.account_too_old":
    "This account was created with a version of Tavern that is too old, and can no longer be used. Contact the administrator of the instance.",
  "error.settings_unavailable": "The setting could not be saved on this computer.",
  "error.clipboard_unavailable": "The clipboard of this computer cannot be used.",
  "error.message_refused": "This action on the message is not possible.",
  "error.message_refused.too_long": "The message is too long.",
  "error.message_refused.expired": "This message is past the time the instance keeps messages: it can no longer be sent.",
  "error.message_refused.refused_permanently": "The instance refused this message: it cannot be sent again as it is.",
  "error.message_refused.no_such_message": "This message no longer waits on this device.",
  "error.sync_stopped":
    "Messaging stopped on this device: the instance went back to an earlier backup.",
  "error.blocked": "You block this user: unblock them first.",
  "error.internal": "Something went wrong.",
} as const;

export type MessageKey = keyof typeof en;
type Catalogue = Record<MessageKey, string>;

const fr: Catalogue = {
  "app.name": "Tavern",
  "common.cancel": "Annuler",
  "common.continue": "Continuer",
  "common.close": "Fermer",
  "common.loading": "Chargement…",
  "common.copy": "Copier",
  "common.copied": "Copié",
  "common.yes": "Oui",
  "common.no": "Non",

  "nav.servers": "Serveurs",
  "nav.direct_messages": "Messages privés",
  "nav.sections": "Sections",
  "nav.conversations": "Conversations",
  "nav.friends": "Amis",
  "nav.settings": "Paramètres",
  "nav.unread": ", non lus : {count}",
  "nav.received": ", demandes reçues : {count}",

  "time.today": "Aujourd'hui",
  "time.yesterday": "Hier",

  "list.title": "Conversations",
  "list.empty": "Aucune conversation pour l'instant. Ouvrez-en une depuis vos amis.",
  "list.you": "Vous : {text}",
  "list.unreadable": "Message illisible",
  "list.gap": "Messages manqués",
  "list.generation": "Conversation recréée",
  "list.unread": ", non lus : {count}",

  "conversation.none": "Choisissez une conversation, ou ouvrez-en une depuis vos amis.",
  "conversation.unknown": "Conversation",
  "conversation.peer_label": "{name} (@{handle})",
  "conversation.devices.one": "1 appareil",
  "conversation.devices.many": "{count} appareils",
  "conversation.continuation": "Suite de la conversation précédente.",
  "conversation.continuation.open": "Ouvrir la conversation précédente",
  "conversation.messages": "Messages avec {name}",
  "conversation.older": "Messages plus anciens",
  "conversation.newer": "Messages plus récents",
  "conversation.new_messages": "Nouveaux messages",
  "conversation.start": "Début de cette conversation sur cet appareil.",
  "conversation.history_unavailable":
    "Les messages antérieurs à l'ajout de cet appareil ne sont pas disponibles ici.",
  "conversation.sent": "{time} · envoyé",
  "conversation.sending": "envoi…",
  "conversation.offline": "en attente de la connexion",
  "conversation.waiting": "en attente (conversation bloquée)",
  "conversation.not_sent": "Non envoyé",
  "conversation.expired":
    "Jamais envoyé : plus ancien que la durée de conservation de l'instance.",
  "conversation.failure.refused_permanently": "L'instance a refusé ce message.",
  "conversation.failure.failed_transient": "Trois tentatives d'envoi ont échoué.",
  "conversation.retry": "Réessayer",
  "conversation.delete": "Supprimer",
  "conversation.copy": "Copier le texte",
  "conversation.copied": "Texte copié.",
  "conversation.deleted": "Message supprimé de cet appareil.",
  "conversation.delete.title": "Supprimer ce message ?",
  "conversation.delete.confirm":
    "Il est supprimé de cet appareil. Il a peut-être été reçu quand même : un envoi peut atteindre l'instance sans que sa réponse revienne.",
  "conversation.unreadable": "Message illisible : cet appareil n'a pas pu le déchiffrer.",
  "conversation.gap.title": "Messages manqués.",
  "conversation.gap.body": "Cet appareil n'a pas pu lire une partie de la conversation ici.",
  "conversation.generation.title": "Conversation recréée",
  "conversation.generation.title_cause": "Conversation recréée · {cause}",
  "conversation.generation.cause.restore": "restauration de l'instance",
  "conversation.generation.cause.dead_group": "plus aucun membre ne pouvait la faire avancer",
  "conversation.generation.cause.user_request": "à votre demande",
  "conversation.generation.restore":
    "Sauvegarde du {date}. Des messages envoyés après cette date peuvent manquer.",
  "conversation.generation.restore_undated":
    "Sauvegarde non datée. Des messages récents peuvent manquer.",
  "conversation.generation.dead_group":
    "Plus aucun appareil ne pouvait faire avancer le groupe chiffré : il a été recréé. Des messages envoyés juste avant peuvent manquer.",
  "conversation.generation.user_request":
    "Recréée à votre demande après trop de désynchronisations. Des messages envoyés juste avant peuvent manquer.",
  "composer.label": "Message à {name}",
  "composer.placeholder": "Écrire à {name}…",
  "composer.send": "Envoyer",
  "composer.bytes": "{used} / {max} octets",
  "composer.blocked": "Rien ne peut être envoyé dans cette conversation.",
  "composer.waiting": "Vos messages partiront dès que la conversation sera prête.",

  "banner.alarm_identity.title": "Alarme de sécurité",
  "banner.alarm_identity.body":
    "La clé de {name} a changé. Rien n'est envoyé ni lu tant que vous n'avez pas décidé.",
  "banner.alarm_device.title": "Alarme de sécurité",
  "banner.alarm_device.body":
    "Un appareil de {name} a changé de clé. Rien n'est envoyé ni lu tant que vous n'avez pas décidé.",
  "banner.alarm_other.title": "Alarme de sécurité",
  "banner.alarm_other.body":
    "L'instance a laissé passer une opération invalide. Rien n'est envoyé ni lu tant que l'alarme n'est pas levée.",
  "banner.broken.title": "Conversation cassée",
  "banner.broken.body": "Trop de désynchronisations. Réessayez de la réparer.",
  "banner.broken_retry_failed.title": "Conversation cassée",
  "banner.broken_retry_failed.body":
    "Le nouvel essai a échoué. Il reste à la recréer ; des messages peuvent manquer chez les autres.",
  "banner.broken_retry_failed_read_only.title": "Conversation cassée",
  "banner.broken_retry_failed_read_only.body":
    "Le nouvel essai a échoué. Elle ne peut pas être recréée tant qu'elle est en lecture seule.",
  "banner.instance_too_old.title": "Instance trop ancienne",
  "banner.instance_too_old.body":
    "Lecture seule tant que l'administrateur n'a pas mis l'instance à jour.",
  "banner.continued.title": "Conversation continuée",
  "banner.continued.body":
    "Après la restauration de l'instance, cette conversation continue ailleurs.",
  "banner.read_only.title": "Lecture seule",
  "banner.read_only.body": "Vous n'êtes plus amis : vous pouvez relire, plus écrire.",
  "banner.client_outdated.title": "Client à mettre à jour",
  "banner.client_outdated.body":
    "Un appareil de cette conversation utilise une version plus récente de Tavern. Sans mise à jour, des messages seront perdus à partir du {date}.",
  "banner.client_outdated.body_undated":
    "Un appareil de cette conversation utilise une version plus récente de Tavern.",
  "banner.keys_unavailable.title": "Clé indisponible",
  "banner.keys_unavailable.body":
    "Cet appareil n'a pas encore de clé de confiance pour {name}. La conversation attend.",
  "banner.waiting_instance_identity.title": "En attente de l'instance",
  "banner.waiting_instance_identity.body":
    "Vous avez gardé la clé épinglée de {name}. L'instance sert encore une autre clé : la recréation attend qu'elle serve de nouveau la bonne.",
  "banner.waiting_instance_device.title": "En attente de l'instance",
  "banner.waiting_instance_device.body":
    "Vous avez gardé la clé épinglée d'un appareil de {name}. L'instance sert encore une autre clé pour cet appareil : la recréation attend.",
  "banner.waiting_instance.title": "En attente de l'instance",
  "banner.waiting_instance.body":
    "Vous avez gardé la clé épinglée de {name} ou d'un de ses appareils. L'instance sert encore une autre clé : la recréation attend qu'elle serve de nouveau la bonne.",
  "banner.recreating_pinned.title": "Préparation…",
  "banner.recreating_pinned.body": "Recréation avec les clés épinglées en cours.",
  "banner.creation_failed.title": "Création impossible",
  "banner.creation_failed.body": "La conversation avec {name} n'a pas pu être créée.",
  "banner.being_removed.title": "Préparation…",
  "banner.being_removed.body":
    "Retrait du groupe en cours : lecture des derniers messages, puis nouvelle jonction.",
  "banner.unjoinable.title": "Jonction impossible",
  "banner.unjoinable.body":
    "Cet appareil ne peut pas rejoindre la conversation pour l'instant ; il attend qu'un autre appareil la recrée.",
  "banner.outside.title": "Préparation…",
  "banner.outside.body": "Hors du groupe : nouvelle jonction en cours.",
  "banner.needs_recreation.title": "Préparation…",
  "banner.needs_recreation.body": "Recréation du groupe chiffré en cours.",
  "banner.preparing.title": "Préparation…",
  "banner.preparing.body": "Connexion au groupe chiffré en cours.",
  "banner.no_device.title": "{name} n'a encore aucun appareil dans cette conversation",
  "banner.no_device.body":
    "Ses appareils la rejoindront à leur prochaine connexion. Les messages envoyés avant ne leur parviendront pas.",
  "banner.stalled": "Les opérations échouent sur cet appareil.",
  "banner.done.retry": "Nouvel essai en cours.",
  "banner.done.recreate": "Recréation de la conversation en cours.",
  "banner.action.view_trust": "Voir",
  "banner.action.retry_resync": "Réessayer",
  "banner.action.recreate": "Recréer",
  "banner.action.open_continuation": "Ouvrir la suite",
  "banner.action.retry_creation": "Réessayer",
  "banner.recreate.title": "Recréer la conversation ?",
  "banner.recreate.confirm":
    "Un nouveau groupe chiffré est créé. Des messages envoyés juste avant peuvent manquer chez les autres.",
  "pill.alarm": "Alarme de sécurité",
  "pill.broken": "Conversation cassée",
  "pill.instance_too_old": "Instance trop ancienne",
  "pill.read_only": "Lecture seule",
  "pill.client_outdated": "Client à mettre à jour",
  "pill.keys_unavailable": "Clé indisponible",
  "pill.waiting_instance": "En attente de l'instance",
  "pill.preparing": "Préparation…",
  "pill.creation_failed": "Création impossible",
  "pill.unjoinable": "Jonction impossible",

  "global.went_back.title": "L'instance est revenue en arrière",
  "global.went_back.body":
    "Plus rien n'est envoyé ni reçu. Prévenez l'administrateur de l'instance. Seule sortie : effacer cet appareil, puis vous reconnecter.",
  "global.account_alarm.title": "Alarme du compte",
  "global.account_alarm.body":
    "L'instance sert une autre clé pour votre propre compte. Prévenez l'administrateur, et ne marquez aucun numéro comme vérifié tant que l'alarme est ouverte.",
  "global.offline.title": "Connexion perdue",
  "global.offline.body": "Reconnexion… Vos messages partiront dès le retour de la connexion.",
  "global.clock.title": "L'horloge de cet ordinateur est décalée",
  "global.clock.body":
    "Remettez l'heure à jour : l'instance refuse certaines opérations tant qu'elle est fausse.",
  "global.store_reset.title": "Données locales réinitialisées",
  "global.store_reset.body":
    "Les clés de vos amis ont été épinglées de nouveau. Comparez de nouveau les numéros de sécurité.",
  "global.store_reset.ack": "Compris",

  "trust.back": "Conversation avec {name}",
  "trust.title": "Sécurité · {name}",
  "trust.open": "Sécurité",
  "trust.level.verified": "Vérifié sur cet appareil",
  "trust.level.unverified": "Non vérifié",
  "trust.level.key_changed": "Changement de clé vu",
  "trust.level.repinned": "À revérifier",
  "trust.alarm.identity.title": "L'instance a servi une autre clé pour {name}",
  "trust.alarm.identity.body":
    "Changement vu le {date}. Une même personne ne change jamais de clé : c'est peut-être une erreur de l'instance, ou une tentative d'interception. Rien n'est envoyé ni lu dans cette conversation tant que vous n'avez pas décidé.",
  "trust.alarm.device.title": "Un appareil de {name} a changé de clé",
  "trust.alarm.device.body":
    "Changement vu le {date}. Un appareil ne change jamais de clé : c'est peut-être une erreur de l'instance, ou une tentative d'interception. Rien n'est envoyé ni lu dans cette conversation tant que vous n'avez pas décidé.",
  "trust.alarm.keep_help":
    "Garder la clé épinglée recrée cette conversation avec la clé que vous connaissez. Si vous avez d'autres conversations avec {name}, faites-le dans chacune.",
  "trust.alarm.keep": "Garder la clé épinglée",
  "trust.alarm.tell_admin": "Et prévenez l'administrateur de l'instance.",
  "trust.alarm.recreating": "Recréation avec les clés épinglées en cours.",
  "trust.alarm.waiting":
    "En attente : l'instance sert encore l'autre clé, la recréation reprendra quand elle servira de nouveau celle que vous connaissez.",
  "trust.alarm.other.title": "Alarme de sécurité",
  "trust.alarm.leaf":
    "Vu le {date}. Un membre du groupe a présenté une clé ou un certificat qui ne correspond pas à son appareil.",
  "trust.alarm.policy":
    "Vu le {date}. L'instance a laissé passer une opération que les règles de cette conversation interdisent.",
  "trust.alarm.unknown_proposal":
    "Vu le {date}. L'instance a laissé passer un changement du groupe que ce client n'accepte pas.",
  "trust.alarm.invalid_commit":
    "Vu le {date}. L'instance a laissé passer un changement invalide du groupe.",
  "trust.alarm.other.help":
    "Rien n'est envoyé ni lu dans cette conversation tant que l'alarme n'est pas levée. Levez-la après avoir prévenu l'administrateur de l'instance.",
  "trust.alarm.lift": "Lever l'alarme",
  "trust.alarm.lifted": "Alarme levée.",
  "trust.alarm.kept": "Clé épinglée gardée : la conversation est recréée avec elle.",
  "trust.number.title": "Numéro de sécurité",
  "trust.number.help":
    "Comparez-le avec {name}, en personne ou par un autre moyen que Tavern. Il est le même sur tous vos appareils.",
  "trust.number.label": "Numéro de sécurité avec {name}, en 12 groupes de 5 chiffres",
  "trust.qr.label": "QR code du numéro de sécurité avec {name}",
  "trust.qr.caption": "À scanner depuis un téléphone (bientôt). Sur ordinateur, comparez les chiffres.",
  "trust.note.key_changed":
    "Calculé avec la clé épinglée. La marque « vérifié » est suspendue tant que le changement n'est pas résolu.",
  "trust.note.verified": "Vérifié sur cet appareil le {date}.",
  "trust.note.verified_undated": "Vérifié sur cet appareil.",
  "trust.note.repinned":
    "Clé épinglée de nouveau après une réinitialisation de cet appareil : comparez de nouveau.",
  "trust.note.account_alarm":
    "L'alarme du compte est ouverte : ce numéro est calculé avec votre propre clé épinglée, et l'instance en sert une autre. Ne marquez rien comme vérifié avant la levée de l'alarme.",
  "trust.verify": "Marquer comme vérifié",
  "trust.verify.title": "Marquer {name} comme vérifié ?",
  "trust.verify.confirm":
    "Seulement si les 60 chiffres sont ceux que voit {name}, comparés en personne ou par un autre moyen que Tavern. La marque vaut pour cet appareil.",
  "trust.verified": "Marqué comme vérifié sur cet appareil.",
  "trust.devices.title": "Appareils de {name}",
  "trust.devices.device": "Appareil {id}",
  "trust.devices.pinned": "épinglé le {date}",
  "trust.devices.changed": "clé changée le {date}",
  "trust.devices.none": "Aucun appareil de {name} n'est encore épinglé sur cet appareil.",
  "trust.history.title": "Historique de sécurité",
  "trust.history.help":
    "Conservé sur cet appareil, jamais effacé. Seule la dernière vérification est gardée.",
  "trust.history.identity_pinned": "Clé de {name} épinglée",
  "trust.history.verified": "Numéro vérifié sur cet appareil",
  "trust.history.identity_change_seen": "Autre clé servie par l'instance (non acceptée)",
  "trust.history.identity_change_kept": "Clé épinglée gardée face à l'autre clé",
  "trust.history.device_pinned": "Appareil {id} épinglé",
  "trust.history.device_change_seen": "Autre clé servie pour l'appareil {id} (non acceptée)",
  "trust.history.device_change_kept": "Clé épinglée de l'appareil {id} gardée",
  "error.trust_refused.keep_the_pinned_key":
    "Une clé changée est ouverte dans cette conversation : gardez d'abord la clé épinglée.",
  "error.trust_refused.no_such_alarm": "Cette alarme n'est plus ouverte.",
  "error.trust_refused.key_served_differently":
    "L'instance sert encore une autre clé : l'alarme reste ouverte.",
  "error.trust_refused.no_key_pinned": "Cet appareil n'a pas encore de clé épinglée pour cet utilisateur.",
  "error.trust_refused.instance_unreachable":
    "L'instance est injoignable : sa clé ne peut pas être relue. Réessayez une fois connecté.",
  "account_alarm.title": "Alarme du compte",
  "account_alarm.body":
    "Le {date}, l'instance a servi pour votre propre compte une autre clé que celle épinglée sur cet appareil. Prévenez l'administrateur. Tant que l'alarme est ouverte, ne marquez aucun numéro de sécurité comme vérifié.",
  "account_alarm.lift": "Relire la clé et lever",
  "account_alarm.lifted": "L'instance sert de nouveau la clé épinglée : alarme levée.",
  "global.account_alarm.view": "Voir",

  "friends.title": "Amis",
  "friends.add.title": "Ajouter un ami",
  "friends.add.placeholder": "identifiant",
  "friends.add.submit": "Envoyer la demande",
  "friends.add.hint": "Il faut connaître son identifiant exact sur cette instance.",
  "friends.add.sent": "Demande envoyée à @{handle}.",
  "friends.add.friends": "@{handle} vous avait aussi envoyé une demande : vous êtes maintenant amis.",
  "friends.add.self": "C'est votre propre identifiant.",
  "friends.add.error.not_found": "Aucun compte ne porte cet identifiant sur cette instance.",
  "friends.add.error.already_exists": "Vous êtes déjà amis.",
  "friends.tabs": "Listes d'amis",
  "friends.tab.friends": "Amis",
  "friends.tab.received": "Demandes reçues",
  "friends.tab.sent": "Demandes envoyées",
  "friends.tab.blocked": "Bloqués",
  "friends.since.friends": "amis depuis le {date}",
  "friends.since.received": "reçue le {date}",
  "friends.since.sent": "envoyée le {date}",
  "friends.since.blocked": "bloqué le {date}",
  "friends.empty.friends": "Pas encore d'amis : envoyez une demande ci-dessus.",
  "friends.empty.received": "Aucune demande reçue.",
  "friends.empty.sent": "Aucune demande en attente de réponse.",
  "friends.empty.blocked": "Vous ne bloquez personne.",
  "friends.accept": "Accepter",
  "friends.decline": "Refuser",
  "friends.cancel": "Annuler",
  "friends.block": "Bloquer",
  "friends.unblock": "Débloquer",
  "friends.remove": "Retirer",
  "friends.message": "Message",
  "friends.action_for": "{action} : {name}",
  "friends.block.title": "Bloquer {name} ?",
  "friends.block.confirm":
    "Cette personne n'en saura rien et ne pourra plus vous envoyer de demande. Votre conversation reste lisible, mais plus personne ne peut y écrire.",
  "friends.remove.title": "Retirer {name} de vos amis ?",
  "friends.remove.confirm":
    "Votre conversation reste lisible, mais personne ne peut plus y écrire tant que vous n'êtes pas de nouveau amis.",
  "friends.done.accept": "Vous êtes maintenant amis avec {name}.",
  "friends.done.decline": "Demande refusée.",
  "friends.done.cancel": "Demande annulée.",
  "friends.done.remove": "{name} ne fait plus partie de vos amis.",
  "friends.done.block": "Vous bloquez désormais {name}.",
  "friends.done.unblock": "Vous ne bloquez plus {name}.",

  "settings.title": "Paramètres",
  "settings.tabs": "Sections des paramètres",
  "settings.tab.account": "Compte",
  "settings.tab.devices": "Appareils",
  "settings.tab.appearance": "Apparence",
  "settings.tab.admin": "Administration",
  "settings.appearance": "Apparence",
  "settings.theme": "Thème",
  "settings.theme.light": "Clair",
  "settings.theme.dark": "Sombre",
  "settings.theme.system": "Système",
  "settings.theme.hint": "« Système » suit le réglage clair ou sombre de votre ordinateur.",
  "settings.account": "Compte",
  "settings.handle": "Identifiant",
  "settings.instance": "Instance",
  "settings.password": "Mot de passe",
  "settings.password.change": "Changer",
  "settings.totp": "Double authentification",
  "settings.totp.on": "Activée",
  "settings.totp.off": "Désactivée",
  "settings.device": "Cet appareil",
  "settings.device.platform": "Système",

  "instance.title": "Se connecter à une instance",
  "instance.intro":
    "Tavern est auto-hébergé. Saisissez l'adresse de l'instance gérée par vous ou par une personne de confiance.",
  "instance.url.label": "Adresse de l'instance",
  "instance.url.placeholder": "chat.exemple.org",
  "instance.url.hint":
    "HTTPS est obligatoire. Le HTTP en clair n'est accepté que pour un serveur tournant sur cet ordinateur (localhost).",
  "instance.submit": "Se connecter",
  "instance.checking": "Vérification…",
  "instance.unhealthy": "L'instance a répondu, mais signale un problème. Réessayez plus tard.",
  "instance.change": "Utiliser une autre instance",
  "instance.outdated":
    "Cette instance utilise une version de Tavern plus ancienne que cette application. Certaines fonctions ne marcheront pas tant que son administrateur ne l'aura pas mise à jour.",

  "auth.tab.login": "Connexion",
  "auth.tab.register": "Créer un compte",
  "auth.on": "Sur {instance}",
  "auth.handle": "Identifiant",
  "auth.password": "Mot de passe",
  "auth.login.submit": "Se connecter",
  "auth.login.working": "Connexion…",
  "auth.login.slow":
    "La vérification du mot de passe prend un instant : il ne quitte jamais cet ordinateur.",

  "register.invite": "Code d'invitation",
  "register.invite.hint": "Demandez un code à l'administrateur de cette instance.",
  "register.handle.hint":
    "2 à 32 caractères : a–z, 0–9, _ et . Votre identifiant est public et ne pourra plus être modifié.",
  "register.display_name": "Nom affiché",
  "register.password.hint":
    "Au moins 12 caractères. Votre mot de passe ne quitte jamais cet ordinateur, et il protège aussi votre clé d'identité : choisissez-le robuste.",
  "register.password.confirm": "Confirmez le mot de passe",
  "register.password.mismatch": "Les deux mots de passe sont différents.",
  "register.strength": "Robustesse du mot de passe",
  "register.strength.0": "Très faible",
  "register.strength.1": "Faible",
  "register.strength.2": "Moyen",
  "register.strength.3": "Bon",
  "register.strength.4": "Robuste",
  "register.submit": "Créer mon compte",
  "register.working": "Création du compte…",

  "recovery.title": "Conservez votre clé de récupération",
  "recovery.intro":
    "Cette clé est le seul moyen de garder votre identité si vous oubliez votre mot de passe. Elle est affichée une seule fois et n'est stockée nulle part : ni sur cet ordinateur, ni sur l'instance.",
  "recovery.where": "Notez-la sur papier ou enregistrez-la dans un gestionnaire de mots de passe.",
  "recovery.label": "Clé de récupération",
  "recovery.confirm": "J'ai conservé ma clé de récupération en lieu sûr.",
  "recovery.admin": "Ce compte administre l'instance.",

  "totp.title": "Authentification à deux facteurs",
  "totp.intro":
    "Saisissez le code à 6 chiffres de votre application d'authentification, ou l'un de vos codes de secours.",
  "totp.code": "Code",
  "totp.submit": "Vérifier",

  "home.signed_in_as": "Connecté en tant que {name} (@{handle})",
  "home.admin_badge": "Administrateur",
  "home.logout": "Se déconnecter",

  "history.title": "Cet appareil démarre sans historique de messages",
  "history.body":
    "Les messages sont chiffrés de bout en bout : l'instance ne peut pas les lire, elle ne peut donc pas les transmettre à un nouvel appareil. Cet appareil ne verra que ce qui est envoyé à partir de maintenant. Les messages précédents restent sur vos autres appareils.",
  "history.dismiss": "J'ai compris",


  "auth.known.title": "Comptes sur cet ordinateur",
  "auth.known.hint":
    "Cet ordinateur est déjà un appareil de ce compte : la connexion le retrouve, avec ses données locales.",

  "newdevice.title": "Un nouvel appareil s'est connecté à votre compte",
  "newdevice.body.one":
    "Un appareil a été ajouté à votre compte. Si ce n'était pas vous, révoquez-le et changez votre mot de passe.",
  "newdevice.body.many":
    "{count} appareils ont été ajoutés à votre compte. Si ce n'était pas vous, révoquez-les et changez votre mot de passe.",
  "newdevice.ack": "C'était moi",
  "newdevice.review": "Voir mes appareils",

  "notice.totp_disabled_by_admin":
    "Un administrateur a désactivé l'authentification à deux facteurs sur votre compte ({date}). Réactivez-la si vous ne l'avez pas demandé.",
  "notice.password_changed":
    "Le mot de passe de votre compte a été changé ({date}). Si ce n'était pas vous, récupérez votre compte avec votre clé de récupération.",
  "notice.account_recovered":
    "Votre compte a été récupéré avec sa clé de récupération ({date}) : le mot de passe a été remplacé et tous les appareils ont été déconnectés. Si ce n'était pas vous, récupérez-le de nouveau et créez une nouvelle clé de récupération.",
  "notice.device_revoked":
    "Un appareil a été révoqué de votre compte ({date}). Si ce n'était pas vous, changez votre mot de passe.",
  "notice.recovery_key_replaced":
    "La clé de récupération de votre compte a été remplacée ({date}) ; l'ancienne ne fonctionne plus. Si ce n'était pas vous, changez votre mot de passe et créez une nouvelle clé de récupération.",
  "notice.instance_restored":
    "Cette instance a été restaurée à partir d'une sauvegarde du {backup} : tout ce qui y a été fait après cette date est annulé, et des messages envoyés depuis peuvent manquer. Si vous avez modifié l'un des points suivants après le {backup}, refaites-le maintenant. D'abord, changez votre mot de passe et créez une nouvelle clé de récupération, si vous les aviez changés. Vérifiez ensuite vos appareils et révoquez de nouveau ceux que vous aviez révoqués, les personnes que vous bloquez ou que vous avez retirées de vos amis, et votre double authentification.",
  "notice.instance_restored_undated":
    "Cette instance a été restaurée à partir d'une sauvegarde : tout ce qui y a été fait après la sauvegarde est annulé, et des messages récents peuvent manquer. Si vous avez modifié récemment l'un des points suivants, refaites-le maintenant. D'abord, changez votre mot de passe et créez une nouvelle clé de récupération, si vous les aviez changés. Vérifiez ensuite vos appareils et révoquez de nouveau ceux que vous aviez révoqués, les personnes que vous bloquez ou que vous avez retirées de vos amis, et votre double authentification.",
  "notice.instance_restored_admin":
    "En tant qu'administrateur : la sauvegarde du {backup} a aussi annulé ce que les administrateurs ont fait après cette date. Les comptes désactivés depuis sont de nouveau actifs, et les rôles ainsi que les doubles authentifications désactivées par un administrateur sont revenus à leur état d'alors. Refaites-le maintenant. Toutes les invitations encore valides ont été révoquées : créez-en de nouvelles si besoin.",
  "notice.instance_restored_admin_undated":
    "En tant qu'administrateur : la sauvegarde restaurée a aussi annulé ce que les administrateurs ont fait après elle. Les comptes désactivés depuis sont de nouveau actifs, et les rôles ainsi que les doubles authentifications désactivées par un administrateur sont revenus à leur état d'alors. Refaites-le maintenant. Toutes les invitations encore valides ont été révoquées : créez-en de nouvelles si besoin.",
  "notice.other":
    "Une modification liée à la sécurité a été faite sur votre compte ({date}). Mettez Tavern à jour pour en voir le détail.",
  "notice.ack": "J'en prends note",

  "devices.title": "Appareils",
  "devices.intro":
    "Tous les ordinateurs connectés à votre compte. Révoquez ceux que vous ne reconnaissez pas.",
  "devices.this": "Cet appareil",
  "devices.added": "Ajouté le {date}",
  "devices.last_seen": "dernière activité le {date}",
  "devices.revoke": "Révoquer",
  "devices.revoke.title": "Révoquer cet appareil",
  "devices.revoke.confirm": "Révoquer cet appareil ? Il sera déconnecté immédiatement.",
  "devices.revoke.done": "Appareil révoqué. Il a été déconnecté.",
  "devices.erase": "Se déconnecter et effacer cet appareil",
  "devices.erase.submit": "Effacer cet appareil",
  "devices.erase.confirm":
    "Cet appareil sera révoqué, et ses clés et ses données locales supprimées de cet ordinateur, historique des messages compris. C'est irréversible. Une nouvelle connexion ici enrôlera un nouvel appareil, sans historique. Pour vous déconnecter simplement en gardant tout, utilisez « Se déconnecter ».",
  "devices.new": "Nouveau",
  "platform.windows": "Windows",
  "platform.macos": "macOS",
  "platform.linux": "Linux",

  "security.title": "Authentification à deux facteurs",
  "security.totp.off":
    "Désactivée. Un code d'application d'authentification ajoute une seconde étape à la connexion.",
  "security.totp.on": "Activée.",
  "security.totp.enable": "Activer",
  "security.totp.disable": "Désactiver",
  "security.totp.setup":
    "Scannez ce QR code avec votre application d'authentification, ou saisissez le secret à la main. Saisissez ensuite le code qu'elle affiche.",
  "security.totp.qr": "QR code à scanner avec votre application d'authentification",
  "security.totp.secret": "Secret",
  "security.totp.url": "Lien de configuration",
  "security.totp.confirm": "Confirmer",
  "security.totp.disable.prompt":
    "Saisissez un code actuel ou un code de secours pour désactiver.",
  "security.totp.codes.title": "Codes de secours",
  "security.totp.codes.body":
    "Chaque code remplace une fois un code d'authentification. Ils ne sont affichés que maintenant : conservez-les.",
  "security.totp.codes.done": "Je les ai conservés",
  "security.totp.disabled": "L'authentification à deux facteurs est maintenant désactivée.",

  "admin.title": "Administration",
  "admin.invites.title": "Invitations",
  "admin.invites.create": "Créer une invitation",
  "admin.invites.created":
    "Donnez ce code à la personne que vous invitez. Il n'est affiché qu'une seule fois.",
  "admin.invites.empty": "Aucune invitation pour l'instant.",
  "admin.invites.uses": "{uses} sur {max} utilisée(s)",
  "admin.invites.expires": "expire le {date}",
  "admin.invites.revoked": "révoquée",
  "admin.invites.grants_admin": "administrateur",
  "admin.invites.revoke": "Révoquer",
  "admin.invites.revoked.done": "Invitation révoquée.",
  "admin.users.title": "Comptes",
  "admin.users.devices": "{count} appareil(s)",
  "admin.users.disabled": "désactivé",
  "admin.users.totp": "2FA",
  "admin.users.disable": "Désactiver",
  "admin.users.enable": "Réactiver",
  "admin.users.disable.done": "@{handle} est désactivé et déconnecté partout.",
  "admin.users.enable.done": "@{handle} peut de nouveau se connecter.",
  "admin.users.disable_totp": "Désactiver la 2FA",
  "admin.users.disable_totp.done":
    "L'authentification à deux facteurs est désactivée pour @{handle}. Ses appareils sont prévenus.",
  "admin.users.disable_totp.confirm":
    "Désactiver l'authentification à deux facteurs de @{handle} ? À réserver à une personne qui a perdu son application et ses codes de secours. Ses appareils seront prévenus et l'action est journalisée.",

  "auth.tab.recover": "Mot de passe oublié",
  "recover.intro":
    "Définissez un nouveau mot de passe avec la clé de récupération conservée à la création de votre compte. Tous les appareils seront déconnectés.",
  "recover.key": "Clé de récupération",
  "recover.key.hint": "52 caractères. Majuscules ou minuscules, avec ou sans tirets.",
  "recover.new_password": "Nouveau mot de passe",
  "recover.submit": "Définir le nouveau mot de passe",
  "recover.working": "Récupération…",
  "recover.done": "Votre mot de passe a été modifié. Connectez-vous avec le nouveau.",
  "recover.totp_note":
    "Si l'authentification à deux facteurs est activée, elle le reste : un code sera toujours demandé à la connexion.",

  "password.title": "Mot de passe et clé de récupération",
  "password.change": "Changer de mot de passe",
  "password.current": "Mot de passe actuel",
  "password.totp": "Code à deux facteurs",
  "password.totp.hint": "Requis car l'authentification à deux facteurs est activée.",
  "password.new": "Nouveau mot de passe",
  "password.change.note": "Vos autres appareils seront déconnectés et devront se reconnecter.",
  "password.change.submit": "Changer le mot de passe",
  "password.changed": "Mot de passe modifié. Vos autres appareils ont été déconnectés.",
  "password.working": "Traitement…",
  "recoverykey.new": "Nouvelle clé de récupération",
  "recoverykey.intro":
    "Générez une nouvelle clé de récupération si vous avez perdu la vôtre ou pensez que quelqu'un l'a vue. La clé actuelle cesse de fonctionner immédiatement.",
  "recoverykey.submit": "Générer une nouvelle clé",
  "recoverykey.shown":
    "Voici votre nouvelle clé de récupération. La précédente ne fonctionne plus. Elle n'est affichée que maintenant.",
  "recoverykey.done": "Je l'ai conservée",

  "ended.revoked":
    "Cet appareil a été révoqué depuis un autre appareil. Ses clés et ses données locales ont été effacées de cet ordinateur. Vous reconnecter l'ajoutera comme nouvel appareil, sans historique.",
  "ended.revoked_unfinished":
    "Cet appareil a été révoqué depuis un autre appareil. Les données de cet appareil n'ont pas pu être entièrement effacées de cet ordinateur. Tavern réessaiera au prochain lancement.",
  "ended.revoked_failed":
    "Cet appareil a été révoqué depuis un autre appareil. Les données de cet appareil n'ont pas pu être entièrement effacées de cet ordinateur.",
  "ended.credentials_changed":
    "Votre mot de passe a été modifié sur un autre appareil. Reconnectez-vous.",
  "ended.account_disabled": "Votre compte a été désactivé par un administrateur.",
  "ended.invalid": "Votre session a expiré. Reconnectez-vous.",
  "ended.replaced": "Ce compte est maintenant connecté depuis une autre fenêtre de cet appareil.",
  "ended.erased":
    "Le compte @{handle} a été effacé de cet appareil. S'y reconnecter ici enrôlera un nouvel appareil, sans historique.",
  "ended.erased_unfinished":
    "Cet appareil a été révoqué, mais ses données n'ont pas pu être entièrement effacées de cet ordinateur. Relancez Tavern pour réessayer, surtout avant de céder cet ordinateur.",
  "ended.logout_unconfirmed":
    "Vous êtes déconnecté sur cet ordinateur, mais l'instance n'a pas pu être jointe : la session y reste valide jusqu'à son expiration. Pour y mettre fin maintenant, révoquez cet appareil depuis un autre.",

  "error.invalid_url": "Cette adresse n'est pas valide.",
  "error.insecure_url":
    "L'instance doit être jointe en HTTPS. Le HTTP en clair ne fonctionne que pour localhost.",
  "error.unreachable": "L'instance est injoignable. Vérifiez l'adresse et votre connexion.",
  "error.not_an_instance":
    "Un serveur a répondu à cette adresse, mais ce n'est pas une instance Tavern.",
  "error.incompatible_server":
    "Cette instance est trop ancienne pour cette fonction. Demandez à son administrateur de mettre le serveur à jour.",
  "error.client_too_old":
    "Cette instance demande une version plus récente de l'application. Mettez Tavern à jour, puis réessayez.",
  "error.server_error":
    "L'instance a signalé une erreur. Réessayez dans un instant ; si cela persiste, prévenez son administrateur.",
  "error.unknown_endpoint":
    "Cette instance est trop ancienne pour cette fonction. Demandez à son administrateur de mettre le serveur à jour.",
  "error.invalid_credentials": "Identifiant ou mot de passe incorrect.",
  "error.invalid_invite": "Ce code d'invitation n'est pas valide, a expiré ou a déjà été utilisé.",
  "error.handle_taken": "Cet identifiant est déjà pris.",
  "error.invalid_handle": "Cet identifiant n'est pas valide.",
  "error.invalid_handle.too_short": "L'identifiant est trop court (2 caractères minimum).",
  "error.invalid_handle.too_long": "L'identifiant est trop long (32 caractères maximum).",
  "error.invalid_handle.invalid_character":
    "L'identifiant ne peut contenir que a–z, 0–9, _ et . (ni espace, ni accent).",
  "error.invalid_handle.misplaced_dot":
    "L'identifiant ne peut ni commencer ni finir par un point, ni contenir deux points à la suite.",
  "error.weak_password": "Ce mot de passe est trop faible.",
  "error.weak_password.too_short": "Le mot de passe est trop court (12 caractères minimum).",
  "error.weak_password.too_long": "Le mot de passe est trop long.",
  "error.weak_password.too_guessable":
    "Ce mot de passe est trop facile à deviner. Utilisez une phrase plus longue, faite de mots sans rapport.",
  "error.totp_invalid": "Ce code n'est pas valide.",
  "error.totp_required": "Saisissez votre code à deux facteurs.",
  "error.invalid_recovery_key":
    "Cette clé de récupération ne correspond pas à ce compte. Vérifiez l'identifiant et la clé.",
  "error.invalid_proof": "L'instance a refusé cette modification.",
  "error.exchange_expired": "L'opération a pris trop de temps. Recommencez.",
  "error.account_disabled": "Ce compte est désactivé. Contactez l'administrateur.",
  "error.rate_limited": "Trop de tentatives. Patientez un instant puis réessayez.",
  "error.too_many_devices":
    "Ce compte a déjà 10 appareils. Révoquez-en un depuis un autre appareil.",
  "error.device_revoked":
    "L'instance ne connaît plus cet appareil : il a été révoqué depuis un autre appareil, ou l'instance a été restaurée depuis une sauvegarde antérieure à cet appareil. Ses clés et ses données locales ont été effacées de cet ordinateur. Reconnectez-vous pour l'ajouter comme nouvel appareil.",
  "error.device_revoked_unfinished":
    "L'instance ne connaît plus cet appareil : il a été révoqué depuis un autre appareil, ou l'instance a été restaurée depuis une sauvegarde antérieure à cet appareil. Les données de cet appareil n'ont pas pu être entièrement effacées de cet ordinateur. Tavern réessaiera au prochain lancement.",
  "error.device_revoked_failed":
    "L'instance ne connaît plus cet appareil : il a été révoqué depuis un autre appareil, ou l'instance a été restaurée depuis une sauvegarde antérieure à cet appareil. Les données de cet appareil n'ont pas pu être entièrement effacées de cet ordinateur.",
  "error.session_ended": "Votre session est terminée. Reconnectez-vous.",
  "error.forbidden": "Vous n'êtes pas autorisé à faire cela.",
  "error.invalid_argument": "L'instance a refusé cette demande.",
  "error.already_exists": "Cela existe déjà.",
  "error.not_found": "Introuvable.",
  "error.unavailable": "L'instance est occupée. Réessayez dans un instant.",
  "error.keychain_unavailable":
    "Le trousseau du système est indisponible : cet appareil ne peut pas rester connecté.",
  "error.local_store_unavailable":
    "Les données de ce compte sur cet ordinateur ne peuvent pas être ouvertes (disque plein ou protégé en écriture ?). Libérez de la place ou vérifiez les droits, puis réessayez.",
  "error.local_store_too_new":
    "Les données de ce compte sur cet ordinateur ont été écrites par une version plus récente de Tavern. Mettez Tavern à jour, puis réessayez.",
  "error.untrusted_key_material":
    "L'instance a renvoyé des clés qui ne correspondent pas à ce compte. Ne continuez pas ; contactez l'administrateur.",
  "error.own_key_pin_wrong":
    "Cet appareil garde pour ce compte une autre clé que celle du compte : il ne peut plus être utilisé. La seule sortie est d'effacer cet appareil : il est déconnecté, ses données sur cet ordinateur sont supprimées, et la connexion suivante l'ajoute de nouveau comme un nouvel appareil, sans son historique.",
  "error.profile_in_use":
    "Tavern est déjà ouvert avec ce profil dans une autre fenêtre. Utilisez cette fenêtre, ou fermez-la d'abord.",
  "error.clock_skew":
    "L'horloge de cet ordinateur a plus d'une heure d'écart. Réglez la date et l'heure, puis réessayez.",
  "error.account_too_old":
    "Ce compte a été créé avec une version trop ancienne de Tavern et ne peut plus être utilisé. Contactez l'administrateur de l'instance.",
  "error.settings_unavailable": "Le réglage n'a pas pu être enregistré sur cet ordinateur.",
  "error.clipboard_unavailable": "Le presse-papiers de cet ordinateur ne peut pas être utilisé.",
  "error.message_refused": "Cette action sur le message n'est pas possible.",
  "error.message_refused.too_long": "Le message est trop long.",
  "error.message_refused.expired": "Ce message a dépassé la durée de conservation de l'instance : il ne peut plus être envoyé.",
  "error.message_refused.refused_permanently": "L'instance a refusé ce message : il ne peut pas être renvoyé tel quel.",
  "error.message_refused.no_such_message": "Ce message n'attend plus sur cet appareil.",
  "error.sync_stopped":
    "La messagerie est arrêtée sur cet appareil : l'instance est revenue à une sauvegarde antérieure.",
  "error.blocked": "Vous bloquez cet utilisateur : débloquez-le d'abord.",
  "error.internal": "Une erreur est survenue.",
};

export const catalogues = { en, fr } satisfies Record<string, Catalogue>;
export type Locale = keyof typeof catalogues;

export const DEFAULT_LOCALE: Locale = "en";

/** Picks the first supported locale among the user's preferred languages. */
export function pickLocale(preferred: readonly string[]): Locale {
  for (const tag of preferred) {
    const language = tag.toLowerCase().split("-")[0];
    if (language !== undefined && language in catalogues) {
      return language as Locale;
    }
  }
  return DEFAULT_LOCALE;
}

let locale: Locale =
  typeof navigator === "undefined" ? DEFAULT_LOCALE : pickLocale(navigator.languages);

export function currentLocale(): Locale {
  return locale;
}

export function setLocale(next: Locale): void {
  locale = next;
}

export function isMessageKey(key: string): key is MessageKey {
  return key in en;
}

/** Returns the message for `key` in the current locale, with placeholders filled. */
/** U+2068 FIRST STRONG ISOLATE and U+2069 POP DIRECTIONAL ISOLATE. */
const ISOLATE = "\u2068";
const POP = "\u2069";

/** The embeddings, overrides and isolates of a direction, and what ends them. */
const DIRECTION_CONTROLS = /[\u202A-\u202E\u2066-\u2069]/g;

/**
 * `value` without its direction controls. A name holding U+2069 would end
 * the isolate put around it (or that of its `<bdi>`), and an override after
 * it, such as U+202E, would turn the rest of the sentence. Every name that
 * another user chose is shown through this, in `t()` or not.
 */
export function withoutDirectionControls(value: string): string {
  return value.replace(DIRECTION_CONTROLS, "");
}

/** A text `t()` made from values it cleaned and isolated: inserted whole. */
export interface Composed {
  readonly composed: string;
}

/** The message of `key`, to insert in another message. */
export function compose(key: MessageKey, params: Record<string, string>): Composed {
  return { composed: t(key, params) };
}

/**
 * The message of `key`, its placeholders filled in one pass (a `{name}`
 * written in a value stays as it is). Each text filled in loses its
 * direction controls, then is isolated: a name written right to left, or
 * made to look so, never turns the sentence around it.
 */
export function t(
  key: MessageKey,
  params?: Record<string, string | number | Composed>,
): string {
  const message: string = catalogues[locale][key];
  if (params === undefined) {
    return message;
  }
  return message.replace(/\{(\w+)\}/g, (placeholder, name: string) => {
    if (!Object.prototype.hasOwnProperty.call(params, name)) {
      return placeholder;
    }
    const value = params[name];
    if (typeof value === "number") {
      return String(value);
    }
    if (typeof value === "object") {
      return `${ISOLATE}${value.composed}${POP}`;
    }
    return `${ISOLATE}${withoutDirectionControls(value ?? "")}${POP}`;
  });
}

/** Message for a command error: the most specific one that exists. */
export function errorMessage(error: { code: string; detail?: string }): string {
  if (error.detail !== undefined) {
    const detailed = `error.${error.code}.${error.detail}`;
    if (isMessageKey(detailed)) {
      return t(detailed);
    }
  }
  const general = `error.${error.code}`;
  return isMessageKey(general) ? t(general) : t("error.internal");
}

/** A date and its time as the user's locale writes them. */
export function formatDateTime(ms: number): string {
  return new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short" }).format(
    new Date(ms),
  );
}

/** A date as the user's locale writes it. */
export function formatDate(ms: number): string {
  return new Intl.DateTimeFormat(locale, { dateStyle: "medium" }).format(new Date(ms));
}
