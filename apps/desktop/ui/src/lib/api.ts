// SPDX-License-Identifier: AGPL-3.0-or-later

// Typed wrappers around the Tauri commands exposed by `src-tauri`.
//
// The interface never handles keys, tokens or ciphertext: it sends what the
// user typed and receives what must be displayed. Passwords are passed to the
// Rust core and are not kept in any store here.

import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

export type ComponentStatus = "ok" | "unavailable";
export type Platform = "windows" | "macos" | "linux";

export interface Account {
  userId: string;
  deviceId: string;
  handle: string;
  displayName: string;
  isAdmin: boolean;
  totpEnabled: boolean;
}

export interface InstanceProbe {
  url: string;
  health: { status: ComponentStatus; database: ComponentStatus };
  serverVersion: string;
  /** The instance is older than this client: some features will not work. */
  serverOutdated: boolean;
  rememberedHandle: string | null;
  /** Accounts that have a device on this computer for this instance. */
  knownHandles: string[];
  account: Account | null;
  /** With `account`: its local store could not be opened and starts empty. */
  storeReset: boolean;
  /** The saved session's device was revoked while this computer was away. */
  deviceRevoked: DeviceErasure | null;
}

/**
 * What became of the keys and the local store of a revoked device: erased,
 * each deletion checked; a part of it stays, tried again at the next start
 * (`noted`); a part of it stays, and could not even be noted (`failed`).
 */
export type DeviceErasure = "erased" | "noted" | "failed";

/** What the shell did once the instance ended the session. */
export interface SessionEnded {
  /** The device was revoked, and what became of its data. */
  deviceRevoked: DeviceErasure | null;
  /** Accounts still known on this computer for this instance; `null`: unreadable. */
  knownHandles: string[] | null;
}

/** This device, revoked at the user's request: what became of its data. */
export interface ErasedDevice {
  erasure: DeviceErasure;
  /** Accounts still known on this computer for this instance; `null`: unreadable. */
  knownHandles: string[] | null;
}

export type PasswordIssue = "too_short" | "too_long" | "too_guessable";

export interface PasswordStrength {
  score: number;
  length: number;
  issue: PasswordIssue | null;
}

export interface Registered {
  handle: string;
  isAdmin: boolean;
  recoveryKey: string;
}

export type LoginResult =
  | { status: "totp_required" }
  | { status: "signed_in"; account: Account; newDevice: boolean; storeReset: boolean };

export interface Device {
  deviceId: string;
  platform: Platform;
  createdAtMs: number;
  lastSeenAtMs: number | null;
  current: boolean;
}

/** A QR code as rows of "0" (light) and "1" (dark) modules. */
export interface QrMatrix {
  size: number;
  rows: string[];
}

export interface TotpEnrolment {
  secret: string;
  otpauthUrl: string;
  qr: QrMatrix;
}

export interface Invite {
  invite_id: string;
  max_uses: number;
  uses: number;
  grants_admin: boolean;
  revoked: boolean;
  created_at_ms: number;
  expires_at_ms: number | null;
}

export interface CreatedInvite {
  code: string;
  invite: Invite;
}

export interface AdminUser {
  user_id: string;
  handle: string;
  display_name: string;
  is_admin: boolean;
  disabled: boolean;
  totp_enabled: boolean;
  device_count: number;
  created_at_ms: number;
}

export type SessionEndReason =
  | "revoked"
  | "credentials_changed"
  | "account_disabled"
  | "invalid"
  | "replaced";

/** `other` is a kind introduced by an instance newer than this client. */
export type SecurityNoticeKind =
  | "totp_disabled_by_admin"
  | "password_changed"
  | "account_recovered"
  | "device_revoked"
  | "recovery_key_replaced"
  | "instance_restored"
  | "instance_restored_admin"
  | "other";

/** Something security-relevant that happened to the account. */
export interface SecurityNotice {
  noticeId: string;
  kind: SecurityNoticeKind;
  createdAtMs: number;
  /** The notices of a restore, when the instance knows the backup's date. */
  backupTakenAtMs?: number;
}

export type GatewayEvent =
  | { type: "connected"; newDevices: string[]; securityNotices: SecurityNotice[] }
  | { type: "device_added"; deviceId: string }
  | { type: "device_removed"; deviceId: string }
  | { type: "security_notice"; notice: SecurityNotice }
  | { type: "disconnected" }
  /** `deviceRevoked`: with the reason `revoked`, when this event had the device erased. */
  | { type: "session_ended"; reason: SessionEndReason; deviceRevoked?: DeviceErasure }
  /** The instance went back to an earlier backup than this device saw: the sync stopped. */
  | { type: "instance_went_back" }
  /** The interface fell behind and events were dropped: read again what is shown. */
  | { type: "reload" };

/** Where a conversation stands on this device (task 10b). */
export type ConversationState =
  | "no_group"
  | "creating"
  | "awaiting_welcome"
  | "joined"
  | "resyncing"
  | "joining"
  | "outside"
  | "being_removed"
  | "unjoinable"
  | "needs_recreation"
  | "broken_by_alarm"
  | "broken_by_resyncs";

/** A message of this device not yet in the conversation's sequence. */
export interface Outgoing {
  localId: number;
  text: string;
  /** `waiting` while the conversation sends nothing (not joined, read only). */
  status: "sending" | "waiting" | "failed" | "expired";
  createdAtMs: number;
  /** Why it failed, when known. */
  failure: "refused_permanently" | "failed_transient" | null;
}

/** The kind of an alarm. */
export type AlarmKind =
  | "leaf"
  | "policy"
  | "unknown_proposal"
  | "invalid_commit"
  | "device_changed"
  | "identity_changed"
  | "own_identity_changed";

/** A conversation, as this device keeps it. */
export interface ConversationInfo {
  conversationId: string;
  state: ConversationState;
  readOnly: boolean;
  /** Read only: the instance is too old for messaging. */
  instanceTooOld: boolean;
  creationFailed: boolean;
  stalled: boolean;
  /** A participant has no identity key this device trusts: read only, waiting. */
  keysUnavailable: boolean;
  outgoing: Outgoing[];
  /** The earlier DM of the same pair this one continues, after a restored backup. */
  continuationOf: string | null;
  /** The DM that continues this one: read only, sending goes there. */
  continuedBy: string | null;
  /** A device of a later client is in the conversation: since when. */
  clientOutdatedSinceMs: number | null;
  /** From when what this client cannot read yet is lost if it is not updated. */
  messagesLostFromMs: number | null;
  /** The retry of a conversation broken by its resyncs: `none` offers it, `failed` the recreation. */
  resyncRetry: "none" | "trying" | "failed";
  /** The user kept the pinned keys: the group is recreated with them. */
  recreatePinned: boolean;
  /** Which changed key they answered so; `null` when unknown (kept by an earlier version). */
  recreateCause: AlarmKind | null;
  /** The kinds of its open alarms, those only keeping the pinned key lifts first. */
  openAlarms: AlarmKind[];
  unread: number;
  /** For a DM, the other user and their names as the friend list last showed them. */
  peerId: string | null;
  peerHandle: string | null;
  peerDisplayName: string | null;
  /** In `joined`: each participant's devices in the group. */
  memberDevices: { userId: string; devices: number }[] | null;
  /**
   * This device was added after the start of the conversation: the messages
   * before this number are not available here (0: it holds all of it).
   */
  historyFromSeq: number;
}

/** A conversation and a window of its rows, read together. */
export interface ConversationWindow {
  conversation: ConversationInfo;
  messages: MessageRow[];
  /** The number of the conversation's last row, in the window or not. */
  lastSeq: number | null;
}

/** A conversation of the list. */
export interface ConversationSummary {
  conversation: ConversationInfo;
  /** Its last row (that of the DM it continues while it has none). */
  last: MessageRow | null;
  /** Its unread messages and those of the DMs it continues. */
  unread: number;
}

/** A user of the friend list. */
export interface Friend {
  userId: string;
  handle: string;
  displayName: string;
  /** When the friendship was accepted, the request sent, or the block made. */
  sinceMs: number;
}

export interface FriendLists {
  friends: Friend[];
  received: Friend[];
  sent: Friend[];
  blocked: Friend[];
}

export interface FriendRequestResult {
  userId: string;
  outcome: "request_sent" | "friends";
}

/** Where this device stands with a user's key. */
export type TrustLevel = "unverified" | "verified" | "key_changed" | "repinned";

/** A user's identity key as this device trusts it. */
export interface UserTrust {
  userId: string;
  /** 60 digits, to compare with the user's. */
  safetyNumber: string;
  qrPayload: string;
  level: TrustLevel;
}

/** A device of a user, as pinned on this device. */
export interface PinnedDevice {
  deviceId: string;
  pinnedAtMs: number;
  changesSeenAtMs: number[];
}

export interface TrustEvent {
  atMs: number;
  kind:
    | "identity_pinned"
    | "verified"
    | "identity_change_seen"
    | "identity_change_kept"
    | "device_change_seen"
    | "device_change_kept"
    | "device_pinned";
  deviceId: string | null;
}

/** An alarm, lifted or not. */
export interface AlarmItem {
  kind: AlarmKind;
  userId: string | null;
  deviceId: string | null;
  atMs: number;
  lifted: boolean;
}

export type Theme = "light" | "dark" | "system";

/** What the profile keeps of the interface's appearance. */
export interface Appearance {
  theme: Theme;
}

/** A row of a conversation, in the order of its sequence. */
export type MessageRow = {
  seq: number;
  senderDeviceId: string | null;
  /** The user who sent it, from the credential the engine verified. */
  senderUserId: string | null;
  sentAtMs: number;
  localId: number | null;
} & (
  | { kind: "text"; text: string }
  | { kind: "unreadable" }
  /** Messages missed, from `seq` up to `until`. */
  | { kind: "gap"; until: number }
  /**
   * The conversation's group was recreated: entered at `seq`, messages
   * before it may be missing. `backupTakenAtMs` for a restored backup.
   */
  | {
      kind: "generation";
      generation: number;
      cause: "restore" | "dead_group" | "user_request" | null;
      backupTakenAtMs: number | null;
    }
);

/** Failure of a command: a code the interface maps to a localised message. */
export interface CommandError {
  code: string;
  detail?: string;
  retryAfterMs?: number;
}

export function isCommandError(value: unknown): value is CommandError {
  return (
    typeof value === "object" &&
    value !== null &&
    "code" in value &&
    typeof (value as { code: unknown }).code === "string"
  );
}

/** Normalises whatever a command threw into a `CommandError`. */
export function toCommandError(value: unknown): CommandError {
  return isCommandError(value) ? value : { code: "internal" };
}

const GATEWAY_EVENT = "tavern://gateway";
const CONVERSATION_EVENT = "tavern://conversation";
const FRIENDS_EVENT = "tavern://friends";
const CLOCK_SKEW_EVENT = "tavern://clock_skew";
const ACCOUNT_EVENT = "tavern://account";

/** The friend list changed. */
export function onFriendsChanged(handler: () => void): Promise<UnlistenFn> {
  return listen(FRIENDS_EVENT, () => handler());
}

/** This device's clock is off by more than an hour from the instance's. */
export function onClockSkew(handler: (offsetMs: number) => void): Promise<UnlistenFn> {
  return listen<{ offsetMs: number }>(CLOCK_SKEW_EVENT, (event) => handler(event.payload.offsetMs));
}

/** The alarm of the account changed: read the account's alarms again. */
export function onAccountChanged(handler: () => void): Promise<UnlistenFn> {
  return listen(ACCOUNT_EVENT, () => handler());
}

export function onGatewayEvent(handler: (event: GatewayEvent) => void): Promise<UnlistenFn> {
  return listen<GatewayEvent>(GATEWAY_EVENT, (event) => handler(event.payload));
}

/** A conversation changed: its messages, its state, or its outgoing messages. */
export function onConversationChanged(
  handler: (conversationId: string) => void,
): Promise<UnlistenFn> {
  return listen<{ conversationId: string }>(CONVERSATION_EVENT, (event) =>
    handler(event.payload.conversationId),
  );
}

export const api = {
  /** Fails with `profile_in_use` when another window holds this profile. */
  startupCheck: () => invoke<void>("startup_check"),
  probeInstance: (url: string) => invoke<InstanceProbe>("probe_instance", { url }),
  assessPassword: (password: string, handle: string, displayName: string) =>
    invoke<PasswordStrength>("assess_password", { password, handle, displayName }),
  register: (inviteCode: string, handle: string, displayName: string, password: string) =>
    invoke<Registered>("register", { inviteCode, handle, displayName, password }),
  login: (handle: string, password: string) => invoke<LoginResult>("login", { handle, password }),
  submitTotp: (code: string) => invoke<LoginResult>("submit_totp", { code }),
  logout: () => invoke<void>("logout"),
  /** An error means that the device was not revoked, and nothing erased. */
  eraseDevice: () => invoke<ErasedDevice>("erase_device"),
  sessionEnded: () => invoke<SessionEnded>("session_ended"),
  account: () => invoke<Account>("account"),
  devices: () => invoke<Device[]>("devices"),
  revokeDevice: (deviceId: string) => invoke<void>("revoke_device", { deviceId }),
  ackNewDevices: () => invoke<void>("ack_new_devices"),
  ackSecurityNotices: (noticeIds: string[]) =>
    invoke<void>("ack_security_notices", { noticeIds }),
  totpEnable: () => invoke<TotpEnrolment>("totp_enable"),
  totpConfirm: (code: string) => invoke<string[]>("totp_confirm", { code }),
  totpDisable: (code: string) => invoke<void>("totp_disable", { code }),
  recover: (handle: string, recoveryKey: string, newPassword: string) =>
    invoke<void>("recover", { handle, recoveryKey, newPassword }),
  changePassword: (currentPassword: string, totpCode: string | null, newPassword: string) =>
    invoke<void>("change_password", { currentPassword, totpCode, newPassword }),
  rotateRecoveryKey: (currentPassword: string, totpCode: string | null) =>
    invoke<string>("rotate_recovery_key", { currentPassword, totpCode }),
  adminCreateInvite: (maxUses: number | null, expiresInHours: number | null) =>
    invoke<CreatedInvite>("admin_create_invite", { maxUses, expiresInHours }),
  adminInvites: () => invoke<Invite[]>("admin_invites"),
  adminRevokeInvite: (inviteId: string) => invoke<void>("admin_revoke_invite", { inviteId }),
  adminUsers: () => invoke<AdminUser[]>("admin_users"),
  adminSetUserDisabled: (userId: string, disabled: boolean) =>
    invoke<void>("admin_set_user_disabled", { userId, disabled }),
  adminDisableUserTotp: (userId: string) => invoke<void>("admin_disable_user_totp", { userId }),
  /** Returns the message's local id, its place until the instance numbers it. */
  sendText: (conversationId: string, text: string) =>
    invoke<number>("send_text", { conversationId, text }),
  /** Rows before `before` (the latest `limit`) or after `after` (the first `limit`); not both. */
  messages: (
    conversationId: string,
    page: { before: number | null } | { after: number },
    limit: number,
  ) => invoke<MessageRow[]>("messages", { conversationId, ...page, limit }),
  conversationWindow: (
    conversationId: string,
    page: { before: number | null } | { after: number },
    limit: number,
  ) =>
    invoke<ConversationWindow | null>("conversation_window", { conversationId, ...page, limit }),
  conversations: () => invoke<ConversationSummary[]>("conversations"),
  markRead: (conversationId: string, seq: number) =>
    invoke<void>("mark_read", { conversationId, seq }),
  retryMessage: (conversationId: string, localId: number) =>
    invoke<void>("retry_message", { conversationId, localId }),
  discardMessage: (conversationId: string, localId: number) =>
    invoke<void>("discard_message", { conversationId, localId }),
  retryConversation: (conversationId: string) =>
    invoke<void>("retry_conversation", { conversationId }),
  recreateConversation: (conversationId: string) =>
    invoke<void>("recreate_conversation", { conversationId }),
  /** Opens the DM with a friend (one per pair); returns its id. */
  createDm: (userId: string) => invoke<string>("create_dm", { userId }),
  friends: () => invoke<FriendLists>("friends"),
  sendFriendRequest: (handle: string) =>
    invoke<FriendRequestResult>("send_friend_request", { handle }),
  acceptFriendRequest: (userId: string) => invoke<void>("accept_friend_request", { userId }),
  /** Declines a request received, or cancels one sent. */
  removeFriendRequest: (userId: string) => invoke<void>("remove_friend_request", { userId }),
  removeFriend: (userId: string) => invoke<void>("remove_friend", { userId }),
  block: (userId: string) => invoke<void>("block", { userId }),
  unblock: (userId: string) => invoke<void>("unblock", { userId }),
  trustQr: (userId: string) => invoke<QrMatrix>("trust_qr", { userId }),
  userTrust: (userId: string) => invoke<UserTrust>("user_trust", { userId }),
  /** The user compared the safety numbers with `userId` and they match. */
  markVerified: (userId: string) => invoke<void>("mark_verified", { userId }),
  conversationAlarms: (conversationId: string) =>
    invoke<AlarmItem[]>("conversation_alarms", { conversationId }),
  /** Lifts the alarms a plain lifting lifts; refused while a key change is open. */
  liftAlarm: (conversationId: string) => invoke<AlarmItem[]>("lift_alarm", { conversationId }),
  /** Keeps the pinned key against a changed one: the group is recreated with it. */
  keepPinnedKey: (
    conversationId: string,
    userId: string,
    alarm: "identity_changed" | "device_changed",
  ) => invoke<void>("keep_pinned_key", { conversationId, userId, alarm }),
  /** Refused while the instance serves another key for this account. */
  liftAccountAlarm: () => invoke<void>("lift_account_alarm"),
  userDevices: (userId: string) => invoke<PinnedDevice[]>("user_devices", { userId }),
  trustHistory: (userId: string) => invoke<TrustEvent[]>("trust_history", { userId }),
  /** When this device's store was reset, if not acknowledged yet. */
  storeReset: () => invoke<number | null>("store_reset"),
  /** Acknowledges the reset recorded, whatever the date shown. */
  acknowledgeStoreReset: () => invoke<void>("acknowledge_store_reset"),
  /** The alarms of this account, lifted or not, oldest first. */
  accountAlarms: () => invoke<AlarmItem[]>("account_alarms"),
  appearance: () => invoke<Appearance>("appearance"),
  setAppearance: (appearance: Appearance) => invoke<void>("set_appearance", { appearance }),
  copyText: (text: string) => invoke<void>("copy_text", { text }),
  conversation: (conversationId: string) =>
    invoke<ConversationInfo | null>("conversation", { conversationId }),
  stalled: (conversationId: string) => invoke<boolean>("stalled", { conversationId }),
  retryCreation: (conversationId: string) => invoke<void>("retry_creation", { conversationId }),
};
