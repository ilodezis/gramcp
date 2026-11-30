export type ToolTier =
  | "read"
  | "organize"
  | "send"
  | "moderate"
  | "destructive"
  | "account"
  | "money";

export type AuthMode = "password" | "none" | "proxy_header" | "cloudflare_access" | "cf_access";

export type PresetId = "core" | "read_only" | "daily" | "standard" | "admin" | "full";

export interface AuthInfo {
  mode: AuthMode;
  user: string | null;
}

export interface AccountSummary {
  alias: string;
  display_name: string;
  is_default: boolean;
  is_static: boolean;
  sending_paused: boolean;
  hard_ceiling: ToolTier[];
  whitelist_mode: "strict" | "off";
}

export interface DomainMeta {
  id: string;
  label_en: string;
  label_ru: string;
}

export interface PresetMeta {
  id: PresetId;
  label: string;
  tools: string[];
}

export interface ToolAnnotations {
  read_only: boolean;
  destructive: boolean;
  idempotent: boolean;
  open_world: boolean;
}

export interface ToolItem {
  name: string;
  domain: string;
  tier: ToolTier;
  high_risk: boolean;
  default_enabled: boolean;
  annotations: ToolAnnotations;
  description_en: string;
  description_ru: string;
  estimated_tokens: number;
  enabled: boolean;
  locked_by_ceiling: boolean;
}

export interface RateLimitConfig {
  global_per_hour: number;
  per_chat_per_hour: number;
}

export interface SignatureConfig {
  enabled: boolean;
  text: string;
  opt_out_token: string;
  collapse_label: string;
}

export interface EffectiveSignature extends SignatureConfig {
  is_override: boolean;
}

export interface PolicyConfig {
  whitelist_mode: "strict" | "off";
  config_whitelist_mode?: "strict" | "off";
  whitelist_mode_overridden?: boolean;
  safe_delete_only: boolean;
  safe_delete_window_mins: number;
  rate_limit: RateLimitConfig;
  signature: SignatureConfig;
  hard_ceiling: ToolTier[];
  media_max_bytes?: number;
  in_memory_media_max_bytes?: number;
  max_schedule_horizon_days?: number;
  transport?: "stdio" | "http";
}

export interface ScheduledSendItem {
  chat_id: string;
  message_id: number;
  schedule_at_ms: number;
  created_at_ms: number;
}

export interface ScheduledSendsState {
  pending_count: number;
  items: ScheduledSendItem[];
}

export interface ScheduledCancelFailure {
  chat_id: string;
  message_ids: number[];
  error: string;
}

export interface ScheduledCancelReport {
  pending: number;
  cancelled: number;
  failed: ScheduledCancelFailure[];
}

export interface OAuthClientDto {
  client_id: string;
  client_name: string | null;
  redirect_uris: string[];
  created_at_ms: number;
  revoked_at_ms: number | null;
}

export interface OAuthStateDto {
  enabled: boolean;
  issuer: string | null;
  allow_dynamic_registration: boolean;
  max_registered_clients: number;
  clients: OAuthClientDto[];
}

export interface ChatSummaryDto {
  allow_send_count: number;
  block_read_count: number;
  mismatch_count: number;
}

export interface SettingsStateResponse {
  auth: AuthInfo;
  account: string;
  default_account: string;
  accounts: AccountSummary[];
  sending_paused: boolean;
  hard_ceiling: ToolTier[];
  domains: DomainMeta[];
  presets: PresetMeta[];
  tools: ToolItem[];
  policy: PolicyConfig;
  effective_signature: EffectiveSignature;
  oauth: OAuthStateDto;
  chat_summary: ChatSummaryDto;
  scheduled_sends?: ScheduledSendsState;
}

export type DialogKind = "user" | "basic_group" | "supergroup" | "channel" | "self";

export interface DialogItem {
  peer_id: string;
  kind: DialogKind | string;
  title: string;
  username: string | null;
  pinned_username: string | null;
  username_mismatch: boolean;
  allow_send: boolean;
  block_read: boolean;
  pinned_only?: boolean;
}

export interface DialogsResponse {
  upstream_ok: boolean;
  whitelist_mode: "strict" | "off";
  dialogs: DialogItem[];
}

export interface ResolveDialogResponse {
  peer_id: string;
  kind: string;
  title: string;
  username: string | null;
}

export interface AllowSendEntry {
  peer_id: string;
  pinned_username: string | null;
  label: string | null;
}

export interface BlockReadEntry {
  peer_id: string;
  label: string | null;
}

export interface PutChatsRequest {
  allow_send: AllowSendEntry[];
  block_read: BlockReadEntry[];
}

export interface PutChatsResponse {
  ok: boolean;
  allow_send_count: number;
  block_read_count: number;
}

export interface PutToolsResponse {
  ok: boolean;
  enabled_tools: string[];
  estimated_tokens: number;
}

export interface PauseResponse {
  ok: boolean;
  sending_paused: boolean;
  scheduled_cancel?: ScheduledCancelReport | null;
}

export interface PutSignatureResponse {
  ok: boolean;
  effective_signature: EffectiveSignature;
}

export interface WhitelistModeResponse {
  ok: boolean;
  account: string;
  whitelist_mode: "strict" | "off";
  config_whitelist_mode: "strict" | "off";
  whitelist_mode_overridden: boolean;
  previous_whitelist_mode: "strict" | "off";
}

export interface AuditEventRow {
  id: number;
  account_id: string;
  ts_ms: number;
  event_type: string;
  tool_name: string;
  target_peer: string | null;
  reason: string | null;
  high_risk: boolean;
  details: unknown;
}

export interface AuditResponse {
  events: AuditEventRow[];
}

export type QrLoginPhase =
  | "pending_qr"
  | "needs_2fa"
  | "authorized"
  | "expired"
  | "cancelled"
  | "error";

export interface QrUserInfo {
  user_id?: string | null;
  username?: string | null;
  display_name?: string | null;
}

export interface QrLoginSnapshot {
  login_id: string;
  alias: string;
  display_name: string;
  phase: QrLoginPhase;
  qr_svg_data_uri?: string | null;
  expires_at_ms?: number | null;
  hint?: string | null;
  error?: string | null;
  user?: QrUserInfo | null;
  activated?: boolean | null;
}

export interface LoginResponse {
  ok: boolean;
  redirect_to?: string;
  error?: string;
  retry_after_secs?: number;
}
