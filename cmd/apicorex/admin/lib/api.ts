// Client-side API helper. This UI is served by Core itself (same origin), so
// requests are plain relative fetches against Core's own JSON endpoints.
// /plugins and /metrics are unauthenticated Core endpoints (same as /health);
// the dashboard's own login/session gates access to the SPA and its write
// actions (reset-breaker, force-deregister) — see the login section below.

export async function api<T = any>(path: string): Promise<T> {
  const res = await fetch(path);
  let body: any = null;
  try {
    body = await res.json();
  } catch {
    /* no body */
  }
  if (!res.ok) {
    const msg = body && body.error ? body.error : `request failed (${res.status})`;
    throw new Error(msg);
  }
  return body as T;
}

export interface Route {
  method: string;
  path: string;
  public: boolean;
  permission?: string;
  summary?: string;
  tags?: string[];
}

export interface Plugin {
  plugin_id: string;
  plugin_name: string;
  version: string;
  base_url: string;
  status: "healthy" | "unhealthy";
  alive: boolean;
  registered_at: string;
  last_heartbeat: string;
  routes: Route[];
  circuit_state: "closed" | "half-open" | "open";
  bulkhead_active: number;
  bulkhead_max: number;
  rate_tokens: number;
  rate_burst: number;
}

export function fetchPlugins(): Promise<Plugin[]> {
  return api<Plugin[]>("/plugins");
}

// ── Dashboard login ──────────────────────────────────────────────────────────
// Two ways in:
//
//  - A console account (Identity's console, same origin): the console's
//    HttpOnly cookie rides along on every same-origin request, and Core asks
//    Identity what the person's role allows. Nothing is stored here. Writes
//    carry X-Console-Request, which Core requires of anything the cookie
//    authorizes (a cross-site form cannot add it).
//  - The shared dashboard key (APICOREX_SECRET), kept as a break-glass: it is
//    exchanged for a signed session token (12h TTL), kept in localStorage.
//  - A console account where the console could not set its cookie: plain http
//    at an address other than localhost (the tailnet, the LAN), where the
//    browser drops a __Host- cookie. The console then keeps its zpa_ session
//    in this origin's localStorage, and the dashboard sends it as a Bearer,
//    which Core takes as it takes the cookie.

const SESSION_STORAGE = "apicorex_dashboard_session";
// Where Identity's console keeps its session when it has no cookie.
const CONSOLE_TOKEN = "apicorex_admin_token";

export function sessionToken(): string {
  if (typeof window === "undefined") return "";
  return localStorage.getItem(SESSION_STORAGE) || "";
}

// skipConsoleToken: the console's stored token was refused while a cookie
// may still be good (a Bearer wins over the cookie at Core).
let skipConsoleToken = false;

// consoleToken is the console's stored zpa_ session, if it keeps one.
function consoleToken(): string {
  if (typeof window === "undefined" || skipConsoleToken) return "";
  const t = localStorage.getItem(CONSOLE_TOKEN) || "";
  return t.startsWith("zpa_") ? t : "";
}

// bearer is what goes in Authorization: the key session, else the console's
// stored session; none when the console's cookie carries it.
function bearer(): string {
  return sessionToken() || consoleToken();
}

// authHeaders are the headers every dashboard call carries.
function authHeaders(): Record<string, string> {
  const h: Record<string, string> = { "X-Console-Request": "1" };
  const t = bearer();
  if (t) h["Authorization"] = `Bearer ${t}`;
  return h;
}

// Who is signed in, as Core sees it.
export interface SessionInfo {
  via: "key" | "console";
  can_write: boolean;
  user_id?: string;
  full_name?: string;
}

let current: SessionInfo | null = null;

export function currentSession(): SessionInfo | null {
  return current;
}

export async function clearSession(): Promise<void> {
  const wasConsole = current?.via === "console" && !sessionToken();
  current = null;
  localStorage.removeItem(SESSION_STORAGE);
  // best-effort: also clears the session cookie server-side (used to gate
  // /docs), so logging out of the dashboard revokes docs access too
  await fetch("/_core/admin/logout", { method: "POST" }).catch(() => {});
  if (wasConsole) {
    // The console's session is the person's one session on this platform:
    // signing out here signs out there too, as it would anywhere else.
    await fetch("/auth/logout", {
      method: "POST",
      credentials: "same-origin",
      headers: authHeaders(),
    }).catch(() => {});
  }
}

export interface LoginOptions {
  required: boolean;
  console: boolean;
}

export async function loginOptions(): Promise<LoginOptions> {
  const res = await api<{ required: boolean; console?: boolean }>("/_core/admin/login-required");
  return { required: res.required, console: !!res.console };
}

// consoleSignInURL sends the person to the console's sign-in, and back here
// (to the same screen) afterwards.
export function consoleSignInURL(): string {
  const back = window.location.pathname + window.location.search;
  return "/console/?next=" + encodeURIComponent(back);
}

export async function login(key: string): Promise<void> {
  const res = await fetch("/_core/admin/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ key }),
  });
  const body = await res.json().catch(() => null);
  if (!res.ok) {
    throw new Error(body && body.error ? body.error : `request failed (${res.status})`);
  }
  localStorage.setItem(SESSION_STORAGE, body.token);
}

export type SessionCheck =
  | { state: "ok"; session: SessionInfo }
  | { state: "none" }
  // A console account whose role does not include the gateway.
  | { state: "forbidden"; message: string };

// checkSession asks Core who this browser is signed in as: the stored key
// session, else the console's stored session, else the console's cookie. Any failure other than a clear refusal
// just means "show the login form again".
export async function checkSession(): Promise<SessionCheck> {
  try {
    const res = await fetch("/_core/admin/session", { headers: authHeaders(), credentials: "same-origin" });
    const body = await res.json().catch(() => null);
    if (res.ok && body) {
      current = { via: body.via ?? "key", can_write: body.can_write !== false, user_id: body.user_id, full_name: body.full_name };
      return { state: "ok", session: current };
    }
    if (res.status === 401 && sessionToken()) {
      // The stored key session expired: forget it, then try the console's.
      localStorage.removeItem(SESSION_STORAGE);
      return checkSession();
    }
    if (res.status === 401 && consoleToken()) {
      // The console's stored session is over; its cookie may not be.
      skipConsoleToken = true;
      return checkSession();
    }
    if (res.status === 403 && body?.code === "forbidden") {
      return { state: "forbidden", message: "Your console role does not include the gateway dashboard. Ask an owner, or use the dashboard key." };
    }
    return { state: "none" };
  } catch {
    return { state: "none" };
  }
}

// ── Step-up ────────────────────────────────────────────────────────────────
// A console admin's change to Core needs a proof from the last ten minutes;
// without one Core answers 403 step_up_required. The page registers how to
// ask (StepUpDialog: passkey or authenticator code, through Identity), and
// the refused request is sent again once the admin has confirmed.

type StepUpHandler = () => Promise<boolean>;
let stepUpHandler: StepUpHandler | null = null;
let stepUpInFlight: Promise<boolean> | null = null;

export function setStepUpHandler(fn: StepUpHandler | null): void {
  stepUpHandler = fn;
}

async function askStepUp(): Promise<boolean> {
  if (!stepUpHandler) return false;
  if (!stepUpInFlight) {
    stepUpInFlight = stepUpHandler().finally(() => {
      stepUpInFlight = null;
    });
  }
  return stepUpInFlight;
}

function needsStepUp(res: Response, body: any): boolean {
  return res.status === 403 && !!body && body.code === "step_up_required";
}

// identityJSON calls one of Identity's console routes through Core, on the
// console's cookie, or its stored session where it keeps one.
export async function identityJSON<T>(path: string, body?: unknown): Promise<T> {
  const t = consoleToken();
  const res = await fetch(path, {
    method: "POST",
    credentials: "same-origin",
    headers: { "X-Console-Request": "1", "Content-Type": "application/json", ...(t ? { Authorization: `Bearer ${t}` } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const out = await res.json().catch(() => null);
  if (!res.ok) {
    const err = new Error(out && out.error ? out.error : `request failed (${res.status})`) as Error & { code?: string };
    err.code = out?.code;
    throw err;
  }
  return out as T;
}

async function adminPost(path: string, retried = false): Promise<void> {
  const res = await fetch(path, {
    method: "POST",
    headers: authHeaders(),
    credentials: "same-origin",
  });
  let body: any = null;
  try {
    body = await res.json();
  } catch {
    /* no body */
  }
  if (!res.ok) {
    if (!retried && needsStepUp(res, body) && (await askStepUp())) return adminPost(path, true);
    const msg = body && body.error ? body.error : `request failed (${res.status})`;
    throw new Error(msg);
  }
}

export function resetBreaker(pluginID: string): Promise<void> {
  return adminPost(`/_core/admin/plugins/${encodeURIComponent(pluginID)}/reset-breaker`);
}

export function forceDeregister(pluginID: string): Promise<void> {
  return adminPost(`/_core/admin/plugins/${encodeURIComponent(pluginID)}/deregister`);
}

// ── Config store: plugin database connections ──────────────────────────────
// Every route is behind the dashboard session. A stored DSN never comes back
// from Core — only dsn_display, with the password replaced.

async function adminJSON<T>(method: string, path: string, body?: unknown, retried = false): Promise<T> {
  const res = await fetch(path, {
    method,
    credentials: "same-origin",
    headers: {
      ...authHeaders(),
      ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  let out: any = null;
  try {
    out = await res.json();
  } catch {
    /* no body */
  }
  if (!res.ok) {
    if (!retried && needsStepUp(res, out) && (await askStepUp())) return adminJSON<T>(method, path, body, true);
    let msg = out && out.error ? out.error : `request failed (${res.status})`;
    // A refusal that names what is in the way says so in the message.
    const details = (out?.still_on_shared ?? out?.failing) as string[] | undefined;
    if (Array.isArray(details) && details.length > 0) msg += `: ${details.join("; ")}`;
    const err = new Error(msg) as AdminError;
    err.code = out?.code;
    err.body = out;
    throw err;
  }
  return out as T;
}

// AdminError is what adminJSON throws: the message, and Core's code and body
// for a refusal the page can act on.
export type AdminError = Error & { code?: string; body?: any };

// The default row every plugin inherits from.
export const DEFAULT_PLUGIN = "*";

// null = inherit (from the default, or the built-in when the default is unset too).
export interface PoolSettings {
  max_open: number | null;
  max_idle: number | null;
  conn_max_lifetime_s: number | null;
  conn_max_idle_s: number | null;
}

export interface EffectivePool {
  max_open: number;
  max_idle: number;
  conn_max_lifetime_s: number;
  conn_max_idle_s: number;
}

export interface DBConfigRow {
  plugin: string;
  has_dsn: boolean;
  dsn_display: string;
  pool: PoolSettings;
  version: number;
  updated_at: string;
  updated_by: string;
}

export interface DBPluginView {
  name: string;
  registered: boolean;
  has_own_row: boolean;
  dsn_source: "own" | "default" | "";
  effective: EffectivePool;
  version: number;
  // What the plugin itself last reported on its heartbeat.
  running: "core" | "env" | "";
  running_version: number;
}

export interface DBConfigOverview {
  has_master_key: boolean;
  writable: boolean;
  rows: DBConfigRow[];
  plugins: DBPluginView[];
  total_max_open: number;
}

export type DSNAction = "keep" | "set" | "inherit";

export interface DBConfigInput {
  dsn_action: DSNAction;
  dsn?: string;
  pool: PoolSettings;
  note?: string;
  // Says the caller knows the save moves running plugins to another database.
  // Without it Core refuses such a save with confirm_switch_required.
  confirm_switch?: boolean;
}

export interface DBConfigVersion {
  version: number;
  plugin: string;
  action: "save" | "delete" | "rollback";
  has_dsn: boolean;
  dsn_display: string;
  pool: PoolSettings;
  note: string;
  saved_at: string;
  saved_by: string;
}

export interface ProbeResult {
  current_user: string;
  server_version: string;
  max_connections: number;
  reserved_connections: number;
  in_use: number;
  latency_ms: number;
}

export interface ProbeResponse {
  ok: boolean;
  error?: string;
  result?: ProbeResult;
}

const enc = encodeURIComponent;

export function fetchDBConfig(): Promise<DBConfigOverview> {
  return adminJSON("GET", "/_core/admin/db-config");
}

export function saveDBConfig(plugin: string, input: DBConfigInput): Promise<DBConfigRow> {
  return adminJSON("PUT", `/_core/admin/db-config/${enc(plugin)}`, input);
}

export function deleteDBConfig(plugin: string, confirmSwitch = false): Promise<void> {
  const q = confirmSwitch ? "?confirm_switch=true" : "";
  return adminJSON("DELETE", `/_core/admin/db-config/${enc(plugin)}${q}`);
}

// A save or remove that would move running plugins to another database is
// refused until confirmed: Core answers 400 confirm_switch_required and names
// the plugins. switchRefusal returns those names, or null for any other error.
export function switchRefusal(e: unknown): string[] | null {
  const err = e as AdminError;
  if (err?.code !== "confirm_switch_required") return null;
  const names = err.body?.affected_plugins;
  return Array.isArray(names) ? (names as string[]) : [];
}

export function fetchDBConfigHistory(plugin: string): Promise<DBConfigVersion[]> {
  return adminJSON("GET", `/_core/admin/db-config/${enc(plugin)}/history`);
}

export function rollbackDBConfig(plugin: string, version: number): Promise<DBConfigRow> {
  return adminJSON("POST", `/_core/admin/db-config/${enc(plugin)}/rollback`, { version });
}

export function testDBConfig(plugin: string, dsnAction: DSNAction, dsn?: string): Promise<ProbeResponse> {
  return adminJSON("POST", `/_core/admin/db-config/${enc(plugin)}/test`, { dsn_action: dsnAction, dsn });
}

export function fetchPostgres(): Promise<ProbeResponse> {
  return adminJSON("GET", "/_core/admin/postgres");
}

// ── Config store: protection limits ────────────────────────────────────────
// Durations are milliseconds. In a stored row null means inherit: from the
// default row, then Core's environment and CONFIG_FILE.

export interface ProtectionFields {
  rate_per_sec: number | null;
  rate_burst: number | null;
  tenant_rate_per_sec: number | null;
  tenant_rate_burst: number | null;
  bulkhead_max: number | null;
  cb_threshold: number | null;
  cb_reset_timeout_ms: number | null;
  request_timeout_ms: number | null;
}

export type ProtectionKey = keyof ProtectionFields;
export type ResolvedLimits = { [K in ProtectionKey]: number };

export interface ProtectionRow {
  plugin: string;
  limits: ProtectionFields;
  version: number;
  updated_at: string;
  updated_by: string;
}

export interface ProtectionView {
  plugin: string;
  registered: boolean;
  effective: ResolvedLimits;
  // Where each field comes from: the plugin's own name, "*" or "config".
  source: Record<ProtectionKey, string>;
  // What its instances run under now; null when it is not registered.
  running: ResolvedLimits | null;
  version: number;
}

export interface ProtectionOverview {
  writable: boolean;
  config: ResolvedLimits;
  rows: ProtectionRow[];
  default: ProtectionView;
  plugins: ProtectionView[];
}

export interface ProtectionVersion {
  version: number;
  plugin: string;
  action: "save" | "delete" | "rollback";
  limits: ProtectionFields;
  note: string;
  saved_at: string;
  saved_by: string;
}

export function fetchProtection(): Promise<ProtectionOverview> {
  return adminJSON("GET", "/_core/admin/protection");
}

export function saveProtection(plugin: string, limits: ProtectionFields, note: string): Promise<ProtectionView> {
  return adminJSON("PUT", `/_core/admin/protection/${enc(plugin)}`, { limits, note });
}

export function deleteProtection(plugin: string): Promise<ProtectionView> {
  return adminJSON("DELETE", `/_core/admin/protection/${enc(plugin)}`);
}

export function fetchProtectionHistory(plugin: string): Promise<ProtectionVersion[]> {
  return adminJSON("GET", `/_core/admin/protection/${enc(plugin)}/history`);
}

export function rollbackProtection(plugin: string, version: number): Promise<ProtectionView> {
  return adminJSON("POST", `/_core/admin/protection/${enc(plugin)}/rollback`, { version });
}

export interface AuditEntry {
  id: number;
  at: string;
  actor: string;
  action: string;
  target: string;
  detail: string;
}

export function fetchAudit(before?: number): Promise<AuditEntry[]> {
  const q = before ? `?limit=50&before=${before}` : "?limit=50";
  return adminJSON("GET", `/_core/admin/audit${q}`);
}

// ── Commands to a plugin ────────────────────────────────────────────────────
// Delivered on the plugin's next heartbeat (every ~15s), so a command shows
// as pending until then.

export type CommandKind = "restart" | "reload";

export interface PluginCommand {
  id: number;
  plugin: string;
  kind: CommandKind;
  state: "pending" | "delivered" | "done" | "failed" | "superseded" | "expired";
  result: string;
  requested_at: string;
  requested_by: string;
  delivered_at?: string;
  finished_at?: string;
}

export function queueCommand(plugin: string, kind: CommandKind): Promise<PluginCommand> {
  return adminJSON("POST", `/_core/admin/commands/${enc(plugin)}`, { kind });
}

export function fetchCommands(plugin: string): Promise<PluginCommand[]> {
  return adminJSON("GET", `/_core/admin/commands/${enc(plugin)}?limit=5`);
}

// ── Plugin settings ─────────────────────────────────────────────────────────
// Declared by each plugin in its manifest; Core renders and validates from
// the declaration and knows nothing else about them.

export interface SettingView {
  key: string;
  type: "string" | "int" | "bool" | "duration" | "time" | "url" | "enum" | "";
  default?: string;
  description?: string;
  enum?: string[];
  secret?: boolean;
  set_once?: boolean;
  // Bounds and meaning, from the plugin's code: Core enforces them.
  min?: string;
  max?: string;
  allowed?: string[];
  unit?: string;
  // "security": a change the unsafe way ("safer" says which way is safe)
  // waits for a second admin.
  risk?: "security" | "";
  safer?: "lower" | "higher" | "";
  // The plugin applies a change without a restart.
  live?: boolean;
  value: string;
  set: boolean;
  updated_at?: string;
  updated_by?: string;
  from_env: boolean;
}

export interface SettingRevert {
  plugin: string;
  key: string;
  revert_at: string;
  version: number;
}

export interface PluginSettings {
  plugin: string;
  registered: boolean;
  settings: SettingView[];
  undeclared: { key: string; value: string }[];
  version: number;
  running_version: number;
  loads_settings: boolean;
  reverts: SettingRevert[];
}

export interface SettingChange {
  version: number;
  key: string;
  value: string | null;
  // What the key held before this change (null: unset, or a secret).
  previous: string | null;
  secret: boolean;
  cleared: boolean;
  note: string;
  saved_at: string;
  saved_by: string;
}

export function fetchSettings(): Promise<PluginSettings[]> {
  return adminJSON("GET", "/_core/admin/settings");
}

// A save or restore that would weaken security is not applied: it comes back
// as a request (pending) for a second admin.
export interface SettingsSaveResult {
  version?: number;
  pending?: number;
  lowers?: string[];
  message?: string;
}

export function saveSettings(
  plugin: string,
  values: Record<string, string | null>,
  note: string,
  confirm: string[] = [],
  temporary = "",
): Promise<SettingsSaveResult> {
  return adminJSON("PUT", `/_core/admin/settings/${enc(plugin)}`, { values, note, confirm, temporary });
}

export function restoreSetting(plugin: string, version: number, note: string): Promise<SettingsSaveResult> {
  return adminJSON("POST", `/_core/admin/settings/${enc(plugin)}/restore`, { version, note });
}

export interface SettingsRequest {
  id: number;
  plugin: string;
  // null for a secret: its value is never shown.
  values: Record<string, string | null>;
  cleared: string[];
  secret: string[];
  lowers: string[];
  note: string;
  temporary_s?: number;
  requested_by: string;
  requested_user: string;
  requested_at: string;
  expires_at: string;
  status: string;
}

export function fetchSettingsRequests(): Promise<{ requests: SettingsRequest[]; you: string }> {
  return adminJSON("GET", "/_core/admin/settings-requests");
}

export function decideSettingsRequest(id: number, approve: boolean): Promise<{ status: string; version: number }> {
  return adminJSON("POST", `/_core/admin/settings-requests/${id}/${approve ? "approve" : "reject"}`, {});
}

export function fetchSettingsHistory(plugin: string): Promise<SettingChange[]> {
  return adminJSON("GET", `/_core/admin/settings/${enc(plugin)}/history`);
}

// ── API keys per plugin ─────────────────────────────────────────────────────

export interface PluginKey {
  id: number;
  plugin: string;
  hint: string;
  created_at: string;
  created_by: string;
  last_used_at?: string;
  revoked_at?: string;
  revoked_by?: string;
}

export interface PluginKeysView {
  plugin: string;
  registered: boolean;
  auth: "own" | "shared" | "";
  keys: PluginKey[];
  internal_calls?: Record<string, number>;
}

export function fetchKeys(): Promise<{ accept_shared: boolean; plugins: PluginKeysView[] }> {
  return adminJSON("GET", "/_core/admin/keys");
}

export function issueKey(plugin: string): Promise<{ key: string; issued: PluginKey }> {
  return adminJSON("POST", `/_core/admin/keys/${enc(plugin)}`);
}

export function revokeKey(plugin: string, id: number): Promise<void> {
  return adminJSON("DELETE", `/_core/admin/keys/${enc(plugin)}/${id}`);
}

export function setSharedKey(accept: boolean, force = false): Promise<{ accept_shared: boolean }> {
  return adminJSON("PUT", "/_core/admin/shared-key", { accept, force });
}

// ── Header signing ──────────────────────────────────────────────────────────

export interface SigningKeyInfo {
  kid: string;
  created_at: string;
  previous_kid?: string;
  grace_until?: string;
}

export interface SigningPluginView {
  plugin: string;
  mode: "" | "report" | "enforce";
  verified: number;
  failed: number;
  last_failure?: string;
  verifies: boolean;
}

export interface HeaderSigningView {
  mode: "report" | "enforce";
  signing: boolean;
  persisted: boolean;
  key?: SigningKeyInfo;
  plugins: SigningPluginView[];
}

export function fetchHeaderSigning(): Promise<HeaderSigningView> {
  return adminJSON("GET", "/_core/admin/header-signing");
}

export function setHeaderSigningMode(mode: "report" | "enforce", force = false): Promise<{ mode: string }> {
  return adminJSON("PUT", "/_core/admin/header-signing/mode", { mode, force });
}

export function rotateHeaderSigningKey(): Promise<{ key: SigningKeyInfo }> {
  return adminJSON("POST", "/_core/admin/header-signing/rotate");
}

// ── Browser origins (CORS) ──────────────────────────────────────────────────

export interface CORSView {
  // Fixed by the deployment (CORS_ALLOWED_ORIGINS); not removable here.
  env: string[];
  // Saved on this dashboard.
  saved: string[];
  // What Core answers now; empty means no cross-origin browser access.
  effective: string[];
  // "*" is listed: any origin may read, never with credentials.
  any: boolean;
}

export function fetchCORS(): Promise<CORSView> {
  return adminJSON("GET", "/_core/admin/cors");
}

export function saveCORS(origins: string[]): Promise<CORSView> {
  return adminJSON("PUT", "/_core/admin/cors", { origins });
}

// ── Security headers (CSP, HSTS) ────────────────────────────────────────────

export interface CSPViolation {
  directive: string;
  blocked: string;
  page: string;
  sample?: string;
  count: number;
  first_seen: string;
  last_seen: string;
}

export interface SecurityHeadersView {
  csp_mode: "report" | "enforce" | "off";
  hsts: string;
  default_hsts: string;
  violations: CSPViolation[];
  dropped: number;
  // Violations reported in the last hour.
  recent: number;
}

export function fetchSecurityHeaders(): Promise<SecurityHeadersView> {
  return adminJSON("GET", "/_core/admin/security-headers");
}

export function saveSecurityHeaders(body: { csp_mode?: string; hsts?: string; force?: boolean }): Promise<SecurityHeadersView> {
  return adminJSON("PUT", "/_core/admin/security-headers", body);
}

export function clearCSPReports(): Promise<{ success: boolean }> {
  return adminJSON("DELETE", "/_core/admin/security-headers/reports");
}

// ── Address limits (flood guard) ────────────────────────────────────────────

export interface FloodGuardSettings {
  enabled: boolean;
  // Anonymous requests per second one address may keep up, and how many at once.
  rate: number;
  burst: number;
  // Wrong dashboard keys one address may send per login_window (e.g. "15m0s").
  login_failures: number;
  login_window: string;
}

export interface FloodRefusal {
  ip: string;
  asn?: number;
  asn_name?: string;
  kind: "requests" | "login";
  count: number;
  last: string;
}

export interface FloodGuardView {
  settings: FloodGuardSettings;
  defaults: FloodGuardSettings;
  refusals: FloodRefusal[];
  dropped: number;
  // Anonymous requests let through uncounted: they came through a proxy Core
  // was not told about (TRUSTED_PROXY_HOPS=0), so the address was the proxy's.
  unattributed: number;
  proxy_hops: number;
  asn_ranges_v4: number;
  asn_ranges_v6: number;
  your_ip: string;
  your_asn: number;
  your_asn_name: string;
}

export function fetchFloodGuard(): Promise<FloodGuardView> {
  return adminJSON("GET", "/_core/admin/flood-guard");
}

export function saveFloodGuard(body: FloodGuardSettings): Promise<{ settings: FloodGuardSettings }> {
  return adminJSON("PUT", "/_core/admin/flood-guard", body);
}

export function clearFloodRefusals(): Promise<{ success: boolean }> {
  return adminJSON("DELETE", "/_core/admin/flood-guard/refusals");
}

// ── Store snapshots ─────────────────────────────────────────────────────────

export interface StoreSnapshot {
  name: string;
  size: number;
  created_at: string;
  uploaded: boolean;
  uploaded_at?: string;
  environment?: string;
  // A name from before names carried the environment: never pruned.
  legacy?: boolean;
}

export interface SnapshotStatus {
  last_snapshot?: string;
  last_error?: string;
  last_upload?: string;
  last_upload_error?: string;
  remote_configured: boolean;
  remote?: string;
  interval: string;
  keep: number;
  // In every snapshot's name; pruning only ever touches this environment's.
  environment?: string;
}

export function fetchSnapshots(): Promise<{ status: SnapshotStatus; snapshots: StoreSnapshot[] }> {
  return adminJSON("GET", "/_core/admin/store/snapshots");
}

export function takeSnapshot(): Promise<StoreSnapshot> {
  return adminJSON("POST", "/_core/admin/store/snapshots");
}

// downloadSnapshot fetches with the session header — a plain link would carry
// none — and hands the browser the file.
export async function downloadSnapshot(name: string, retried = false): Promise<void> {
  const res = await fetch(`/_core/admin/store/snapshots/${enc(name)}`, {
    headers: authHeaders(),
    credentials: "same-origin",
  });
  if (!res.ok) {
    const body = await res.json().catch(() => null);
    if (!retried && needsStepUp(res, body) && (await askStepUp())) return downloadSnapshot(name, true);
    throw new Error(body && body.error ? body.error : `request failed (${res.status})`);
  }
  const url = URL.createObjectURL(await res.blob());
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

// ── Prometheus text-exposition parsing ──────────────────────────────────────
// /metrics is plain-text (no JSON endpoint exists for it), so we parse just
// the handful of metric families the dashboard cares about. Lines look like:
//   metric_name{label="value",...} 123.0
// Comments (#) and unrecognized metric names are skipped.

export interface MetricSample {
  labels: Record<string, string>;
  value: number;
}

export type MetricFamilies = Record<string, MetricSample[]>;

const TRACKED_METRICS = [
  "apicorex_requests_total",
  "apicorex_requests_rejected_total",
  "apicorex_requests_in_flight",
  "apicorex_plugins_registered",
];

const LINE_RE = /^(\w+)(\{([^}]*)\})?\s+([0-9.eE+-]+|NaN|\+Inf|-Inf)$/;
const LABEL_RE = /(\w+)="((?:[^"\\]|\\.)*)"/g;

export async function fetchMetrics(): Promise<MetricFamilies> {
  const res = await fetch("/metrics");
  if (!res.ok) throw new Error(`request failed (${res.status})`);
  const text = await res.text();

  const out: MetricFamilies = {};
  for (const line of text.split("\n")) {
    if (!line || line.startsWith("#")) continue;
    const m = LINE_RE.exec(line.trim());
    if (!m) continue;
    const [, name, , labelStr, valueStr] = m;
    if (!TRACKED_METRICS.includes(name)) continue;

    const labels: Record<string, string> = {};
    if (labelStr) {
      let lm: RegExpExecArray | null;
      LABEL_RE.lastIndex = 0;
      while ((lm = LABEL_RE.exec(labelStr))) {
        labels[lm[1]] = lm[2];
      }
    }
    const value = parseFloat(valueStr);
    if (Number.isNaN(value)) continue;

    (out[name] ??= []).push({ labels, value });
  }
  return out;
}

export function sumMetric(families: MetricFamilies, name: string): number {
  return (families[name] ?? []).reduce((n, s) => n + s.value, 0);
}
