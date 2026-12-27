import type { OwnerState } from "./owner/state";
import type { TeslaVcpSession } from "./tesla/vcp/session";

/** Worker bindings. Deployment vars come from wrangler.owner.jsonc, secrets from
 * `wrangler secret put` (see .dev.vars.example). Secrets are optional in the
 * type because every consumer must fail closed when one is missing. */
export interface Env {
  OWNER: DurableObjectNamespace<OwnerState>;
  TESLA_VCP: DurableObjectNamespace<TeslaVcpSession>;
  /** OAuth front door (src/oauth/): server-issued tokens, registered clients,
   * one-time approval tokens, and failed-passphrase counters. */
  OAUTH_KV: KVNamespace;

  TESLA_FLEET_BASE_URL: string;
  TESLA_AUTH_TOKEN_URL: string;
  TESLA_PUBLIC_KEY_PEM: string;
  DANGEROUS_COMMANDS_ENABLED: string;
  /** https origin (or base URL) Tesla redirects to: sign-in uses
   * `${OAUTH_REDIRECT_BASE}/callback`. */
  OAUTH_REDIRECT_BASE: string;
  /** Vehicle used when a tool gets no vehicle_id: a VIN or Fleet vehicle id.
   * Empty means "the account's only vehicle". */
  DEFAULT_VIN: string;
  /** Comma-separated redirect URIs allowed for OAuth clients beyond the
   * built-in Claude and loopback ones. */
  OAUTH_EXTRA_REDIRECT_URIS: string;
  /** Only the literal "false" removes scheduled expiry for approved OAuth sessions. */
  OAUTH_SESSION_EXPIRY_ENABLED?: string;
  /** "true" logs each webhook payload instead of sending it. */
  NOTIFY_DRY_RUN: string;
  /** Comma-separated audit actions and outcomes that notify; empty means all.
   * A denied row notifies regardless. Set in wrangler.owner.jsonc to use them. */
  NOTIFY_ACTIONS?: string;
  NOTIFY_OUTCOMES?: string;

  MCP_BEARER_TOKEN?: string;
  TESLA_CLIENT_ID?: string;
  TESLA_CLIENT_SECRET?: string;
  TESLA_COMMAND_PRIVATE_KEY_PKCS8_B64?: string;
  TOKEN_ENCRYPTION_KEY?: string;
  TESLA_BOOTSTRAP_REFRESH_TOKEN?: string;
  /** Passphrase the owner types on /authorize to approve a client. */
  OAUTH_ADMIN_PASSPHRASE?: string;
  /** Webhook for audited commands. Unset: no notifications. */
  NOTIFY_URL?: string;
  /** The full Authorization header value the webhook expects. */
  NOTIFY_AUTH?: string;
}
