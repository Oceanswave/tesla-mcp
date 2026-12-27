// Tesla Fleet API (REST) calls. Signed vehicle commands go through
// TeslaVcpSession. This module handles JSON and charging invoice PDFs.

import { bytesFromBase64 } from "../bytes";
import { USER_AGENT } from "../version";
import type { FleetRequest } from "./endpoints";
import {
  defaultFetch,
  type FetchFn,
  fetchUpstream,
  mobileAccessDisabled,
  readBoundedBytes,
  readBoundedText,
} from "./http";
import { validVIN } from "./vcp/protocol";
import { validFleetBaseUrl } from "./vcp/session";

const FLEET_TIMEOUT_MS = 20_000;
const MAX_FLEET_BODY_BYTES = 262_144;
const MAX_INVOICE_BYTES = 2 * 1024 * 1024;
const MAX_VEHICLE_PAGES = 25;

export type FleetReply = { data: unknown; pagination?: Record<string, unknown>; pdf?: Uint8Array };

export type FleetErrorCode =
  | "unauthorized"
  | "remote_access_required"
  | "incorrect_region"
  | "payment_required"
  | "account_locked"
  | "forbidden"
  | "vehicle_unavailable"
  | "not_found"
  | "rate_limited"
  | "invalid_request"
  | "not_supported"
  | "upstream_error"
  | "bad_response";

export class FleetError extends Error {
  constructor(
    readonly code: FleetErrorCode,
    readonly status: number | null,
  ) {
    super(`tesla_fleet_${code}${status === null ? "" : `_${status}`}`);
    this.name = "FleetError";
  }
}

export type VehicleSummary = {
  id: string;
  vin: string;
  displayName: string | null;
  state: string;
  locationRestricted?: true;
};

function record(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
}

function shortString(value: unknown, max: number): string | null {
  return typeof value === "string" && value.length <= max ? value : null;
}

export function validVehicleId(value: unknown): value is string {
  return typeof value === "string" && /^\d{1,20}$/.test(value);
}

function parseVehicle(value: unknown): VehicleSummary {
  const vehicle = record(value);
  const id =
    vehicle?.id_s ??
    (typeof vehicle?.id === "string" || Number.isSafeInteger(vehicle?.id) ? String(vehicle?.id) : null);
  const vin = shortString(vehicle?.vin, 17);
  const state = shortString(vehicle?.state, 32);
  if (!vehicle || !validVehicleId(id) || !validVIN(vin) || !state) {
    throw new FleetError("bad_response", null);
  }
  return {
    id,
    vin,
    displayName: shortString(vehicle.display_name, 128),
    state,
    ...(record(vehicle.granular_access)?.hide_private === true ? { locationRestricted: true as const } : {}),
  };
}

export class FleetClient {
  private readonly baseUrl: string;

  constructor(
    baseUrl: string,
    private readonly fetchFn: FetchFn = defaultFetch,
  ) {
    this.baseUrl = validFleetBaseUrl(baseUrl);
  }

  async listVehicles(accessToken: string): Promise<VehicleSummary[]> {
    // An incomplete list could choose the wrong default vehicle. Only follow
    // consecutive numeric pages on our own fixed path, never a response URL.
    const vehicles = new Map<string, VehicleSummary>();
    for (let page = 1; page <= MAX_VEHICLE_PAGES; page++) {
      const path = page === 1 ? "/api/1/vehicles" : `/api/1/vehicles?page=${page}`;
      const { data, pagination } = await this.request(accessToken, "GET", path);
      if (!Array.isArray(data) || data.length > 100) throw new FleetError("bad_response", null);
      for (const entry of data) {
        const vehicle = parseVehicle(entry);
        const previous = vehicles.get(vehicle.id);
        if (previous && previous.vin !== vehicle.vin) throw new FleetError("bad_response", null);
        if (previous?.locationRestricted) vehicle.locationRestricted = true;
        vehicles.set(vehicle.id, vehicle);
      }
      if (!pagination || pagination.next === null) return [...vehicles.values()];
      if (pagination.next !== page + 1) throw new FleetError("bad_response", null);
    }
    throw new FleetError("bad_response", null);
  }

  async getVehicle(accessToken: string, vin: string): Promise<VehicleSummary> {
    const vehicle = parseVehicle((await this.request(accessToken, "GET", this.vehiclePath(vin))).data);
    if (vehicle.vin !== vin) throw new FleetError("bad_response", null);
    return vehicle;
  }

  /** Never wakes the car: Fleet answers 408 when it is asleep. Location is
   * not requested. */
  async vehicleData(accessToken: string, vin: string): Promise<Record<string, unknown>> {
    const endpoints = encodeURIComponent("charge_state;climate_state;vehicle_state");
    const data = record(
      (await this.request(accessToken, "GET", `${this.vehiclePath(vin)}/vehicle_data?endpoints=${endpoints}`)).data,
    );
    if (!data) throw new FleetError("bad_response", null);
    return data;
  }

  async wakeUp(accessToken: string, vin: string): Promise<{ state: string }> {
    const response = record((await this.request(accessToken, "POST", `${this.vehiclePath(vin)}/wake_up`)).data);
    const state = shortString(response?.state, 32);
    if (!state) throw new FleetError("bad_response", null);
    return { state };
  }

  private vehiclePath(vin: string): string {
    if (!validVIN(vin)) throw new FleetError("not_found", null);
    return `/api/1/vehicles/${vin}`;
  }

  /** One allowlisted endpoint call, keeping page metadata and attachments. */
  async call(accessToken: string, request: FleetRequest): Promise<FleetReply> {
    if (!request.path.startsWith("/api/1/")) throw new FleetError("not_found", null);
    return this.request(accessToken, request.method, request.path, request.body, request.format);
  }

  private async request(
    accessToken: string,
    method: FleetRequest["method"],
    path: string,
    body: Record<string, unknown> = {},
    format?: FleetRequest["format"],
  ): Promise<FleetReply> {
    let response: Response;
    try {
      response = await fetchUpstream(
        this.fetchFn,
        `${this.baseUrl}${path}`,
        {
          method,
          headers: {
            Authorization: `Bearer ${accessToken}`,
            "User-Agent": USER_AGENT,
            Accept: format === "pdf" ? "application/pdf, application/json" : "application/json",
            "Content-Type": "application/json",
          },
          ...(method === "POST" ? { body: JSON.stringify(body) } : {}),
        },
        FLEET_TIMEOUT_MS,
      );
    } catch {
      throw new FleetError("upstream_error", null);
    }
    if (response.status !== 200 && !(method === "POST" && response.status === 201)) {
      const status = response.status;
      if (status === 401)
        throw new FleetError(
          (await mobileAccessDisabled(response)) ? "remote_access_required" : "unauthorized",
          status,
        );
      await response.body?.cancel().catch(() => {});
      if (status === 402) throw new FleetError("payment_required", status);
      if (status === 403) throw new FleetError("forbidden", status);
      if (status === 404) throw new FleetError("not_found", status);
      if (status === 408) throw new FleetError("vehicle_unavailable", status);
      if (status === 421) throw new FleetError("incorrect_region", status);
      if (status === 423) throw new FleetError("account_locked", status);
      if (status === 429) throw new FleetError("rate_limited", status);
      if (status === 400 || status === 422) throw new FleetError("invalid_request", status);
      if (status === 412 || status === 501) throw new FleetError("not_supported", status);
      throw new FleetError("upstream_error", status);
    }
    let parsed: unknown;
    try {
      if (format === "pdf") return await readInvoice(response);
      parsed = JSON.parse(quoteFleetIds(await readBoundedText(response, MAX_FLEET_BODY_BYTES)));
    } catch {
      throw new FleetError("bad_response", null);
    }
    const envelope = record(parsed);
    if (!envelope || !("response" in envelope) || envelope.error) throw new FleetError("bad_response", null);
    const pagination = record(envelope.pagination);
    if (envelope.pagination != null && !pagination) throw new FleetError("bad_response", null);
    return { data: envelope.response, ...(pagination ? { pagination } : {}) };
  }
}

/** Keep site ids as strings and preserve large Fleet record ids before
 * JSON.parse would silently round them. Never rewrite quoted string data. */
function quoteFleetIds(text: string): string {
  return text.replace(
    /("(?:energy_site_id|id|service_visit_id|share_user_id)"\s*:\s*)(\d+)(?=\s*[,}])/g,
    (whole, key: string, value: string) =>
      key.startsWith('"energy_site_id"') || value.length >= 16 ? `${key}"${value}"` : whole,
  );
}

/** Tesla documents raw PDF content. Some responses wrap it in the usual
 * JSON envelope. In either case cap bytes before building an MCP resource. */
async function readInvoice(response: Response): Promise<FleetReply> {
  let pdf: Uint8Array;
  if (response.headers.get("Content-Type")?.toLowerCase().startsWith("application/json")) {
    const limit = 4 * Math.ceil(MAX_INVOICE_BYTES / 3);
    const body = JSON.parse(await readBoundedText(response, limit + 1024));
    if (typeof body?.response !== "string" || body.error) throw new FleetError("bad_response", null);
    pdf = bytesFromBase64(body.response, limit);
  } else {
    pdf = await readBoundedBytes(response, MAX_INVOICE_BYTES);
  }
  if (pdf.byteLength > MAX_INVOICE_BYTES || new TextDecoder().decode(pdf.subarray(0, 5)) !== "%PDF-") {
    throw new FleetError("bad_response", null);
  }
  return { data: { mimeType: "application/pdf", bytes: pdf.byteLength }, pdf };
}

function num(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function bool(value: unknown): boolean | null {
  return typeof value === "boolean" ? value : null;
}

function str(value: unknown): string | null {
  return shortString(value, 64);
}

/** Pick the status fields the MCP tool reports. Location is never copied. */
export function summarizeVehicleData(data: Record<string, unknown>) {
  const charge = record(data.charge_state) ?? {};
  const climate = record(data.climate_state) ?? {};
  const vehicle = record(data.vehicle_state) ?? {};
  const open = (value: unknown): boolean | null => {
    const n = num(value);
    return n === null ? null : n !== 0;
  };
  return {
    locked: bool(vehicle.locked),
    doorsOpen: {
      driverFront: open(vehicle.df),
      passengerFront: open(vehicle.pf),
      driverRear: open(vehicle.dr),
      passengerRear: open(vehicle.pr),
    },
    frunkOpen: open(vehicle.ft),
    trunkOpen: open(vehicle.rt),
    windowsOpen: {
      driverFront: open(vehicle.fd_window),
      passengerFront: open(vehicle.fp_window),
      driverRear: open(vehicle.rd_window),
      passengerRear: open(vehicle.rp_window),
    },
    sentryMode: bool(vehicle.sentry_mode),
    odometerMiles: num(vehicle.odometer),
    batteryPercent: num(charge.battery_level),
    rangeMiles: num(charge.battery_range),
    chargingState: str(charge.charging_state),
    chargeLimitPercent: num(charge.charge_limit_soc),
    insideTempC: num(climate.inside_temp),
    outsideTempC: num(climate.outside_temp),
    climateOn: bool(climate.is_climate_on),
  };
}

export type VehicleStatusSummary = ReturnType<typeof summarizeVehicleData>;
