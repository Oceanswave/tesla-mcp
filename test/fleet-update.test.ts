import { runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, describe, expect, it, vi } from "vitest";
import { bytesToBase64 } from "../src/bytes";
import type { OwnerState } from "../src/owner/state";
import { FleetClient } from "../src/tesla/fleet";
import { ENERGY_SITE_ID, FakeTesla, FLEET } from "./helpers/fake-tesla";
import { connect, type ToolResult } from "./helpers/mcp";

afterEach(() => {
  vi.restoreAllMocks();
});

async function fixture(dangerous = false) {
  const tesla = new FakeTesla();
  tesla.install();
  const { client, owner } = await connect(dangerous ? { DANGEROUS_COMMANDS_ENABLED: "true" } : {});
  const call = (name: string, args: Record<string, unknown> = {}) =>
    client.callTool({ name, arguments: args }) as Promise<ToolResult>;
  return { tesla, client, owner, call, base: `/api/1/vehicles/${tesla.vin}` };
}

describe("Fleet vehicle discovery and history", () => {
  it("reports restricted location sharing and refuses a location request locally", async () => {
    const { tesla, client, call } = await fixture();
    tesla.hidePrivate = true;
    expect((await call("tesla_vehicles_list")).structuredContent?.vehicles).toMatchObject([
      { locationRestricted: true },
    ]);
    const denied = await call("tesla_vehicle_data", { endpoints: ["charge_state", "location_data"] });
    expect(denied.structuredContent).toMatchObject({
      error: "forbidden",
      summary: expect.stringMatching(/disabled location sharing/),
    });
    expect(tesla.fleetRequests).toHaveLength(1);
    expect((await call("tesla_vehicle_data", { endpoints: ["charge_state"] })).isError).toBeFalsy();
    await client.close();
  });
  it("uses only consecutive pages, deduplicates overlapping results and keeps exact ids", async () => {
    const cars = [new FakeTesla(), new FakeTesla()];
    const records = cars.map((car) => ({ id_s: car.vehicleId, vin: car.vin, state: "asleep" }));
    const urls: string[] = [];
    const fleet = new FleetClient(FLEET, async (input) => {
      urls.push(String(input));
      const first = urls.length === 1;
      return Response.json({ response: first ? records.slice(0, 1) : records, pagination: { next: first ? 2 : null } });
    });
    const vehicles = await fleet.listVehicles(crypto.randomUUID());
    expect(vehicles.map((car) => car.id)).toEqual(cars.map((car) => car.vehicleId));
    expect(urls).toEqual([`${FLEET}/api/1/vehicles`, `${FLEET}/api/1/vehicles?page=2`]);
  });
  it.each([1, 3, "https://elsewhere.example/", "2"])("rejects a nonconsecutive next page %s", async (next) => {
    const fetcher = vi.fn(async () => Response.json({ response: [], pagination: { next } }));
    const fleet = new FleetClient(FLEET, fetcher);
    await expect(fleet.listVehicles(crypto.randomUUID())).rejects.toMatchObject({ code: "bad_response" });
    expect(fetcher).toHaveBeenCalledTimes(1);
  });
  it("does not trust a different VIN returned for an individual vehicle", async () => {
    const tesla = new FakeTesla();
    const fleet = new FleetClient(FLEET, async () =>
      Response.json({ response: { id_s: tesla.vehicleId, vin: tesla.vin, state: "online" } }),
    );
    await expect(fleet.getVehicle(crypto.randomUUID(), new FakeTesla().vin)).rejects.toMatchObject({
      code: "bad_response",
    });
  });
  it("preserves empty intermediate pages, 64-bit visit ids, and nullable totals while asleep", async () => {
    const { tesla, client, call, base } = await fixture();
    tesla.state = "asleep";
    const pagination = { previous: 1, next: 3, current: 2, per_page: 5, count: null, pages: null };
    tesla.respond("GET", `${base}/service_history`, JSON.stringify({ response: [], pagination }));
    const page = await call("tesla_vehicle_service_history", { page: 2, per_page: 5 });
    expect(page.structuredContent).toMatchObject({ data: [], pagination, vehicleId: tesla.vehicleId });
    expect(tesla.fleetRequests.at(-1)?.search).toBe("?page=2&per_page=5");
    const id = "9007199254740993";
    tesla.respond(
      "GET",
      `${base}/service_history/${id}`,
      '{"response":{"service_visit_id":9007199254740993,"cost":null}}',
    );
    const visit = await call("tesla_vehicle_service_history_visit", { service_visit_id: id });
    expect(visit.structuredContent?.data).toEqual({ service_visit_id: id, cost: null });
    expect((await call("tesla_vehicle_info")).structuredContent?.data).toMatchObject({
      vin: tesla.vin,
      state: "asleep",
    });
    expect(tesla.fleetRequests.every((req) => req.method === "GET")).toBe(true);
    await client.close();
  });
  it("validates page sizes and path identifiers before any fetch", async () => {
    const { tesla, client, call } = await fixture();
    for (const [name, args] of [
      ["tesla_vehicle_service_history", { per_page: 51 }],
      ["tesla_vehicle_share_invites_list", { per_page: 26 }],
      ["tesla_vehicle_service_history_visit", { service_visit_id: "../visits" }],
      ["tesla_account_charging_invoice", { content_id: "%2f../other" }],
    ] as const) {
      expect((await call(name, args)).isError, name).toBe(true);
    }
    expect(tesla.requests).toHaveLength(0);
    await client.close();
  });
  it("keeps explicit false and zero values and forwards invitation page filters", async () => {
    const { tesla, client, call, base } = await fixture();
    for (const [name, path, params] of [
      ["tesla_vehicle_release_notes", "/release_notes", { staged: false, language: 0 }],
      ["tesla_vehicle_nearby_charging_sites", "/nearby_charging_sites", { count: 5, radius: 20, detail: false }],
      ["tesla_vehicle_share_invites_list", "/invitations", { page: 2, per_page: 25 }],
    ] as const) {
      tesla.respond("GET", base + path, []);
      expect((await call(name, params)).isError, name).toBeFalsy();
      expect(tesla.fleetRequests.at(-1)).toMatchObject({
        method: "GET",
        path: base + path,
        search: `?${new URLSearchParams(Object.entries(params).map(([key, value]) => [key, String(value)])).toString()}`,
      });
    }
    await client.close();
  });
  it("explains missing ownership dates, unknown visits and absent cached snapshots", async () => {
    const { tesla, client, call, base } = await fixture();
    tesla.respond("GET", `${base}/service_history`, {}, 403);
    tesla.respond("GET", `${base}/service_history/1`, {}, 404);
    tesla.respond("GET", `${base}/vehicle_data_cached`, {}, 404);
    expect((await call("tesla_vehicle_service_history")).structuredContent?.summary).toMatch(/ownership start date/);
    expect(
      (await call("tesla_vehicle_service_history_visit", { service_visit_id: 1 })).structuredContent?.summary,
    ).toMatch(/service visit/);
    expect((await call("tesla_vehicle_data_cached")).structuredContent?.summary).toMatch(/cached data/);
    await client.close();
  });
});

describe("charging history", () => {
  const path = "/api/1/dx/charging/history";
  const tool = "tesla_vehicle_charging_history";
  it.each(["bare", "wrapped"])(
    "accepts a %s DX page, exposes totals and orders this page by actual instant",
    async (shape) => {
      const { tesla, client, call } = await fixture();
      const body = {
        data: [
          { chargeStartDateTime: "2026-01-01T08:00:00+03:00", sessionId: 1 },
          { chargeStartDateTime: "2026-01-01T07:00:00Z", sessionId: 2 },
        ],
        totalResults: 5,
      };
      tesla.respond("GET", path, JSON.stringify(shape === "bare" ? body : { response: body }));
      const reply = await call(tool, {
        page: 2,
        page_size: 2,
        end_time: "2026-02-01T00:00:00Z",
        sort_by: "chargeStartDateTime",
        sort_order: "DESC",
      });
      expect(reply.structuredContent).toMatchObject({
        data: { data: [{ sessionId: 2 }, { sessionId: 1 }], totalResults: 5 },
        pagination: { current: 2, previous: 1, next: 3, per_page: 2, count: 5, pages: 3 },
      });
      const filters = new URLSearchParams(tesla.fleetRequests.at(-1)?.search);
      expect(Object.fromEntries(filters)).toEqual({
        vin: tesla.vin,
        startTime: "1970-01-01T00:00:00Z",
        endTime: "2026-02-01T00:00:00Z",
        pageNo: "2",
        pageSize: "2",
      });
      await client.close();
    },
  );
  it("sorts billed energy without counting tier usage twice or treating time as energy", async () => {
    const { tesla, client, call } = await fixture();
    tesla.respond("GET", path, {
      data: [
        {
          sessionId: 1,
          fees: [
            { feeType: "CHARGING", uom: "kwh", usageBase: 12, usageTier2: 9 },
            { feeType: "IDLE", uom: "minutes", usageBase: 40 },
          ],
        },
        { sessionId: 2, fees: [{ feeType: "CHARGING", uom: "minutes", usageBase: 29 }] },
        { sessionId: 3, fees: [{ feeType: "CHARGING", uom: "kWh", usageBase: 16 }] },
      ],
    });
    const reply = await call(tool, { sort_by: "totalEnergyDispensed" });
    expect(reply.structuredContent).toMatchObject({
      data: { data: [{ sessionId: 3 }, { sessionId: 1 }, { sessionId: 2 }] },
      pagination: { current: 1, next: null, count: null },
    });
    await client.close();
  });
  it("preserves large session identifiers, handles empty windows and rejects malformed pages", async () => {
    const { tesla, client, call } = await fixture();
    tesla.respond("GET", path, '{"data":[{"sessionId":9007199254740993}],"totalResults":1}');
    expect((await call(tool)).structuredContent?.data).toMatchObject({ data: [{ sessionId: "9007199254740993" }] });
    tesla.respond("GET", path, '{"data":null,"totalResults":0}');
    expect((await call(tool)).structuredContent).toMatchObject({
      data: { data: [], totalResults: 0 },
      pagination: { next: null, count: 0 },
    });
    for (const malformed of [
      { data: null },
      { data: null, totalResults: 1 },
      { data: [1] },
      { data: [], totalResults: -1 },
      { response: null, data: [] },
      { error: "failed", data: [] },
    ]) {
      tesla.respond("GET", path, JSON.stringify(malformed));
      expect((await call(tool)).structuredContent).toMatchObject({
        error: "tesla_unavailable",
        reason: "bad_response",
      });
    }
    tesla.respond("GET", "/api/1/users/me", '{"data":[],"totalResults":0}');
    expect((await call("tesla_account_me")).structuredContent?.error).toBe("tesla_unavailable");
    await client.close();
  });
  it("rejects reversed windows before requesting any history", async () => {
    const { tesla, client, call } = await fixture();
    const reply = await call(tool, { start_time: "2026-01-01T00:00:00-08:00", end_time: "2026-01-01T07:30:00Z" });
    expect(reply.structuredContent?.error).toBe("invalid_request");
    expect(tesla.fleetRequests.some((request) => request.path === path)).toBe(false);
    await client.close();
  });
});

describe("charging invoices", () => {
  const path = "/api/1/dx/charging/invoice/abc-123";
  const invoice = new TextEncoder().encode(`%PDF-1.7\n${" ".repeat(9000)}\n%%EOF`);
  it.each(["application/pdf", "application/json"])(
    "embeds bounded %s invoices without duplicating bytes in text",
    async (type) => {
      const { tesla, client, call } = await fixture();
      const blob = bytesToBase64(invoice);
      tesla.rest.set(`GET ${path}`, () =>
        type === "application/pdf"
          ? new Response(invoice, { headers: { "Content-Type": type } })
          : Response.json({ response: blob }),
      );
      const reply = await call("tesla_account_charging_invoice", { content_id: "abc-123" });
      expect(reply.structuredContent?.data).toEqual({ mimeType: "application/pdf", bytes: invoice.length });
      expect(reply.content[1]).toEqual({
        type: "resource",
        resource: { uri: "tesla-mcp://invoices/abc-123.pdf", mimeType: "application/pdf", blob },
      });
      expect(JSON.stringify(reply.content[0])).not.toContain(blob);
      expect(tesla.fleetRequests).toHaveLength(1);
      await client.close();
    },
  );
  it("verifies the PDF signature even under the schema's JSON content type", async () => {
    const fleet = new FleetClient(
      FLEET,
      async () => new Response(invoice, { headers: { "Content-Type": "application/json" } }),
    );
    const response = await fleet.call(crypto.randomUUID(), { method: "GET", path, format: "pdf" });
    expect(response.pdf).toEqual(invoice);
  });
  it("rejects non-PDF responses and enforces the byte limit even without a length header", async () => {
    for (const create of [
      () => new Response("<html>not an invoice</html>"),
      () => Response.json({ response: btoa("not a PDF") }),
      () =>
        new Response(
          new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(invoice);
              controller.enqueue(new Uint8Array(2 * 1024 * 1024));
              controller.close();
            },
          }),
        ),
    ]) {
      const fleet = new FleetClient(FLEET, async () => create());
      await expect(fleet.call(crypto.randomUUID(), { method: "GET", path, format: "pdf" })).rejects.toMatchObject({
        code: "bad_response",
      });
    }
  });
});

describe("Fleet command acknowledgments", () => {
  it("requires both gates, never audits a redemption code and invalidates vehicle membership", async () => {
    const { tesla, client, owner, call } = await fixture(true);
    const code = crypto.randomUUID();
    const tool = "tesla_account_share_invite_redeem";
    expect((await call(tool, { code })).structuredContent?.error).toBe("confirmation_required");
    expect((await call(tool, { code, confirm: true, dryRun: true })).structuredContent?.dryRun).toBe(true);
    expect((await call(tool, { code, confirm: true })).structuredContent?.error).toBe("dangerous_disabled");
    expect(tesla.requests).toHaveLength(0);
    await runInDurableObject(owner, (instance: OwnerState) => {
      Object.assign(instance, { env: { ...env, DANGEROUS_COMMANDS_ENABLED: "true" } });
    });
    expect((await call("tesla_vehicle_share_invite_create", { confirm: true })).isError).toBeFalsy();
    tesla.respond("POST", "/api/1/invitations/redeem", { vin: tesla.vin, vehicle_id_s: tesla.vehicleId });
    const result = await call(tool, { code, confirm: true });
    expect(result.isError).toBeFalsy();
    expect(tesla.fleetRequests.at(-1)?.body === JSON.stringify({ code })).toBe(true);
    expect(JSON.stringify([result, await owner.auditRecent(10)]).includes(code)).toBe(false);
    await call("tesla_vehicle_info");
    expect(tesla.fleetRequests.filter((r) => r.path === "/api/1/vehicles")).toHaveLength(2);
    await client.close();
  });
  it("sends each Fleet-only command once with the documented values", async () => {
    const { tesla, client, call, base } = await fixture();
    for (const [name, args, path, body] of [
      [
        "tesla_steering_wheel_auto_heat_set",
        { on: false },
        "remote_auto_steering_wheel_heat_climate_request",
        { on: false },
      ],
      [
        "tesla_steering_wheel_heater_set_level",
        { level: "low" },
        "remote_steering_wheel_heat_level_request",
        { level: 1 },
      ],
      [
        "tesla_steering_wheel_heater_set_level",
        { level: "high" },
        "remote_steering_wheel_heat_level_request",
        { level: 3 },
      ],
      [
        "tesla_steering_wheel_heater_set_level",
        { level: "off" },
        "remote_steering_wheel_heat_level_request",
        { level: 0 },
      ],
      ["tesla_sunroof_stop", {}, "sun_roof_control", { state: "stop" }],
    ] as const) {
      expect((await call(name, { ...args, confirm: true })).isError, name).toBeFalsy();
      expect(tesla.fleetRequests.at(-1)).toMatchObject({
        method: "POST",
        path: `${base}/command/${path}`,
        body: JSON.stringify(body),
      });
    }
    expect(tesla.fleetRequests.filter((r) => r.method === "POST")).toHaveLength(5);
    await client.close();
  });
  it("distinguishes malformed, rejected, and accepted energy changes", async () => {
    const { tesla, client, call } = await fixture();
    for (const [response, reason] of [
      [false, "command_rejected"],
      [{ result: false }, "command_rejected"],
      [{ code: 400 }, "command_rejected"],
      [{}, "status_unknown"],
      [{ response: { code: 204 } }, undefined],
    ] as const) {
      tesla.respond("POST", `/api/1/energy_sites/${ENERGY_SITE_ID}/backup`, response);
      const reply = await call("tesla_energy_set_backup_reserve", { percent: 30, confirm: true });
      expect(reply.structuredContent?.reason).toBe(reason);
      expect(Boolean(reply.isError)).toBe(reason !== undefined);
    }
    await client.close();
  });
  it("does not report an unknown outcome when discovery fails before a change", async () => {
    const { tesla, client, call } = await fixture();
    tesla.fleetOverrides.push({ path: /\/vehicles$/, status: 502 });
    const reply = await call("tesla_sunroof_stop", { confirm: true });
    expect(reply.structuredContent?.error).toBe("tesla_unavailable");
    expect(tesla.fleetRequests.every((req) => req.method === "GET")).toBe(true);
    await client.close();
  });
  it("avoids unnecessary OAuth refreshes on mobile access and account errors", async () => {
    const { tesla, client, call, base } = await fixture();
    for (const [status, expected] of [
      [401, "remote_access_required"],
      [402, "payment_required"],
      [421, "incorrect_region"],
      [423, "account_locked"],
    ] as const) {
      tesla.respond("GET", `${base}/service_history`, '{"error":"mobile_access_disabled"}', status);
      expect((await call("tesla_vehicle_service_history")).structuredContent?.error).toBe(expected);
    }
    expect(tesla.tokenRequests).toHaveLength(1);
    await client.close();
  });
});
