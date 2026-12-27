import { describe, expect, it } from "vitest";
import { LOCK_POLICY, type LockDeps, lockWithRetry } from "../src/owner/lock";
import type { SignedCommandResult, VcpErrorCode } from "../src/tesla/vcp/session";

const ok: SignedCommandResult = { ok: true };
// Mirrors the session: only vehicle_unavailable (408, exhausted transient
// faults) is reported as retryable.
const fail = (code: VcpErrorCode, retryable = code === "vehicle_unavailable"): SignedCommandResult => ({
  ok: false,
  error: { code, retryable, stage: `test_${code}` },
});

function deps(options: {
  states: (string | null)[];
  locks: SignedCommandResult[];
  locked?: boolean | null | (boolean | null)[];
  /** Simulated Tesla latency added to the clock on every call. */
  latencyMs?: number;
}) {
  const calls = { wake: 0, lock: 0, state: 0, isLocked: 0, slept: 0, clock: 0 };
  const latency = () => {
    calls.clock += options.latencyMs ?? 0;
  };
  const d: LockDeps = {
    getState: async () => {
      latency();
      calls.state++;
      return options.states.length > 1 ? (options.states.shift() ?? null) : (options.states[0] ?? null);
    },
    wake: async () => {
      latency();
      calls.wake++;
    },
    sendLock: async () => {
      latency();
      calls.lock++;
      return options.locks.shift() ?? fail("vehicle_unavailable");
    },
    isLocked: async () => {
      latency();
      calls.isLocked++;
      if (Array.isArray(options.locked)) return options.locked.shift() ?? null;
      return options.locked ?? null;
    },
    sleep: async (milliseconds) => {
      calls.slept += milliseconds;
      calls.clock += milliseconds;
    },
    now: () => calls.clock,
  };
  return { d, calls };
}

describe("lockWithRetry", () => {
  it("locks an online car with one command", async () => {
    const { d, calls } = deps({ states: ["online"], locks: [ok] });
    expect(await lockWithRetry(d, LOCK_POLICY)).toEqual({
      ok: true,
      detail: "locked",
      attempts: 1,
      woke: false,
      confirmed: false,
    });
    expect(calls.wake).toBe(0);
  });

  it("wakes an asleep car, waits for online, then locks", async () => {
    const { d, calls } = deps({ states: ["asleep", "asleep", "online"], locks: [ok] });
    expect(await lockWithRetry(d, LOCK_POLICY)).toEqual({
      ok: true,
      detail: "locked_after_wake",
      attempts: 1,
      woke: true,
      confirmed: false,
    });
    expect(calls.wake).toBe(1);
  });

  it("wakes and retries when the lock reports the car unavailable", async () => {
    const { d, calls } = deps({ states: ["online"], locks: [fail("vehicle_unavailable"), ok] });
    const outcome = await lockWithRetry(d, LOCK_POLICY);
    expect(outcome).toMatchObject({ ok: true, detail: "locked_after_wake", attempts: 2 });
    expect(calls.wake).toBe(1);
  });

  it("treats an already locked car as success", async () => {
    const { d } = deps({ states: ["online"], locks: [fail("command_rejected")], locked: true });
    expect(await lockWithRetry(d, LOCK_POLICY)).toMatchObject({ ok: true, detail: "already_locked" });
  });

  it("stops after four attempts and bounds each wake wait", async () => {
    const { d, calls } = deps({ states: ["asleep"], locks: [] });
    const outcome = await lockWithRetry(d, LOCK_POLICY);
    expect(outcome).toMatchObject({ ok: false, attempts: 4, woke: true });
    expect(calls.lock).toBe(4);
    // One wake before the first attempt and one between each attempt.
    expect(calls.wake).toBe(4);
    expect(calls.slept).toBe(4 * LOCK_POLICY.wakeTimeoutMs);
  });

  it("stops when the session reports a failure as not retryable", async () => {
    for (const code of ["session_unavailable", "service_unavailable", "command_rejected"] as const) {
      const { d, calls } = deps({ states: ["online"], locks: [fail(code, false), ok], locked: false });
      expect(await lockWithRetry(d, LOCK_POLICY)).toMatchObject({ ok: false, code, attempts: 1 });
      expect(calls.lock).toBe(1);
    }
  });

  it("retries a retryable failure that is not vehicle_unavailable", async () => {
    const { d, calls } = deps({ states: ["online"], locks: [fail("session_unavailable", true), ok] });
    expect(await lockWithRetry(d, LOCK_POLICY)).toMatchObject({ ok: true, detail: "locked", attempts: 2 });
    expect(calls.lock).toBe(2);
    expect(calls.wake).toBe(0);
  });

  it("never resends after an unknown outcome while the lock state stays unknown", async () => {
    const { d, calls } = deps({ states: ["online"], locks: [fail("status_unknown"), ok], locked: null });
    expect(await lockWithRetry(d, LOCK_POLICY)).toMatchObject({
      ok: false,
      code: "status_unknown",
      attempts: 1,
    });
    expect(calls.lock).toBe(1);
    // The first check plus three bounded re-polls.
    expect(calls.isLocked).toBe(4);
    expect(calls.slept).toBe(2_000 + 4_000 + 8_000);
  });

  it("counts an unknown outcome as success once a later poll shows the car locked", async () => {
    const { d, calls } = deps({ states: ["online"], locks: [fail("status_unknown")], locked: [null, null, true] });
    expect(await lockWithRetry(d, LOCK_POLICY)).toMatchObject({ ok: true, detail: "locked", attempts: 1 });
    expect(calls.lock).toBe(1);
    expect(calls.isLocked).toBe(3);
  });

  it("resends after an unknown outcome only when the car reports itself unlocked", async () => {
    const { d, calls } = deps({ states: ["online"], locks: [fail("status_unknown"), ok], locked: [false] });
    expect(await lockWithRetry(d, LOCK_POLICY)).toMatchObject({ ok: true, detail: "locked", attempts: 2 });
    expect(calls.lock).toBe(2);
  });

  it("does not retry faults a retry cannot fix", async () => {
    for (const code of ["pairing_required", "unauthorized", "remote_access_required", "rate_limited"] as const) {
      const { d, calls } = deps({ states: ["online"], locks: [fail(code)] });
      expect(await lockWithRetry(d, LOCK_POLICY)).toMatchObject({ ok: false, code, attempts: 1 });
      expect(calls.lock).toBe(1);
    }
  });

  it("stops starting new work once the time budget is spent, counting Tesla's latency", async () => {
    // Every call takes 60 s: sleeps alone would let one tool call run far
    // longer than the seven-minute budget.
    const { d, calls } = deps({ states: ["asleep"], locks: [], latencyMs: 60_000 });
    const outcome = await lockWithRetry(d, LOCK_POLICY);
    expect(outcome).toMatchObject({ ok: false, woke: true });
    expect(outcome.ok === false && outcome.detail).toMatch(/time_budget_exhausted$/);
    // Nothing starts after the budget; at most the call in flight finishes.
    expect(calls.clock).toBeLessThanOrEqual(LOCK_POLICY.budgetMs + 2 * 60_000);
    expect(calls.lock).toBeLessThan(LOCK_POLICY.maxAttempts);
  });

  it.each(["asleep", "online"])("never wakes or sends the first lock after a slow %s lookup", async (state) => {
    const { d, calls } = deps({ states: [state], locks: [ok], latencyMs: 1000 });
    const result = await lockWithRetry(d, { ...LOCK_POLICY, budgetMs: 1000 });
    expect(result).toMatchObject({ ok: false, woke: false, attempts: 0 });
    expect(calls).toMatchObject({ lock: 0, wake: 0, state: 1 });
  });

  it("does not start a state poll at the exact deadline", async () => {
    const { d, calls } = deps({ states: ["asleep", "online"], locks: [ok] });
    expect(await lockWithRetry(d, { ...LOCK_POLICY, budgetMs: 2000 })).toMatchObject({
      ok: false,
      attempts: 0,
      woke: true,
    });
    expect(calls).toMatchObject({ lock: 0, wake: 1, state: 1, clock: 2000 });
  });

  it("starts no readback after a lock that took the entire budget", async () => {
    const { d, calls } = deps({ states: ["online"], locks: [ok], locked: true, latencyMs: 1000 });
    expect(await lockWithRetry(d, { ...LOCK_POLICY, budgetMs: 2000 }, { confirmLocked: true })).toMatchObject({
      ok: true,
      confirmed: false,
    });
    expect(calls.isLocked).toBe(0);
  });

  it("preserves a definite unlocked reading across later unavailable polls", async () => {
    const { d, calls } = deps({ states: ["online"], locks: [ok], locked: [false, null, null, null] });
    expect(await lockWithRetry(d, { ...LOCK_POLICY, maxAttempts: 1 }, { confirmLocked: true })).toMatchObject({
      ok: false,
      code: "still_unlocked",
    });
    expect(calls.isLocked).toBe(4);
  });

  it("does not resend an unknown lock while the next status poll would exceed the budget", async () => {
    const { d, calls } = deps({ states: ["online"], locks: [fail("status_unknown"), ok], locked: [null, false] });
    expect(await lockWithRetry(d, { ...LOCK_POLICY, budgetMs: 1000 })).toMatchObject({
      ok: false,
      code: "status_unknown",
      attempts: 1,
    });
    expect(calls).toMatchObject({ lock: 1, isLocked: 1, slept: 0 });
  });

  it("reads the lock state back when asked and reports it confirmed", async () => {
    const { d, calls } = deps({ states: ["online"], locks: [ok], locked: [false, true] });
    expect(await lockWithRetry(d, LOCK_POLICY, { confirmLocked: true })).toEqual({
      ok: true,
      detail: "locked",
      attempts: 1,
      woke: false,
      confirmed: true,
    });
    // The state lagged the command once, so it was read twice.
    expect(calls.isLocked).toBe(2);
    expect(calls.lock).toBe(1);
  });

  it("sends the lock again when the car still reports unlocked after it", async () => {
    const { d, calls } = deps({ states: ["online"], locks: [ok, ok], locked: [false, false, false, false, true] });
    expect(await lockWithRetry(d, LOCK_POLICY, { confirmLocked: true })).toMatchObject({
      ok: true,
      attempts: 2,
      confirmed: true,
    });
    expect(calls.lock).toBe(2);
  });

  it("fails as still_unlocked when every lock leaves the car unlocked", async () => {
    const { d, calls } = deps({ states: ["online"], locks: [ok, ok, ok, ok], locked: false });
    expect(await lockWithRetry(d, LOCK_POLICY, { confirmLocked: true })).toMatchObject({
      ok: false,
      code: "still_unlocked",
      attempts: LOCK_POLICY.maxAttempts,
    });
    expect(calls.lock).toBe(LOCK_POLICY.maxAttempts);
  });

  it("still succeeds, unconfirmed, when the lock state cannot be read back", async () => {
    const { d } = deps({ states: ["online"], locks: [ok], locked: null });
    d.isLocked = async () => {
      throw new Error("tesla down");
    };
    expect(await lockWithRetry(d, LOCK_POLICY, { confirmLocked: true })).toMatchObject({
      ok: true,
      detail: "locked",
      confirmed: false,
    });
  });
});
