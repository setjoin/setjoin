import { describe, expect, it } from "vitest";
import { acknowledged, commandFailure, readHistory, readRegistry, registryNumber } from "./deviceReview";

const device = {
  id: 10, user_id: 3, platform: "ios", device_name: "", os_version: "17.5",
  app_version: "2.4.1", compliance_status: "compliant", last_checkin_at: null,
  wipe_requested: false, created_at: null,
};
const httpError = (status: number) => Object.assign(new Error(`HTTP ${status}`), { status });

describe("deviceReview pure presentation helpers", () => {
  it.each([
    ["1", 1], ["42", 42], [String(Number.MAX_SAFE_INTEGER), Number.MAX_SAFE_INTEGER],
  ] as Array<[unknown, number]>)("registryNumber accepts canonical positive decimals", (param, expected) => {
    expect(registryNumber(param)).toBe(expected);
  });
  it.each([
    [null], [undefined], [1], [""], ["0"], ["01"], ["-1"], ["+1"], ["1.0"], ["1e3"],
    [" 1"], ["1 "], ["9007199254740992"], ["1\n"], [{}], [[]], [true],
  ] as Array<[unknown]>)("registryNumber rejects malformed values", (param) => {
    expect(registryNumber(param)).toBeNull();
  });
  it("readRegistry accepts blank names and null timestamps", () => {
    const listed = readRegistry({ devices: [device], total: 1 });
    expect(listed).toHaveLength(1);
    expect(listed[0]).toMatchObject({ id: 10, user_id: 3, device_name: "", last_checkin_at: null });
    expect(listed[0]?.created_at).toBeNull();
  });
  it.each([
    null, { events: [null], total: 1 },
    { events: [{ device_id: 4, event_type: "change", severity: "info" }], total: 1 },
    { events: [{ device_id: 4, event_type: "change", severity: "info", occurred_at: "2026-12-22T20:00:00Z", details: 4 }], total: 1 }
  ])("refuses unreadable event data %#", (raw) => expect(() => readHistory(raw)).toThrow());
  it("readRegistry rejects duplicate device IDs", () => {
    expect(() => readRegistry({ devices: [device, { ...device }], total: 2 })).toThrow();
  });
  it.each([
    [null], [undefined], [[]], ["devices"], [{}], [{ devices: "nope", total: 0 }],
    [{ devices: [], total: 1 }], [{ devices: [{ ...device, id: "10" }], total: 1 }],
    [{ devices: [{ ...device, wipe_requested: "false" }], total: 1 }],
    [{ devices: [{ ...device, last_checkin_at: 12 }], total: 1 }],
    [{ devices: [{ ...device, created_at: 5 }], total: 1 }],
  ] as Array<[unknown]>)("readRegistry rejects malformed payload %#", (raw) => {
    expect(() => readRegistry(raw)).toThrow();
  });
  it("readHistory accepts absent details/id and repeated timestamps", () => {
    const events = readHistory({
      events: [
        { device_id: 10, event_type: "lock", severity: "info", occurred_at: "2026-01-01T00:00:00Z" },
        { device_id: 99, event_type: "unlock", severity: "warning", details: { source: "manual" }, occurred_at: "2026-01-01T00:00:00Z" },
      ],
      total: 2,
    });
    expect(events).toHaveLength(2);
    expect(events[0]).toMatchObject({ device_id: 10, occurred_at: "2026-01-01T00:00:00Z" });
    expect(events[1]).toMatchObject({ device_id: 99, details: { source: "manual" }, occurred_at: "2026-01-01T00:00:00Z" });
    expect(events[0]).not.toHaveProperty("details");
    expect(events.every((event) => event.id === undefined)).toBe(true);
  });
  it.each([
    [{ status: "locked", device_id: "7" }, 7, "lock", true],
    [{ status: "unlocked", device_id: "7" }, 7, "unlock", true],
    [{ status: "ok", device_id: "7" }, 7, "policy", true],
    [{ status: "unlocked", device_id: "7" }, 7, "lock", false],
    [{ status: "locked", device_id: 7 }, 7, "lock", false],
    [{ status: "locked", device_id: "8" }, 7, "lock", false],
    [{ status: "locked", device_id: "07" }, 7, "lock", false],
    [{ status: "locked" }, 7, "lock", false],
    [{ status: "locked", device_id: "7" }, 7, "policy", false],
    [null, 7, "lock", false],
  ] as Array<[unknown, number, "lock" | "unlock" | "policy", boolean]>)(
    "acknowledged checks exact status and string registry id",
    (raw, id, action, expected) => {
      expect(acknowledged(raw, id, action)).toBe(expected);
    },
  );
  it.each([
    [httpError(401), "denied"], [httpError(403), "denied"],
    [httpError(404), "unavailable"],
    [httpError(400), "rejected"], [httpError(409), "rejected"],
    [httpError(422), "rejected"], [httpError(429), "rejected"],
    [httpError(500), "unconfirmed"], [httpError(503), "unconfirmed"],
    [new Error("network"), "unconfirmed"], [null, "unconfirmed"],
    [{}, "unconfirmed"], [{ status: "401" }, "unconfirmed"],
  ] as Array<[unknown, "denied" | "unavailable" | "rejected" | "unconfirmed"]>)(
    "commandFailure classifies failure %#",
    (raw, expected) => {
      expect(commandFailure(raw)).toBe(expected);
    },
  );
});
