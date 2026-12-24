import { describe, expect, it } from "vitest";
import { isPreviewRefusal, previewIdentifier } from "./previewInput";

const refusal = {
  type: "https://setjoin.com/problems/reducer/bz002",
  title: "Forbidden",
  status: 403,
  detail: "access denied",
  instance: "/admin/offline/policy-preview",
  code: "BZ002",
  retryable: false,
  remediation:
    "Complete the required authorization, approval, or recovery step before retrying.",
} as const;

const validIdentifiers = ["1", "42", "9223372036854775807"];

const invalidIdentifiers: Array<[string, unknown]> = [
  ["zero", "0"],
  ["leading zero", "01"],
  ["negative", "-1"],
  ["plus sign", "+1"],
  ["leading whitespace", " 1"],
  ["trailing whitespace", "1 "],
  ["decimal", "1.0"],
  ["exponent", "1e3"],
  ["hex", "0x10"],
  ["unicode digits", "１２３"],
  ["above signed 64-bit max", "9223372036854775808"],
  ["empty", ""],
  ["number", 1],
  ["bigint", 1n],
  ["null", null],
  ["undefined", undefined],
  ["boolean", true],
  ["object", {}],
  ["array", ["1"]],
];

describe("previewIdentifier", () => {
  it.each(validIdentifiers)("accepts %s unchanged", (value) => {
    expect(previewIdentifier(value)).toBe(value);
  });

  it.each(invalidIdentifiers)("rejects %s", (_label, value) => {
    expect(previewIdentifier(value)).toBeNull();
  });
});

const wrongFields: Array<[string, unknown]> = [
  ["type", "https://setjoin.com/problems/reducer/bz099"],
  ["title", "Conflict"],
  ["status", 200],
  ["status", "403"],
  ["detail", "policy not found"],
  ["instance", "/admin/offline/other"],
  ["code", "BZ099"],
  ["retryable", true],
  ["remediation", "Retry later."],
];

const nonObjects: Array<[string, unknown]> = [
  ["null", null],
  ["undefined", undefined],
  ["string", "forbidden"],
  ["number", 403],
  ["boolean", true],
  ["array", []],
];

describe("isPreviewRefusal", () => {
  it("accepts the exact 403 BZ002 problem", () => {
    expect(isPreviewRefusal(refusal)).toBe(true);
  });

  it.each(wrongFields)("rejects a refusal with wrong %s", (field, value) => {
    expect(isPreviewRefusal({ ...refusal, [field]: value })).toBe(false);
  });

  it("rejects a refusal missing any required field", () => {
    for (const key of Object.keys(refusal)) {
      const missing: Record<string, unknown> = { ...refusal };
      delete missing[key];
      expect(isPreviewRefusal(missing)).toBe(false);
    }
  });

  it.each(nonObjects)("rejects non-object refusal %s", (_label, value) => {
    expect(isPreviewRefusal(value)).toBe(false);
  });
});
