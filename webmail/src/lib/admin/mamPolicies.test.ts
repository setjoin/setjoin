import { beforeEach, describe, expect, it, vi } from "vitest";
import {
	adminMAMListPolicies,
	type MAMGroupPolicyItem,
	type MAMPolicyItem,
	type MAMPolicyListResponse,
} from "./client";

const { adminFetchMock } = vi.hoisted(() => ({
	adminFetchMock: vi.fn<typeof import("./transport").adminFetch>(),
}));

vi.mock("./transport", async (importOriginal) => {
	const actual = await importOriginal<typeof import("./transport")>();
	return { ...actual, adminFetch: adminFetchMock };
});

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { "Content-Type": "application/json" },
	});
}

function respondWith(body: unknown): void {
	adminFetchMock.mockResolvedValueOnce(jsonResponse(body));
}

function globalPolicy(overrides: Partial<MAMPolicyItem> = {}): MAMPolicyItem {
	return {
		id: 1,
		policy_key: "camera.disabled",
		policy_value: "true",
		updated_at: "2026-01-01T00:00:00Z",
		...overrides,
	};
}

function groupPolicy(
	overrides: Partial<MAMGroupPolicyItem> = {},
): MAMGroupPolicyItem {
	return {
		id: 2,
		group_type: "department",
		group_id: 7,
		policy_key: "camera.disabled",
		policy_value: "true",
		updated_at: "2026-01-01T00:00:00Z",
		...overrides,
	};
}

beforeEach(() => {
	adminFetchMock.mockReset();
});

describe("adminMAMListPolicies", () => {
	it("normalizes explicit null layers to empty arrays", async () => {
		respondWith({ global: null, groups: null });

		await expect(adminMAMListPolicies()).resolves.toEqual({
			global: [],
			groups: [],
		});
	});

	it("keeps the non-null layer when only global is null", async () => {
		const groups = [groupPolicy()];
		respondWith({ global: null, groups });

		await expect(adminMAMListPolicies()).resolves.toEqual({
			global: [],
			groups,
		});
	});

	it("keeps the non-null layer when only groups is null", async () => {
		const globalRows = [globalPolicy()];
		respondWith({ global: globalRows, groups: null });

		await expect(adminMAMListPolicies()).resolves.toEqual({
			global: globalRows,
			groups: [],
		});
	});

	it("preserves valid non-empty arrays for both layers", async () => {
		const response: MAMPolicyListResponse = {
			global: [globalPolicy()],
			groups: [groupPolicy()],
		};
		respondWith(response);

		await expect(adminMAMListPolicies()).resolves.toEqual(response);
	});

	it("preserves the previous explicit-empty-array shape", async () => {
		respondWith({ global: [], groups: [] });

		await expect(adminMAMListPolicies()).resolves.toEqual({
			global: [],
			groups: [],
		});
	});

	it("preserves legacy long and unsupported read-only rows verbatim", async () => {
		const longKey = `legacy.${"k".repeat(180)}`;
		const longValue = ` ${"v".repeat(400)} `;
		const unsupportedKey = "legacy / unsupported key";
		const legacyRows: MAMPolicyListResponse = {
			global: [
				globalPolicy({
					id: 11,
					policy_key: longKey,
					policy_value: longValue,
				}),
				globalPolicy({
					id: 12,
					policy_key: unsupportedKey,
					policy_value: "  preserve surrounding whitespace  ",
				}),
			],
			groups: [
				groupPolicy({
					id: 21,
					group_type: "legacy_group",
					group_id: 99,
					policy_key: longKey,
					policy_value: longValue,
				}),
			],
		};
		respondWith(legacyRows);

		await expect(adminMAMListPolicies()).resolves.toEqual(legacyRows);
	});

	it("accepts zero and negative group IDs through the real policy list client", async () => {
		const groups = [
			groupPolicy({ id: 11, group_type: "department", group_id: 0 }),
			groupPolicy({
				id: 12,
				group_type: "role",
				group_id: -5,
				policy_key: "microphone.disabled",
			}),
			groupPolicy({
				id: 13,
				group_type: "domain",
				group_id: -1,
				policy_key: "clipboard.disabled",
			}),
		];
		respondWith({ global: [], groups });

		await expect(adminMAMListPolicies()).resolves.toEqual({ global: [], groups });
	});

	it.each([
		["minimum safe integer", Number.MIN_SAFE_INTEGER],
		["maximum safe integer", Number.MAX_SAFE_INTEGER],
	])("accepts group_id at the %s boundary", async (_name, groupId) => {
		const row = groupPolicy({ group_id: groupId });
		respondWith({ global: [], groups: [row] });

		await expect(adminMAMListPolicies()).resolves.toEqual({
			global: [],
			groups: [row],
		});
	});

	const invalidGroupIds: Array<[string, unknown]> = [
		["fractional", 1.5],
		["below the minimum safe integer", Number.MIN_SAFE_INTEGER - 1],
		["above the maximum safe integer", Number.MAX_SAFE_INTEGER + 1],
		["NaN", Number.NaN],
		["positive infinity", Number.POSITIVE_INFINITY],
		["negative infinity", Number.NEGATIVE_INFINITY],
		["a numeric string", "0"],
	];

	it.each(invalidGroupIds)(
		"still rejects a group_id that is %s",
		async (_name, groupId) => {
			respondWith({ global: [], groups: [{ ...groupPolicy(), group_id: groupId }] });

			await expect(adminMAMListPolicies()).rejects.toThrow(
				"Invalid MAM policy list response",
			);
		},
	);

	it("accepts a row primary key at the maximum safe integer", async () => {
		const row = globalPolicy({ id: Number.MAX_SAFE_INTEGER });
		respondWith({ global: [row], groups: [] });

		await expect(adminMAMListPolicies()).resolves.toEqual({
			global: [row],
			groups: [],
		});
	});

	const invalidRowIds: Array<[string, unknown]> = [
		["zero", 0],
		["negative", -1],
		["below the minimum safe integer", Number.MIN_SAFE_INTEGER - 1],
		["above the maximum safe integer", Number.MAX_SAFE_INTEGER + 1],
		["fractional", 1.5],
		["a numeric string", "1"],
	];

	it.each(invalidRowIds)(
		"keeps the row primary key id a positive safe integer: rejects %s",
		async (_name, id) => {
			respondWith({ global: [{ ...globalPolicy(), id }], groups: [] });

			await expect(adminMAMListPolicies()).rejects.toThrow(
				"Invalid MAM policy list response",
			);
		},
	);

	it("applies the positive row id rule to group rows as well", async () => {
		respondWith({
			global: [],
			groups: [{ ...groupPolicy(), id: 0, group_id: 0 }],
		});

		await expect(adminMAMListPolicies()).rejects.toThrow(
			"Invalid MAM policy list response",
		);
	});

	const invalidEnvelopes: Array<[string, unknown]> = [
		["non-object response", null],
		["array response", []],
		["missing both layers", {}],
		["missing global", { groups: [] }],
		["missing groups", { global: [] }],
		["undefined global", { global: undefined, groups: [] }],
		["undefined groups", { global: [], groups: undefined }],
		["object global layer", { global: {}, groups: [] }],
		["string groups layer", { global: [], groups: "[]" }],
		["null row in global", { global: [null], groups: [] }],
		["primitive row in groups", { global: [], groups: ["row"] }],
	];

	it.each(invalidEnvelopes)("rejects invalid envelope: %s", async (_name, body) => {
		respondWith(body);

		await expect(adminMAMListPolicies()).rejects.toThrow();
	});

	const malformedRows: Array<[string, unknown]> = [
		[
			"a global id with the wrong type",
			{ global: [{ ...globalPolicy(), id: "1" }], groups: [] },
		],
		[
			"a group id with the wrong type",
			{ global: [], groups: [{ ...groupPolicy(), group_id: "7" }] },
		],
		[
			"a group type with the wrong type",
			{ global: [], groups: [{ ...groupPolicy(), group_type: 7 }] },
		],
		[
			"a non-string policy key",
			{ global: [{ ...globalPolicy(), policy_key: 42 }], groups: [] },
		],
		[
			"a non-string policy value",
			{
				global: [{ ...globalPolicy(), policy_value: null }],
				groups: [],
			},
		],
		[
			"a non-string timestamp",
			{ global: [{ ...globalPolicy(), updated_at: null }], groups: [] },
		],
		[
			"a global row missing its identity",
			{
				global: [
					{
						policy_key: "camera.disabled",
						policy_value: "true",
						updated_at: "2026-01-01T00:00:00Z",
					},
				],
				groups: [],
			},
		],
	];

	it.each(malformedRows)("rejects malformed row: %s", async (_name, body) => {
		respondWith(body);

		await expect(adminMAMListPolicies()).rejects.toThrow();
	});

	it("rejects duplicate policy keys in global scope", async () => {
		respondWith({
			global: [
				globalPolicy({ id: 1, policy_key: "camera.disabled" }),
				globalPolicy({ id: 2, policy_key: "camera.disabled" }),
			],
			groups: [],
		});

		await expect(adminMAMListPolicies()).rejects.toThrow();
	});

	it("rejects duplicate scope and key pairs within one group", async () => {
		respondWith({
			global: [],
			groups: [
				groupPolicy({
					id: 1,
					group_type: "department",
					group_id: 7,
					policy_key: "camera.disabled",
				}),
				groupPolicy({
					id: 2,
					group_type: "department",
					group_id: 7,
					policy_key: "camera.disabled",
				}),
			],
		});

		await expect(adminMAMListPolicies()).rejects.toThrow();
	});

	it("rejects a mixed duplicate scope and key among valid group rows", async () => {
		respondWith({
			global: [],
			groups: [
				groupPolicy({
					id: 1,
					group_type: "department",
					group_id: 7,
					policy_key: "camera.disabled",
				}),
				groupPolicy({
					id: 2,
					group_type: "department",
					group_id: 7,
					policy_key: "microphone.disabled",
				}),
				groupPolicy({
					id: 3,
					group_type: "role",
					group_id: 7,
					policy_key: "camera.disabled",
				}),
				groupPolicy({
					id: 4,
					group_type: "department",
					group_id: 7,
					policy_key: "camera.disabled",
				}),
			],
		});

		await expect(adminMAMListPolicies()).rejects.toThrow();
	});

	it("allows the same policy key in different global and group scopes", async () => {
		const key = "camera.disabled";
		const response: MAMPolicyListResponse = {
			global: [globalPolicy({ id: 1, policy_key: key })],
			groups: [
				groupPolicy({
					id: 2,
					group_type: "department",
					group_id: 7,
					policy_key: key,
				}),
				groupPolicy({
					id: 3,
					group_type: "department",
					group_id: 8,
					policy_key: key,
				}),
				groupPolicy({
					id: 4,
					group_type: "role",
					group_id: 7,
					policy_key: key,
				}),
				groupPolicy({
					id: 5,
					group_type: "domain",
					group_id: 7,
					policy_key: key,
				}),
			],
		};
		respondWith(response);

		await expect(adminMAMListPolicies()).resolves.toEqual(response);
	});

	it.each([401, 403] as const)(
		"propagates a %i failure from adminFetch",
		async (status) => {
			const failure = jsonResponse({ detail: "denied" }, status);
			adminFetchMock.mockRejectedValueOnce(failure);

			await expect(adminMAMListPolicies()).rejects.toBe(failure);
		},
	);
});
