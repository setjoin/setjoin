import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as client from "$lib/jmap/client";

interface AvailabilityQuery {
	personIds: (string | null)[];
	windows: { start: string; end: string }[];
	timeZone: string;
	durationMinutes: number;
}

type BusySpan = { start: string; end: string };
type KnownPerson = { index: number; state: "known"; busy: BusySpan[] };
type UnknownPerson = { index: number; state: "unknown" };
type PersonRow = KnownPerson | UnknownPerson;
interface AvailabilityWindow extends BusySpan {
	people: PersonRow[];
}
interface AvailabilitySlot extends BusySpan {
	windowIndex: number;
	score: number;
	contiguousFreeMinutes: number;
	conflictCount: number;
}
interface AvailabilityBody {
	accountId: string;
	durationMinutes: number;
	windows: AvailabilityWindow[];
	slots: AvailabilitySlot[];
}

const api = client;

const ACCOUNT = "42";
const OTHER_ACCOUNT = "43";
const WINDOW_A = { start: "2031-03-03T09:00:00+01:00", end: "2031-03-03T12:00:00+01:00" };
const WINDOW_B = { start: "2031-03-03T13:00:00+01:00", end: "2031-03-03T17:00:00+01:00" };
const ORGANIZER_BUSY: BusySpan = {
	start: "2031-03-03T09:15:00+01:00",
	end: "2031-03-03T09:45:00+01:00",
};
const PEER_BUSY: BusySpan = {
	start: "2031-03-03T10:00:00+01:00",
	end: "2031-03-03T10:30:00+01:00",
};
const FREE_SLOT: AvailabilitySlot = {
	windowIndex: 0,
	start: "2031-03-03T10:45:00+01:00",
	end: "2031-03-03T11:15:00+01:00",
	score: 24,
	contiguousFreeMinutes: 90,
	conflictCount: 0,
};
const validQuery: AvailabilityQuery = {
	personIds: ["101", "202", null],
	windows: [WINDOW_A, WINDOW_B],
	timeZone: "Europe/Paris",
	durationMinutes: 30,
};
const knownQuery: AvailabilityQuery = { ...validQuery, personIds: ["101"] };

const known = (index: number, busy: BusySpan[] = []): KnownPerson => ({
	index,
	state: "known",
	busy,
});
const unknown = (index: number): UnknownPerson => ({ index, state: "unknown" });

function mixedBody(): AvailabilityBody {
	return {
		accountId: ACCOUNT,
		durationMinutes: 30,
		windows: [
			{
				...WINDOW_A,
				people: [known(0, [ORGANIZER_BUSY]), known(1, [PEER_BUSY]), known(2), unknown(3)],
			},
			{
				...WINDOW_B,
				people: [known(0), known(1), known(2), unknown(3)],
			},
		],
		slots: [],
	};
}

function knownBody(overrides: Partial<AvailabilityBody> = {}): AvailabilityBody {
	return {
		accountId: ACCOUNT,
		durationMinutes: 30,
		windows: [
			{ ...WINDOW_A, people: [known(0, [ORGANIZER_BUSY]), known(1, [PEER_BUSY])] },
			{ ...WINDOW_B, people: [known(0), known(1)] },
		],
		slots: [FREE_SLOT],
		...overrides,
	};
}

const hour = (value: number) => String(value).padStart(2, "0");
const windowSlots = (count: number) =>
	Array.from({ length: count }, (_, index) => ({
		start: `2031-03-03T${hour(9 + index)}:00:00+01:00`,
		end: `2031-03-03T${hour(9 + index)}:30:00+01:00`,
	}));
const manyPeers = (count: number) =>
	Array.from({ length: count }, (_, index) => String(1000 + index));
const sevenWindows = windowSlots(7);
const eightWindows = windowSlots(8);

function queryWith(patch: Record<string, unknown>): AvailabilityQuery {
	return Object.assign({}, validQuery, patch);
}

function reply(methodResponses: unknown[]) {
	return {
		ok: true,
		status: 200,
		json: async () => ({ sessionState: "synthetic-state", methodResponses }),
	};
}

function sentBody(mockFetch: { mock: { calls: unknown[][] } }): {
	using: string[];
	methodCalls: [string, Record<string, unknown>, string][];
} {
	const call = mockFetch.mock.calls[0];
	const init = call[1] as { body: string };
	return JSON.parse(init.body) as {
		using: string[];
		methodCalls: [string, Record<string, unknown>, string][];
	};
}

function directoryCards(count: number) {
	return Array.from({ length: count }, (_, index) => {
		const id = String(901 + index);
		return {
			id,
			email: `person-${id}@example.test`,
			addresses: [],
			displayName: `Synthetic Person ${id}`,
			firstName: "Synthetic",
			lastName: `Person ${id}`,
			phone: null,
			jobTitle: null,
			department: null,
			avatar: null,
		};
	});
}

describe("calendar availability and directory client", () => {
	beforeEach(() => {
		client.resetJmapAuthContext();
		vi.stubGlobal("fetch", vi.fn());
	});

	afterEach(() => {
		vi.unstubAllGlobals();
	});

	it("sends one capability-scoped availability read and returns the confirmed mixed roster", async () => {
		const mockFetch = vi
			.fn()
			.mockResolvedValue(reply([["CalendarEvent/queryAvailability", mixedBody(), "0"]]));
		vi.stubGlobal("fetch", mockFetch);

		await expect(api.calendarEventQueryAvailability(ACCOUNT, validQuery)).resolves.toEqual(
			mixedBody(),
		);

		const sent = sentBody(mockFetch);
		expect(client.usingFor(["CalendarEvent/queryAvailability"])).toEqual([
			"urn:ietf:params:jmap:core",
			"urn:ietf:params:jmap:calendars",
		]);
		expect(sent.using).toEqual([
			"urn:ietf:params:jmap:core",
			"urn:ietf:params:jmap:calendars",
		]);
		expect(sent.methodCalls).toEqual([
			["CalendarEvent/queryAvailability", { accountId: ACCOUNT, ...validQuery }, "0"],
		]);
		expect(mockFetch).toHaveBeenCalledTimes(1);
	});

	it("accepts a free recommendation inside a fully known checked window", async () => {
		const mockFetch = vi
			.fn()
			.mockResolvedValue(reply([["CalendarEvent/queryAvailability", knownBody(), "0"]]));
		vi.stubGlobal("fetch", mockFetch);

		await expect(api.calendarEventQueryAvailability(ACCOUNT, knownQuery)).resolves.toEqual(
			knownBody(),
		);
	});

	it("accepts self-only, 26-hour, and eight-day boundaries", async () => {
		const windows = [
			{ start: "2031-03-03T00:00:00+01:00", end: "2031-03-04T02:00:00+01:00" },
			{ start: "2031-03-10T23:30:00+01:00", end: "2031-03-11T00:00:00+01:00" },
		];
		const query: AvailabilityQuery = { ...validQuery, personIds: [], windows };
		const body: AvailabilityBody = {
			accountId: ACCOUNT,
			durationMinutes: 30,
			windows: windows.map((window) => ({ ...window, people: [known(0)] })),
			slots: [],
		};
		const mockFetch = vi
			.fn()
			.mockResolvedValue(reply([["CalendarEvent/queryAvailability", body, "0"]]));
		vi.stubGlobal("fetch", mockFetch);

		await expect(api.calendarEventQueryAvailability(ACCOUNT, query)).resolves.toEqual(body);
		expect(sentBody(mockFetch).methodCalls[0][1]).toEqual({ accountId: ACCOUNT, ...query });
	});

	it("accepts the 32-peer and seven-window bounds without truncating", async () => {
		const query: AvailabilityQuery = {
			...validQuery,
			personIds: manyPeers(32),
			windows: sevenWindows,
		};
		const body: AvailabilityBody = {
			accountId: ACCOUNT,
			durationMinutes: 30,
			windows: sevenWindows.map((window) => ({
				...window,
				people: [known(0), ...manyPeers(32).map((_, index) => unknown(index + 1))],
			})),
			slots: [],
		};
		const mockFetch = vi
			.fn()
			.mockResolvedValue(reply([["CalendarEvent/queryAvailability", body, "0"]]));
		vi.stubGlobal("fetch", mockFetch);

		await expect(api.calendarEventQueryAvailability(ACCOUNT, query)).resolves.toEqual(body);
		expect(sentBody(mockFetch).methodCalls[0][1]).toEqual({ accountId: ACCOUNT, ...query });
	});

	it.each([
		["missing personIds", { personIds: undefined }],
		["null personIds array", { personIds: null }],
		["numeric person id", { personIds: [101] }],
		["zero person id", { personIds: ["0"] }],
		["negative person id", { personIds: ["-1"] }],
		["non-canonical person id", { personIds: ["0101"] }],
		["duplicate person id", { personIds: ["101", "101"] }],
		["BIGINT overflow person id", { personIds: ["9223372036854775808"] }],
		["33 peers", { personIds: manyPeers(33) }],
		["unsupported duration", { durationMinutes: 20 }],
		["missing timeZone", { timeZone: undefined }],
		["non-IANA timeZone", { timeZone: "Mars/Olympus" }],
		["no windows", { windows: [] }],
		["eight windows", { windows: eightWindows }],
		["unordered windows", { windows: [WINDOW_B, WINDOW_A] }],
		[
			"overlapping windows",
			{
				windows: [
					{ start: "2031-03-03T09:00:00+01:00", end: "2031-03-03T12:00:00+01:00" },
					{ start: "2031-03-03T11:30:00+01:00", end: "2031-03-03T13:00:00+01:00" },
				],
			},
		],
		[
			"zero-duration window",
			{ windows: [{ start: "2031-03-03T09:00:00+01:00", end: "2031-03-03T09:00:00+01:00" }] },
		],
		[
			"window without explicit offset",
			{ windows: [{ start: "2031-03-03T09:00:00", end: "2031-03-03T12:00:00+01:00" }] },
		],
		[
			"second-precision instant",
			{ windows: [{ start: "2031-03-03T09:00:30+01:00", end: "2031-03-03T12:00:00+01:00" }] },
		],
		[
			"nonzero fractional minute bound",
			{
				windows: [
					{ start: "2031-03-03T09:00:00.001+01:00", end: "2031-03-03T12:00:00+01:00" },
				],
			},
		],
		[
			"overlong zero fractional minute bound",
			{
				windows: [
					{ start: "2031-03-03T09:00:00+01:00", end: "2031-03-03T12:00:00.0000000000+01:00" },
				],
			},
		],
		[
			"impossible calendar date",
			{ windows: [{ start: "2031-02-30T09:00:00+01:00", end: "2031-02-30T12:00:00+01:00" }] },
		],
		[
			"window over 26 hours",
			{ windows: [{ start: "2031-03-03T00:00:00+01:00", end: "2031-03-04T03:00:00+01:00" }] },
		],
		[
			"span over eight elapsed days",
			{
				windows: [
					WINDOW_A,
					{ start: "2031-03-12T09:00:00+01:00", end: "2031-03-12T10:00:00+01:00" },
				],
			},
		],
	] as [string, Record<string, unknown>][])(
		"rejects %s before dispatch",
		async (_name, patch) => {
			const mockFetch = vi.fn();
			vi.stubGlobal("fetch", mockFetch);
			await expect(
				api.calendarEventQueryAvailability(ACCOUNT, queryWith(patch)),
			).rejects.toThrow();
			expect(mockFetch).not.toHaveBeenCalled();
		},
	);

	it.each([
		["wrong call ID", [["CalendarEvent/queryAvailability", knownBody(), "1"]]],
		["wrong response method", [["CalendarEvent/queryFreeSlots", knownBody(), "0"]]],
	] as [string, unknown[]][])(
		"rejects an availability response with %s",
		async (_name, methodResponses) => {
			const mockFetch = vi.fn().mockResolvedValue(reply(methodResponses));
			vi.stubGlobal("fetch", mockFetch);
			await expect(
				api.calendarEventQueryAvailability(ACCOUNT, knownQuery),
			).rejects.toThrow();
		},
	);

	const invalidAvailabilityResults: [string, AvailabilityQuery, () => unknown][] = [
		["a foreign account", knownQuery, () => knownBody({ accountId: OTHER_ACCOUNT })],
		["a mismatched duration echo", knownQuery, () => knownBody({ durationMinutes: 60 })],
		[
			"a window prefix mismatch",
			knownQuery,
			() => {
				const body = knownBody();
				return {
					...body,
					windows: [
						{ ...body.windows[0], end: "2031-03-03T12:15:00+01:00" },
						body.windows[1],
					],
				};
			},
		],
		[
			"a missing person row",
			knownQuery,
			() => {
				const body = knownBody();
				return {
					...body,
					windows: body.windows.map((window, index) =>
						index === 0 ? { ...window, people: [window.people[0]] } : window,
					),
				};
			},
		],
		[
			"a duplicate person ordinal",
			knownQuery,
			() => {
				const body = knownBody();
				return {
					...body,
					windows: body.windows.map((window, index) =>
						index === 0 ? { ...window, people: [...window.people, window.people[1]] } : window,
					),
				};
			},
		],
		[
			"an out-of-range person ordinal",
			knownQuery,
			() => {
				const body = knownBody();
				return {
					...body,
					windows: body.windows.map((window, index) =>
						index === 0
							? { ...window, people: [...window.people, { index: 2, state: "unknown" }] }
							: window,
					),
				};
			},
		],
		[
			"an unsupported person state",
			knownQuery,
			() => {
				const body = knownBody();
				return {
					...body,
					windows: body.windows.map((window, index) =>
						index === 0
							? {
									...window,
									people: window.people.map((person, position) =>
										position === 1 ? { ...person, state: "tentative" } : person,
									),
								}
							: window,
					),
				};
			},
		],
		[
			"an unknown row carrying intervals and a target reason",
			validQuery,
			() => {
				const body = mixedBody();
				return {
					...body,
					windows: body.windows.map((window, index) =>
						index === 0
							? {
									...window,
									people: window.people.map((person, position) =>
										position === 3
											? { ...person, busy: [], reason: "Synthetic target reason" }
											: person,
									),
								}
							: window,
					),
				};
			},
		],
		[
			"a private email on a known row",
			knownQuery,
			() => {
				const body = knownBody();
				return {
					...body,
					windows: body.windows.map((window, index) =>
						index === 0
							? {
									...window,
									people: window.people.map((person, position) =>
										position === 1
											? { ...person, email: "private-person@example.test" }
											: person,
									),
								}
							: window,
					),
				};
			},
		],
		[
			"a private subject on a slot",
			knownQuery,
			() => {
				const body = knownBody();
				return {
					...body,
					slots: [{ ...body.slots[0], subject: "Synthetic private subject" }],
				};
			},
		],
		[
			"a reversed busy interval",
			knownQuery,
			() => {
				const body = knownBody();
				return {
					...body,
					windows: body.windows.map((window, index) =>
						index === 0
							? {
									...window,
									people: window.people.map((person, position) =>
										position === 1
											? {
													...person,
													busy: [{ start: PEER_BUSY.end, end: PEER_BUSY.start }],
												}
											: person,
									),
								}
							: window,
					),
				};
			},
		],
		[
			"a non-finite slot score",
			knownQuery,
			() => {
				const body = knownBody();
				return {
					...body,
					slots: [{ ...body.slots[0], score: Number.POSITIVE_INFINITY }],
				};
			},
		],
	];

	it.each(invalidAvailabilityResults)(
		"rejects an availability result with %s",
		async (_name, query, makeBody) => {
			const mockFetch = vi
				.fn()
				.mockResolvedValue(reply([["CalendarEvent/queryAvailability", makeBody(), "0"]]));
			vi.stubGlobal("fetch", mockFetch);
			await expect(api.calendarEventQueryAvailability(ACCOUNT, query)).rejects.toThrow();
		},
	);

	it.each([
		[
			"contiguous time extending into the preceding peer conflict",
			() => knownBody({ slots: [{ ...FREE_SLOT, contiguousFreeMinutes: 91 }] }),
		],
		[
			"contiguous time extending into a later organizer conflict",
			() => {
				const body = knownBody();
				body.windows[0].people[0] = known(0, [
					{ start: FREE_SLOT.end, end: WINDOW_A.end },
				]);
				return body;
			},
		],
		[
			"contiguous time exceeding the gap by a fraction of a second",
			() => {
				const body = knownBody();
				body.windows[0].people[1] = known(1, [
					{ ...PEER_BUSY, end: "2031-03-03T10:30:00.001+01:00" },
				]);
				return body;
			},
		],
		[
			"a slot overlapping a known busy interval",
			() =>
				knownBody({
					slots: [{ ...FREE_SLOT, start: PEER_BUSY.start, end: PEER_BUSY.end }],
				}),
		],
		[
			"a slot ending outside its window",
			() =>
				knownBody({
					slots: [
						{
							...FREE_SLOT,
							start: "2031-03-03T11:45:00+01:00",
							end: "2031-03-03T12:15:00+01:00",
						},
					],
				}),
		],
		[
			"a slot with the wrong duration",
			() =>
				knownBody({
					slots: [{ ...FREE_SLOT, end: "2031-03-03T11:00:00+01:00" }],
				}),
		],
		[
			"a slot reporting a conflict",
			() => knownBody({ slots: [{ ...FREE_SLOT, conflictCount: 1 }] }),
		],
		[
			"a slot on an unknown window",
			() => knownBody({ slots: [{ ...FREE_SLOT, windowIndex: 2 }] }),
		],
	] as [string, () => AvailabilityBody][])("rejects %s", async (_name, makeBody) => {
		const mockFetch = vi
			.fn()
			.mockResolvedValue(reply([["CalendarEvent/queryAvailability", makeBody(), "0"]]));
		vi.stubGlobal("fetch", mockFetch);
		await expect(api.calendarEventQueryAvailability(ACCOUNT, knownQuery)).rejects.toThrow();
	});

	it("suppresses every recommendation while a roster peer is unknown", async () => {
		const mockFetch = vi.fn().mockResolvedValue(
			reply([
				[
					"CalendarEvent/queryAvailability",
					{ ...mixedBody(), slots: [FREE_SLOT] },
					"0",
				],
			]),
		);
		vi.stubGlobal("fetch", mockFetch);
		await expect(api.calendarEventQueryAvailability(ACCOUNT, validQuery)).rejects.toThrow();
	});

	it("drops a stale availability reply without returning unconfirmed conflicts", async () => {
		let current = true;
		const mockFetch = vi.fn(async () => {
			current = false;
			return reply([["CalendarEvent/queryAvailability", knownBody(), "0"]]);
		});
		vi.stubGlobal("fetch", mockFetch);

		await expect(
			api.calendarEventQueryAvailability(ACCOUNT, knownQuery, undefined, () => current),
		).rejects.toMatchObject({ name: "AbortError" });
		expect(mockFetch).toHaveBeenCalledTimes(1);
	});

	it("surfaces unknownMethod without falling back to legacy slots or a write", async () => {
		const mockFetch = vi
			.fn()
			.mockResolvedValue(
				reply([["error", { type: "unknownMethod", description: "Synthetic unsupported method" }, "0"]]),
			);
		vi.stubGlobal("fetch", mockFetch);

		await expect(api.calendarEventQueryAvailability(ACCOUNT, validQuery)).rejects.toMatchObject({
			name: "JmapMethodError",
			jmapType: "unknownMethod",
		});
		expect(mockFetch).toHaveBeenCalledTimes(1);
		const sent = sentBody(mockFetch);
		expect(sent.methodCalls.map(([method]) => method)).toEqual([
			"CalendarEvent/queryAvailability",
		]);
	});

	it("sends an explicit narrow GAL search with contacts capability and returns its validated list", async () => {
		const cards = directoryCards(20);
		const mockFetch = vi
			.fn()
			.mockResolvedValue(
				reply([["ContactCard/galSearch", { accountId: ACCOUNT, list: cards }, "0"]]),
			);
		vi.stubGlobal("fetch", mockFetch);

		const result = await api.calendarDirectorySearch(ACCOUNT, "Synthetic Person");

		const sent = sentBody(mockFetch);
		expect(sent.using).toEqual([
			"urn:ietf:params:jmap:core",
			"urn:ietf:params:jmap:contacts",
		]);
		expect(sent.methodCalls).toEqual([
			[
				"ContactCard/galSearch",
				{ accountId: ACCOUNT, text: "Synthetic Person", limit: 20 },
				"0",
			],
		]);
		expect(result.map((card) => card.id)).toEqual(cards.map((card) => card.id));
		expect(mockFetch).toHaveBeenCalledTimes(1);
	});

	it.each(["", "   \t\n"])(
		"rejects a blank GAL search without enumerating the directory",
		async (text) => {
			const mockFetch = vi.fn();
			vi.stubGlobal("fetch", mockFetch);
			await expect(api.calendarDirectorySearch(ACCOUNT, text)).rejects.toThrow();
			expect(mockFetch).not.toHaveBeenCalled();
		},
	);

	it.each([
		[
			"a foreign account",
			[["ContactCard/galSearch", { accountId: OTHER_ACCOUNT, list: directoryCards(1) }, "0"]],
		],
		[
			"a missing list",
			[["ContactCard/galSearch", { accountId: ACCOUNT }, "0"]],
		],
		[
			"a non-list result",
			[["ContactCard/galSearch", { accountId: ACCOUNT, list: null }, "0"]],
		],
		[
			"an oversized list",
			[["ContactCard/galSearch", { accountId: ACCOUNT, list: directoryCards(21) }, "0"]],
		],
		[
			"a wrong call ID",
			[["ContactCard/galSearch", { accountId: ACCOUNT, list: directoryCards(1) }, "1"]],
		],
		[
			"a wrong response method",
			[["ContactCard/query", { accountId: ACCOUNT, list: directoryCards(1) }, "0"]],
		],
	] as [string, unknown[]][])(
		"rejects a GAL response with %s",
		async (_name, methodResponses) => {
			const mockFetch = vi.fn().mockResolvedValue(reply(methodResponses));
			vi.stubGlobal("fetch", mockFetch);
			await expect(
				api.calendarDirectorySearch(ACCOUNT, "Synthetic Person"),
			).rejects.toThrow();
		},
	);

	const shiftedWindow = { start: "2031-03-03T09:10:00+01:00", end: "2031-03-03T14:10:00+01:00" };
	const shiftedLaterWindow = { start: "2031-03-03T15:00:00+01:00", end: "2031-03-03T17:00:00+01:00" };
	const shiftedQuery: AvailabilityQuery = {
		personIds: [],
		windows: [shiftedWindow, shiftedLaterWindow],
		timeZone: "Europe/Paris",
		durationMinutes: 15,
	};

	function shiftedSlots(count: number): AvailabilitySlot[] {
		return Array.from({ length: count }, (_, index) => {
			const startMinutes = 9 * 60 + 10 + index * 15;
			const endMinutes = startMinutes + 15;
			return {
				windowIndex: 0,
				start: `2031-03-03T${hour(Math.floor(startMinutes / 60))}:${hour(startMinutes % 60)}:00+01:00`,
				end: `2031-03-03T${hour(Math.floor(endMinutes / 60))}:${hour(endMinutes % 60)}:00+01:00`,
				score: 24,
				contiguousFreeMinutes: 300,
				conflictCount: 0,
			};
		});
	}

	it("accepts equivalent PostgreSQL UTC offset replies", async () => {
		const body: AvailabilityBody = {
			accountId: ACCOUNT,
			durationMinutes: 30,
			windows: [
				{
					start: "2031-03-03T08:00:00Z",
					end: "2031-03-03T11:00:00+00:00",
					people: [
						known(0, [{ start: "2031-03-03T08:15:00Z", end: "2031-03-03T08:45:00+00:00" }]),
						known(1, [{ start: "2031-03-03T09:00:00Z", end: "2031-03-03T09:30:00+00:00" }]),
					],
				},
				{
					start: "2031-03-03T12:00:00Z",
					end: "2031-03-03T16:00:00+00:00",
					people: [known(0), known(1)],
				},
			],
			slots: [
				{
					...FREE_SLOT,
					start: "2031-03-03T09:45:00Z",
					end: "2031-03-03T10:15:00+00:00",
				},
			],
		};
		const mockFetch = vi
			.fn()
			.mockResolvedValue(reply([["CalendarEvent/queryAvailability", body, "0"]]));
		vi.stubGlobal("fetch", mockFetch);

		await expect(api.calendarEventQueryAvailability(ACCOUNT, knownQuery)).resolves.toEqual(body);
	});

	it("accepts whole-minute bounds with allowed all-zero fractions", async () => {
		const windows = [
			{ start: "2031-03-03T08:00:00.000Z", end: "2031-03-03T11:00:00.000Z" },
			{ start: "2031-03-03T12:00:00.0Z", end: "2031-03-03T16:00:00.000000000+00:00" },
		];
		const query: AvailabilityQuery = { ...knownQuery, windows };
		const body: AvailabilityBody = {
			accountId: ACCOUNT,
			durationMinutes: 30,
			windows: windows.map((window) => ({
				...window,
				people: [known(0), known(1)],
			})),
			slots: [
				{
					...FREE_SLOT,
					start: "2031-03-03T09:45:00.000Z",
					end: "2031-03-03T10:15:00.000Z",
				},
			],
		};
		const mockFetch = vi
			.fn()
			.mockResolvedValue(reply([["CalendarEvent/queryAvailability", body, "0"]]));
		vi.stubGlobal("fetch", mockFetch);

		await expect(api.calendarEventQueryAvailability(ACCOUNT, query)).resolves.toEqual(body);
		expect(sentBody(mockFetch).methodCalls[0][1]).toEqual({ accountId: ACCOUNT, ...query });
	});

	it("rejects a slot overlapping a busy span with a fractional tail", async () => {
		const busyTail: BusySpan = {
			start: "2031-03-03T11:14:59.900+01:00",
			end: "2031-03-03T11:14:59.950+01:00",
		};
		const body = knownBody();
		const windows = body.windows.map((window, index) =>
			index === 0
				? {
						...window,
						people: window.people.map((person, position) =>
							position === 1 ? known(1, [PEER_BUSY, busyTail]) : person,
						),
					}
				: window,
		);
		const mockFetch = vi
			.fn()
			.mockResolvedValue(
				reply([["CalendarEvent/queryAvailability", knownBody({ windows }), "0"]]),
			);
		vi.stubGlobal("fetch", mockFetch);

		await expect(api.calendarEventQueryAvailability(ACCOUNT, knownQuery)).rejects.toThrow();
	});

	it("accepts a complete twenty-result checked prefix on a relative grid", async () => {
		const body: AvailabilityBody = {
			accountId: ACCOUNT,
			durationMinutes: 15,
			windows: [{ ...shiftedWindow, people: [known(0)] }],
			slots: shiftedSlots(20),
		};
		const mockFetch = vi
			.fn()
			.mockResolvedValue(reply([["CalendarEvent/queryAvailability", body, "0"]]));
		vi.stubGlobal("fetch", mockFetch);

		await expect(api.calendarEventQueryAvailability(ACCOUNT, shiftedQuery)).resolves.toEqual(body);
	});

	it("rejects a shortened checked prefix before twenty slots", async () => {
		const body: AvailabilityBody = {
			accountId: ACCOUNT,
			durationMinutes: 15,
			windows: [{ ...shiftedWindow, people: [known(0)] }],
			slots: shiftedSlots(19),
		};
		const mockFetch = vi
			.fn()
			.mockResolvedValue(reply([["CalendarEvent/queryAvailability", body, "0"]]));
		vi.stubGlobal("fetch", mockFetch);

		await expect(api.calendarEventQueryAvailability(ACCOUNT, shiftedQuery)).rejects.toThrow();
	});

	it("rejects an off-grid slot relative to a shifted window start", async () => {
		const body: AvailabilityBody = {
			accountId: ACCOUNT,
			durationMinutes: 15,
			windows: shiftedQuery.windows.map((window) => ({ ...window, people: [known(0)] })),
			slots: [
				{
					windowIndex: 0,
					start: "2031-03-03T09:15:00+01:00",
					end: "2031-03-03T09:30:00+01:00",
					score: 24,
					contiguousFreeMinutes: 300,
					conflictCount: 0,
				},
			],
		};
		const mockFetch = vi
			.fn()
			.mockResolvedValue(reply([["CalendarEvent/queryAvailability", body, "0"]]));
		vi.stubGlobal("fetch", mockFetch);

		await expect(api.calendarEventQueryAvailability(ACCOUNT, shiftedQuery)).rejects.toThrow();
	});

	it("rejects a known row for a null required peer", async () => {
		const mixed = mixedBody();
		const body: AvailabilityBody = {
			...mixed,
			windows: mixed.windows.map((window) => ({
				...window,
				people: window.people.map((person) => (person.index === 3 ? known(3) : person)),
			})),
		};
		const mockFetch = vi
			.fn()
			.mockResolvedValue(reply([["CalendarEvent/queryAvailability", body, "0"]]));
		vi.stubGlobal("fetch", mockFetch);

		await expect(api.calendarEventQueryAvailability(ACCOUNT, validQuery)).rejects.toThrow();
	});

	it("rejects a GAL response with a duplicate directory id", async () => {
		const cards = directoryCards(2);
		const duplicateId = cards[0].id;
		const list = cards.map((card, index) => (index === 0 ? card : { ...card, id: duplicateId }));
		const mockFetch = vi
			.fn()
			.mockResolvedValue(reply([["ContactCard/galSearch", { accountId: ACCOUNT, list }, "0"]]));
		vi.stubGlobal("fetch", mockFetch);

		await expect(api.calendarDirectorySearch(ACCOUNT, "Synthetic Person")).rejects.toThrow();
	});
	it("accepts primary, alias, and UPN addresses while preserving exact GAL card identity", async () => {
		const card = {
			id: "901",
			email: "primary@example.test",
			displayName: "Synthetic Alias Person",
			addresses: [
				{ email: "primary@example.test", type: "primary", isPrimary: true },
				// directory_address_set preserves each mailbox alias flag.
				{ email: "alias@example.test", type: "alias", isPrimary: true },
				{ email: "upn@example.test", type: "upn", isPrimary: false },
			],
		};
		const mockFetch = vi
			.fn()
			.mockResolvedValue(
				reply([["ContactCard/galSearch", { accountId: ACCOUNT, list: [card] }, "0"]]),
			);
		vi.stubGlobal("fetch", mockFetch);

		const result = await api.calendarDirectorySearch(ACCOUNT, "Synthetic Alias");

		expect(result).toEqual([card]);
		expect(result[0].id).toBe("901");
		expect(result[0].email).toBe("primary@example.test");
		expect(result[0].addresses).toEqual(card.addresses);
	});

	it.each([
		[
			"malformed uppercase address email",
			[{ email: "Primary@Example.Test", type: "primary", isPrimary: true }],
		],
		[
			"duplicate primary",
			[
				{ email: "primary@example.test", type: "primary", isPrimary: true },
				{ email: "second-primary@example.test", type: "primary", isPrimary: true },
			],
		],
		[
			"out-of-order primary",
			[
				{ email: "alias@example.test", type: "alias", isPrimary: false },
				{ email: "primary@example.test", type: "primary", isPrimary: true },
			],
		],
		[
			"primary type marked non-primary",
			[{ email: "primary@example.test", type: "primary", isPrimary: false }],
		],
		[
			"UPN marked primary",
			[{ email: "login@example.test", type: "upn", isPrimary: true }],
		],
	] as [string, Record<string, unknown>[]][]
	)("rejects a GAL card with %s", async (_name, addresses) => {
		const list = [{ ...directoryCards(1)[0], addresses }];
		const mockFetch = vi
			.fn()
			.mockResolvedValue(reply([["ContactCard/galSearch", { accountId: ACCOUNT, list }, "0"]]));
		vi.stubGlobal("fetch", mockFetch);

		await expect(api.calendarDirectorySearch(ACCOUNT, "Synthetic Person")).rejects.toThrow();
	});

	it.each([
		["a numeric id", { id: 901 }],
		["a zero id", { id: "0" }],
		["a leading-zero id", { id: "0901" }],
		["an overflow id", { id: "9223372036854775808" }],
		["an empty email", { email: "" }],
		["a padded email", { email: " person-901@example.test" }],
		["whitespace in email", { email: "person 901@example.test" }],
		["a blank displayName", { displayName: "   " }],
	] as [string, Record<string, unknown>][])(
		"rejects a GAL card with %s",
		async (_name, patch) => {
			const list = [{ ...directoryCards(1)[0], ...patch }];
			const mockFetch = vi
				.fn()
				.mockResolvedValue(
					reply([["ContactCard/galSearch", { accountId: ACCOUNT, list }, "0"]]),
				);
			vi.stubGlobal("fetch", mockFetch);

			await expect(
				api.calendarDirectorySearch(ACCOUNT, "Synthetic Person"),
			).rejects.toThrow();
		},
	);

	it("rejects an overlong GAL search before dispatch", async () => {
		const mockFetch = vi.fn();
		vi.stubGlobal("fetch", mockFetch);

		await expect(
			api.calendarDirectorySearch(ACCOUNT, "a".repeat(201)),
		).rejects.toThrow();
		expect(mockFetch).not.toHaveBeenCalled();
	});

	it.each(["", "0", "042", "-1", "x", "9223372036854775808", " 42", "42 "])(
		"rejects both reads with invalid canonical account id %s",
		async (accountId) => {
			const mockFetch = vi.fn();
			vi.stubGlobal("fetch", mockFetch);

			await expect(
				api.calendarDirectorySearch(accountId, "Synthetic Person"),
			).rejects.toThrow();
			await expect(api.calendarEventQueryAvailability(accountId, knownQuery)).rejects.toThrow();
			expect(mockFetch).not.toHaveBeenCalled();
		},
	);

	it("rejects an already-aborted GAL search before dispatch", async () => {
		const controller = new AbortController();
		controller.abort();
		const mockFetch = vi.fn();
		vi.stubGlobal("fetch", mockFetch);

		await expect(
			api.calendarDirectorySearch(ACCOUNT, "Synthetic Person", controller.signal),
		).rejects.toMatchObject({ name: "AbortError" });
		expect(mockFetch).not.toHaveBeenCalled();
	});

	it("rejects a pending GAL search when its signal aborts", async () => {
		const controller = new AbortController();
		const mockFetch = vi.fn(
			(_url: unknown, init?: { signal?: AbortSignal }) =>
				new Promise((_resolve, reject) => {
					const abort = () =>
						reject(new DOMException("Synthetic abort", "AbortError"));
					if (init?.signal?.aborted) {
						abort();
						return;
					}
					init?.signal?.addEventListener("abort", abort, { once: true });
				}),
		);
		vi.stubGlobal("fetch", mockFetch);

		const request = api.calendarDirectorySearch(ACCOUNT, "Synthetic Person", controller.signal);
		expect(mockFetch).toHaveBeenCalledTimes(1);
		controller.abort();

		await expect(request).rejects.toMatchObject({ name: "AbortError" });
	});

	it("rejects a slot with fractional contiguousFreeMinutes", async () => {
		const mockFetch = vi
			.fn()
			.mockResolvedValue(
				reply([
					[
						"CalendarEvent/queryAvailability",
						knownBody({ slots: [{ ...FREE_SLOT, contiguousFreeMinutes: 90.5 }] }),
						"0",
					],
				]),
			);
		vi.stubGlobal("fetch", mockFetch);

		await expect(api.calendarEventQueryAvailability(ACCOUNT, knownQuery)).rejects.toThrow();
	});
});
