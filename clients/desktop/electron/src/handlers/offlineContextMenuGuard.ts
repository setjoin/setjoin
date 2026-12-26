import { isProxy } from "node:util/types";

export const MAX_CONTEXT_MENU_ITEMS = 6;
export const MAX_SELECTION_HINT_BYTES = 256;

const itemIds = ["undo", "redo", "cut", "copy", "paste", "selectAll"] as const;
export type OfflineContextMenuItemId = (typeof itemIds)[number];

export interface OfflineContextMenuOptions {
	readonly enabled?: boolean;
}

type SessionState = "locked" | "unlocked" | "suspended" | "revoked";
type DenialReason =
	| Exclude<SessionState, "unlocked">
	| "disabled"
	| "invalid-request"
	| "clipboard-denied";

function deny(reason: DenialReason) {
	return Object.freeze({ allowed: false, reason } as const);
}

function allow(ids: OfflineContextMenuItemId[]) {
	return Object.freeze({ allowed: true, itemIds: Object.freeze(ids) } as const);
}

export type OfflineContextMenuDecision = ReturnType<typeof allow> | ReturnType<typeof deny>;

function plain(value: unknown): value is object {
	return (
		typeof value === "object" &&
		value !== null &&
		!isProxy(value) &&
		!Array.isArray(value) &&
		Object.getPrototypeOf(value) === Object.prototype
	);
}

function own(record: object, key: string): unknown {
	const field = Object.getOwnPropertyDescriptor(record, key);
	return field?.enumerable === true && Object.hasOwn(field, "value") ? field.value : undefined;
}

function readFlag(record: unknown, key: string): boolean | null {
	if (!plain(record) || Reflect.ownKeys(record).length !== 1) return null;
	const value = own(record, key);
	return typeof value === "boolean" ? value : null;
}

function validHint(value: unknown): boolean {
	return (
		typeof value === "string" &&
		value.length <= MAX_SELECTION_HINT_BYTES &&
		Buffer.byteLength(value) <= MAX_SELECTION_HINT_BYTES &&
		!/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/u.test(value)
	);
}

function readItems(request: unknown): OfflineContextMenuItemId[] | null {
	if (!plain(request)) return null;
	const hasHint = Object.hasOwn(request, "selectionHint");
	if (
		Reflect.ownKeys(request).length !== (hasHint ? 2 : 1) ||
		(hasHint && !validHint(own(request, "selectionHint")))
	) {
		return null;
	}
	const items = own(request, "itemIds");
	if (
		isProxy(items) ||
		!Array.isArray(items) ||
		Object.getPrototypeOf(items) !== Array.prototype ||
		items.length === 0 ||
		items.length > MAX_CONTEXT_MENU_ITEMS ||
		Reflect.ownKeys(items).length !== items.length + 1
	) {
		return null;
	}
	// Read only dense own data slots. Never invoke a supplied iterator or copy a role/template.
	const ids: OfflineContextMenuItemId[] = [];
	for (let index = 0; index < items.length; index++) {
		const value = own(items, String(index));
		const id = itemIds.find((candidate) => candidate === value);
		if (!id || ids.includes(id)) return null;
		ids.push(id);
	}
	return ids;
}

/**
 * ADR-013 main only. Bind one guard per login after sender validation, unlock
 * after authentication and revoke on logout. Pass { itemIds, selectionHint? }
 * separately from current main-owned clipboard permission. Recheck on click.
 * Build fixed handlers from approved IDs only. Clipboard operations still go
 * through the offline clipboard guard, never Electron's automatic edit roles.
 */
export function createOfflineContextMenuGuard(...config: [options?: OfflineContextMenuOptions]) {
	const enabled = config.length === 1 && readFlag(config[0], "enabled") === true;
	let state: SessionState = "locked";

	function decide(
		...args: [request: unknown, policy?: { readonly clipboardAllowed: boolean }]
	): OfflineContextMenuDecision {
		if (!enabled) return deny("disabled");
		if (state !== "unlocked") return deny(state);
		if (args.length !== 1 && args.length !== 2) return deny("invalid-request");
		const clipboard = args.length === 2 ? readFlag(args[1], "clipboardAllowed") : false;
		if (clipboard === null) return deny("invalid-request");
		const ids = readItems(args[0]);
		if (!ids) return deny("invalid-request");
		if (!clipboard && ids.some((id) => id === "cut" || id === "copy" || id === "paste")) {
			return deny("clipboard-denied");
		}
		return allow(ids);
	}

	function unlock(...args: []) {
		if (enabled && state !== "revoked" && args.length === 0) state = "unlocked";
	}

	function lock() {
		if (state === "unlocked") state = "locked";
	}

	function suspend() {
		if (state !== "revoked") state = "suspended";
	}

	function revoke() {
		state = "revoked";
	}

	return Object.freeze({ decide, unlock, lock, suspend, revoke });
}
