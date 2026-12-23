export type PolicyProblem = 'keyEmpty' | 'valueEmpty';

/**
 * Validate a policy form submission against the server contract.
 *
 * `server/crates/domains/devices/src/mam.rs` accepts any string-valued policy map;
 * there is no key format or length limit (the conformance oracle stores the key
 * `pin/a+b <&>` and values such as `<b>&é</b>\u2028`). The UI therefore rejects only
 * truly empty required inputs. Stored rows are not re-validated, so legacy rows
 * remain clearable and removable under their original key and value.
 */
export function policyProblem(key: string, value: string): PolicyProblem | null {
	if (key.length === 0) return 'keyEmpty';
	if (value.length === 0) return 'valueEmpty';
	return null;
}

/**
 * Parse a user-entered group ID. The service stores `group_id` as bigint and the
 * conformance oracle writes 0 and negative IDs, so any canonical decimal safe
 * integer is accepted. JSON numbers cannot round-trip beyond the safe range, so
 * larger stored IDs stay read-only rather than being sent as a different value.
 */
export function parseGroupId(text: string): number | null {
	if (!/^(?:0|-?[1-9][0-9]*)$/.test(text)) return null;
	const id = Number(text);
	return Number.isSafeInteger(id) ? id : null;
}
