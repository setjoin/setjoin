/** An ID must identify exactly one record without truncation or rounding. */
export function parseAdminId(raw: string | null | undefined): number | null {
	if (!raw || !/^[1-9]\d*$/.test(raw)) return null;
	const id = Number(raw);
	return Number.isSafeInteger(id) ? id : null;
}
