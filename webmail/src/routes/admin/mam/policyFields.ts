export type PolicyProblem =
	| 'keyEmpty'
	| 'keyLength'
	| 'keyFormat'
	| 'valueEmpty'
	| 'valueLength';

export function policyProblem(key: string, value: string): PolicyProblem | null {
	if (key.length === 0) return 'keyEmpty';
	if (key.length > 128) return 'keyLength';
	if (!/^[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)*$/.test(key)) return 'keyFormat';
	if (value.trim().length === 0) return 'valueEmpty';
	if (value.length > 256) return 'valueLength';
	return null;
}

export function parseGroupId(text: string): number | null {
	if (!/^[1-9][0-9]*$/.test(text)) return null;
	const id = Number(text);
	return Number.isSafeInteger(id) ? id : null;
}
