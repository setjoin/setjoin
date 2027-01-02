/** Host evidence for one signed version. Both digests cover PDF bytes, never the outer frame. */
export interface EnvelopeEvidence {
	readonly result: 'encrypted_outer_intact' | 'unwrapped' | 'tampered' | 'wrong_key';
	readonly truncated?: boolean;
	readonly signatureVerified?: boolean;
	readonly signedSha256?: string | null;
	readonly unwrappedSha256?: string | null;
	readonly signedByteLength?: number;
	readonly unwrappedByteLength?: number;
}

export interface EnvelopeProps {
	featureEnabled?: boolean;
	evidence?: EnvelopeEvidence | null;
}

type BlockedStatus = 'disabled' | 'encrypted_outer_intact' | 'tampered' | 'wrong_key'
	| 'signature_unverified';

export type EnvelopeState =
	| { status: BlockedStatus; canExport: false }
	| { status: 'unwrapped_verified'; canExport: true; signedSha256: string };

function blocked(status: BlockedStatus): EnvelopeState {
	return { status, canExport: false };
}

function isSha256(value: unknown): value is string {
	return typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
}

/** Only the server can authorize export and verify the signature on this exact version. */
export function envelopeModel(props: EnvelopeProps = {}): EnvelopeState {
	if (props.featureEnabled !== true) return blocked('disabled');
	const { evidence } = props;
	if (!evidence || typeof evidence !== 'object' || Array.isArray(evidence)) return blocked('signature_unverified');
	const fields = [
		'result', 'truncated', 'signatureVerified', 'signedSha256', 'unwrappedSha256',
		'signedByteLength', 'unwrappedByteLength'
	] as const;
	if (fields.some(key => key in evidence && !Object.hasOwn(evidence, key))) {
		return blocked('signature_unverified');
	}

	// A live digest getter can change which fields the receipt owns between reads.
	const getters: Partial<Record<keyof EnvelopeEvidence, () => unknown>> = {};
	const read = <K extends keyof EnvelopeEvidence>(key: K) => {
		const field = Object.getOwnPropertyDescriptor(evidence, key);
		if (!field) return undefined;
		if (field.get) getters[key] = field.get;
		return evidence[key];
	};

	const result = read('result');
	const truncated = read('truncated');
	if (result === 'wrong_key') return blocked('wrong_key');
	if (result === 'tampered' || truncated === true) return blocked('tampered');

	const signedSha256 = read('signedSha256');
	const unwrappedSha256 = read('unwrappedSha256');
	const signedByteLength = read('signedByteLength');
	const unwrappedByteLength = read('unwrappedByteLength');
	if (signedSha256 != null && unwrappedSha256 != null && signedSha256 !== unwrappedSha256) {
		return blocked('tampered');
	}
	if (signedByteLength != null && unwrappedByteLength != null && signedByteLength !== unwrappedByteLength) {
		return blocked('tampered');
	}
	// An intact encrypted frame alone says nothing about the signature on its contents.
	if (result === 'encrypted_outer_intact') return blocked('encrypted_outer_intact');
	if (result !== 'unwrapped' || truncated !== false || read('signatureVerified') !== true
		|| !isSha256(signedSha256) || !isSha256(unwrappedSha256)
		|| typeof signedByteLength !== 'number' || !Number.isSafeInteger(signedByteLength)
		|| signedByteLength <= 0 || unwrappedByteLength == null) {
		return blocked('signature_unverified');
	}
	if (props.evidence !== evidence) return blocked('signature_unverified');
	if (props.featureEnabled !== true) return blocked('disabled');
	const verified = {
		result, truncated, signatureVerified: true, signedSha256, unwrappedSha256, signedByteLength, unwrappedByteLength
	};
	for (const key of fields) {
		const field = Object.getOwnPropertyDescriptor(evidence, key);
		if (!field || (Object.hasOwn(field, 'value')
			? field.value !== verified[key]
			: !field.get || field.get !== getters[key])) {
			return blocked('signature_unverified');
		}
	}
	return { status: 'unwrapped_verified', canExport: true, signedSha256 };
}
