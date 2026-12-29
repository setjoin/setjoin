import { envelope } from './fixtures';

export function signerState() {
	const signers = $state([...envelope.signers]);
	return signers;
}
