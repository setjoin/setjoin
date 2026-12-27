import { SvelteURL } from 'svelte/reactivity';

export async function deploymentAccepted(response: Response): Promise<boolean> {
	if (response.status !== 202) return false;
	const receipt = await response.json().catch(() => null);
	return receipt?.status === 'deploying';
}

// The wizard returns an empty string before the first job. On restart it
// restores recorded steps as "resumed", without confirming remote state.
export function deploymentPhase(status: unknown) {
	switch (status) {
		case '':
		case 'config':
			return 'empty';
		case 'deploying':
		case 'verifying':
			return 'active';
		case 'resumed':
		case 'done':
		case 'failed':
			return status;
		default:
			return 'unknown';
	}
}

export function allowsDeployment(status: unknown) {
	const phase = deploymentPhase(status);
	return phase === 'empty' || phase === 'done' || phase === 'failed';
}

function sshEndpoint(host: string) {
	const value = host.trim().toLowerCase();
	try {
		// URL parsing canonicalizes bracketed IPv6 and decimal ports.
		const url = new SvelteURL(`ssh://${value}`);
		return `${url.hostname}:${url.port || '22'}`;
	} catch {
		return value;
	}
}

export function duplicateHost(hosts: string[]) {
	const endpoints = hosts.map(sshEndpoint);
	return hosts.find((_, i) => endpoints.indexOf(endpoints[i]) !== i);
}
