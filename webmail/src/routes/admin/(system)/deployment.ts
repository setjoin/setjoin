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

export function duplicateHost(hosts: string[]) {
	return hosts.find((host, i) => hosts.slice(0, i).some(other => other.toLowerCase() === host.toLowerCase()));
}
