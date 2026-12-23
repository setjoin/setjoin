import { isEmail } from '$lib/validation';

export interface BlockedAction {
	id: 'request_approval' | 'install_app' | 'contact_admin' | 'check_again';
	primary: boolean;
	labelKey: string;
}

export interface BlockedCopy {
	titleKey: string;
	bodyKey: string;
	actions: BlockedAction[];
}

// A compatible native bridge does not establish support for self-enrollment.
export function blockedCopy(native: boolean): BlockedCopy {
	const actions: BlockedAction[] = [];
	if (!native) {
		actions.push({ id: 'install_app', primary: true, labelKey: 'device_lockdown.blocked.install' });
	}
	actions.push({ id: 'contact_admin', primary: native, labelKey: 'device_lockdown.blocked.contact' });
	return {
		titleKey: 'device_lockdown.blocked.title',
		bodyKey: native ? 'device_lockdown.blocked.native_body' : 'device_lockdown.blocked.body',
		actions,
	};
}

// Only one plain mailbox is allowed in a contact link. Reject URI parameters,
// encoded delimiters, address lists and invalid domain labels.
const validateEmail = isEmail();
function mailbox(value: unknown): string | null {
	if (typeof value !== 'string' || validateEmail(value)) return null;
	const [local, domain] = value.split('@');
	if (!/^[\p{L}\p{M}\p{N}._+'-]+$/u.test(local)) return null;
	const labels = domain.split('.');
	return labels.every(label => /^[\p{L}\p{N}](?:[\p{L}\p{M}\p{N}-]{0,61}[\p{L}\p{N}])?$/u.test(label))
		? value : null;
}

export function supportMailbox(configured: unknown, username: unknown): string | null {
	const help = mailbox(configured);
	if (help) return help;
	const owner = mailbox(username);
	return owner ? mailbox('admin' + owner.slice(owner.indexOf('@'))) : null;
}

// The seven entries in server/crates/domains/static/src/downloads.rs.
// The server owns version selection and redirects. Never use a manifest URL.
const packages = [
	{ slug: 'macos-arm64', ext: 'dmg', label: 'macOS · Apple Silicon (ARM64)' },
	{ slug: 'macos-x86_64', ext: 'dmg', label: 'macOS · Intel (x64)' },
	{ slug: 'windows-x86_64', ext: 'msi', label: 'Windows · x64' },
	{ slug: 'windows-arm64', ext: 'msi', label: 'Windows · ARM64' },
	{ slug: 'linux-x86_64', ext: 'AppImage', label: 'Linux · x64' },
	{ slug: 'linux-x86_64-deb', ext: 'deb', label: 'Linux · x64' },
	{ slug: 'linux-x86_64-rpm', ext: 'rpm', label: 'Linux · x64' },
] as const;

export function installationOptions(data: unknown) {
	if (!data || typeof data !== 'object' || !('platforms' in data) || !Array.isArray(data.platforms) ||
		!('versions' in data) || !data.versions || typeof data.versions !== 'object' || Array.isArray(data.versions)) {
		throw new Error('Invalid download manifest');
	}
	const available = new Set<string>();
	for (const record of data.platforms) {
		if (!record || typeof record.slug !== 'string' || typeof record.ext !== 'string') {
			throw new Error('Invalid download platform');
		}
		if (packages.some(item => item.slug === record.slug && item.ext === record.ext)) {
			available.add(record.slug);
		}
	}
	return packages.filter(item => available.has(item.slug));
}
