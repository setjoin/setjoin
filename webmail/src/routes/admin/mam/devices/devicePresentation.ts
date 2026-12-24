/** Shared semantic badge variants for MAM device presentation. */
export type DeviceBadgeVariant = 'neutral' | 'success' | 'warning' | 'danger';

const COMPLIANCE_VARIANTS: Record<string, DeviceBadgeVariant> = {
	compliant: 'success',
	non_compliant: 'danger',
	grace: 'warning',
	quarantined: 'danger',
};

export function complianceVariant(status: string): DeviceBadgeVariant {
	return COMPLIANCE_VARIANTS[status] ?? 'neutral';
}

export function severityVariant(severity: string): DeviceBadgeVariant {
	if (severity === 'critical' || severity === 'error') return 'danger';
	return severity === 'warn' ? 'warning' : 'neutral';
}
