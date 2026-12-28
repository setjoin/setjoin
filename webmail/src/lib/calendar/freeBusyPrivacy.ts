export type FreeBusyStatus = 'Free' | 'Busy' | 'Tentative' | 'OOF';
export type Visibility = 'BusyOnly' | 'Limited' | 'Full';

interface Slot {
	readonly status: FreeBusyStatus;
	readonly subject?: string;
	readonly location?: string;
	readonly attendees?: readonly string[];
}

/** The grant is the viewer's effective permission, independent of the requested visibility. */
interface Viewer {
	readonly sameTenant: boolean;
	readonly grant: Visibility | 'None';
}

/** Display only. The server must authorize availability before returning any slot. */
export function projectFreeBusy(
	event: Slot & { readonly privacy?: 'public' | 'private' | 'secret' },
	visibility: Visibility = 'BusyOnly',
	viewer?: Viewer | null
): Slot | null {
	const status = event?.status;
	if (status !== 'Free' && status !== 'Busy' && status !== 'Tentative' && status !== 'OOF') return null;

	// Construct a new allowlist at each level. Never copy the event or inspect hidden details.
	if (viewer?.sameTenant !== true || event.privacy !== 'public'
		|| (viewer.grant !== 'Limited' && viewer.grant !== 'Full')
		|| (visibility !== 'Limited' && visibility !== 'Full')) return { status };

	const { subject, location } = event;
	const limited: Slot = {
		status,
		...(typeof subject === 'string' && { subject }),
		...(typeof location === 'string' && { location })
	};
	if (visibility !== 'Full' || viewer.grant !== 'Full') return limited;
	const { attendees } = event;
	return Array.isArray(attendees) && attendees.every(name => typeof name === 'string')
		? { ...limited, attendees: [...attendees] }
		: limited;
}

export interface VisibilityPreview {
	readonly current: Visibility;
	readonly pending: 'Limited' | 'Full' | null;
}

/** Only narrowing takes effect immediately. Replacing a proposal drops the previous warning. */
export function requestVisibility(current: Visibility, requested: string): VisibilityPreview {
	if (requested !== 'Limited' && requested !== 'Full') return { current: 'BusyOnly', pending: null };
	if (current === 'Full' || current === requested) return { current: requested, pending: null };
	return { current, pending: requested };
}
