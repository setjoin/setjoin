import type { CalendarEvent } from '$lib/types/jmap';

// This local symbol survives drag previews copied by object spread. It never
// becomes a field of a JSON event patch.
export const originalSlot = Symbol('original calendar occurrence');
export type CalendarOccurrence = CalendarEvent & {
	[originalSlot]?: string;
	recurrenceId?: string | null;
};

// The getter's embedded override omits the detached row's alarm. A drag
// always shifts the displayed master alarm. The form does the same when the
// user changes only the time. Keep an explicit reminder change or clear.
function inheritedAlarms(event: CalendarEvent, patch: Partial<CalendarEvent>): boolean {
	const next = patch.valarm;
	if (!patch.start || !event.valarm?.length || !next || event.valarm.length !== next.length) return false;
	const delta = Date.parse(patch.start) - Date.parse(event.start);
	return event.valarm.every((alarm, index) =>
		alarm.action === next[index].action &&
		Date.parse(alarm.trigger) + delta === Date.parse(next[index].trigger));
}

// A projected exception carries defaults from the master for fields missing
// in recurrenceOverrides. Omit unchanged defaults so the reducer keeps the
// actual detached values when editing just this occurrence.
export function occurrencePatch(event: CalendarEvent, data: Partial<CalendarEvent>, drag: boolean) {
	const patch = { ...data };
	if (patch.privacy === (event.privacy || 'public')) delete patch.privacy;
	if (patch.color === (event.color || null)) delete patch.color;
	if (patch.isAllDay === !!event.isAllDay) delete patch.isAllDay;
	if (drag || inheritedAlarms(event, patch)) delete patch.valarm;
	return patch;
}
