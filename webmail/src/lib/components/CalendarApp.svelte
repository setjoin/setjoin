<svelte:options runes={true} />

<script lang="ts">
	import { onMount, onDestroy, tick } from 'svelte';
	import { derived } from 'svelte/store';
	import { SvelteDate, SvelteSet } from 'svelte/reactivity';
	import { checkedAvailability, isPositiveBigIntId } from '$lib/jmap/calendarAvailability';
	import { goto } from '$app/navigation';

	import { user, authGeneration, impersonating } from '$lib/stores/auth';
	import PimShell from '$lib/components/PimShell.svelte';
	import { Dialog, Drawer, Button, IconButton, Input, Select, Textarea, Checkbox, ListSkeleton, EmptyState, Tooltip } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import RecurrenceEditor from '$lib/components/calendar/RecurrenceEditor.svelte';
	import RoomFinder from '$lib/components/calendar/RoomFinder.svelte';
	import ShareCalendarDialog from '$lib/components/calendar/ShareCalendarDialog.svelte';
	import AvailabilityResults from '$lib/components/calendar/AvailabilityResults.svelte';
	import { buildRrule, parseEditableRrule, type RecurrenceParts } from '$lib/calendar/rrule';
	import { safeColor, localDayKey, localMinute, readLocalMinute } from '$lib/calendar/format';
	import { printAgenda } from '$lib/calendar/printAgenda';
	import { t, locale, localeCode } from '$lib/i18n';
	import {
		calendars, selectedDate, selectedCalendarIds, viewMode,
		visibleCalendarIds, sharedOwners, loadCalendars, toggleCalendarVisibility,
		getViewRange, findFreeSlots, identities, loadIdentities,
		openSharedCalendar, listDelegations, rsvpOnBehalf,
		sendMeetingUpdate, proposeNewTime, importEvents, readCalendarEvent, readCalendarAvailability, searchCalendarPeople
	} from '$lib/stores/calendar';
	import { calendarEvents as eventsStore } from '$lib/stores/calendarEvents.svelte';
	import { CalendarActionStore, type CalendarActionHost } from '$lib/stores/calendarActionStore.svelte';
	import { getWebmailSyncCoordinator, subscribeMailboxInvalidated } from '$lib/sync/webmail/runtime.svelte';
	import { createJmapRefreshAdapter, PIM_DEBOUNCE_MS } from '$lib/sync/webmail/adapters/jmapOnline';
	import { calendarSubscriptions, formatSyncedAgo } from '$lib/stores/calendarSubscriptions.svelte';
	import { fetchTasks, isTaskAccessLoss, priorityColor } from '$lib/stores/tasks';
	import { parseError } from '$lib/errors';
	import type { JmapSession, CalendarEvent, FreeSlot, EventAttendee, Delegation, EventAlarm, Task, AvailabilityResult, AvailabilityQuery, AvailabilityInterval, AvailabilitySlot, ContactCard } from '$lib/types/jmap';
	import { effectiveCaps, jmapSession } from '$lib/stores/session';
	import * as meetApi from '$lib/meet/api';
	import { updateEvent } from '$lib/stores/calendar';

	// "Remind me" presets — minutes before start (or 'none'). buildValarm() turns the
	// selection into an ABSOLUTE trigger client-side so the server stores no relative rule.
	const REMINDER_OPTIONS = ['none', '0', '5', '15', '30', '60', '1440'];
	function reminderLabel(v: string): string {
		switch (v) {
			case 'none': return t('calendar.reminder_none');
			case '0': return t('calendar.reminder_start');
			case '5': return t('calendar.reminder_5m');
			case '15': return t('calendar.reminder_15m');
			case '30': return t('calendar.reminder_30m');
			case '60': return t('calendar.reminder_1h');
			case '1440': return t('calendar.reminder_1d');
			default: return v;
		}
	}
	// Absolute-trigger alerts from the selected offset. Empty array clears any reminder.
	function buildValarm(start: Date, reminder: string): EventAlarm[] {
		if (reminder === 'none') return [];
		const trigger = new Date(start.getTime() - Number(reminder) * 60000);
		return [{ trigger: trigger.toISOString(), action: 'DISPLAY' }];
	}
	// Move absolute triggers together, retaining custom offsets and alarm metadata.
	function shiftedAlarms(alarms: CalendarEvent['valarm'], delta: number) {
		if (!delta || !Array.isArray(alarms) || !alarms.length) return;
		return alarms.map((alarm) => {
			if (typeof alarm?.trigger !== 'string') return alarm;
			const shifted = new Date(Date.parse(alarm.trigger) + delta);
			if (!Number.isFinite(shifted.getTime())) return alarm;
			return { ...alarm, trigger: shifted.toISOString() };
		});
	}
	// Reverse a stored valarm back to the nearest preset for the edit modal.
	function reminderFromValarm(event: CalendarEvent): string {
		const trig = event.valarm?.[0]?.trigger;
		if (!trig || !event.start) return 'none';
		const mins = Math.round((new Date(event.start).getTime() - new Date(trig).getTime()) / 60000);
		return REMINDER_OPTIONS.includes(String(mins)) ? String(mins) : 'none';
	}

	let error = $state('');
	// Mutation orchestration (create/update/delete, RSVP, drag-commit, occurrence
	// scope — with the saving/deleting/responding flags and the drag rollbacks)
	// lives in CalendarActionStore; this component owns visible-range refresh
	// coordination (events + due tasks) via CalendarActionHost.
	const actionHost: CalendarActionHost = {
		reload: () => refreshEvents(),
		patchEventTimes: (id, start, end, guard) => {
			// A failed write may outlive the view. Only reconcile the exact cached
			// preview. A reload, reset or a different occurrence invalidates it.
			if (!alive && (
				guard?.expectedVersion === undefined ||
				guard.occurrenceToken === undefined ||
				guard.expectedStart === undefined ||
				guard.expectedEnd === undefined
			)) return;
			eventsStore.patchEventTimes(id, start, end, guard);
		}
	};
	const actionStore = new CalendarActionStore(actionHost);
	// Validation and write errors belong to the dialog that initiated the operation.
	const editorId = $props.id();
	let draftAtOpen = '';
	let discardOpen = $state(false);
	let dialogError = $state('');
	let dialogAlert = $state<HTMLElement>();
	let invalidField = $state<keyof typeof form | null>(null);
	let savingMeeting = $state(false);
	type MeetingChange = { id: string; title: string; start?: string; end?: string; attach: boolean };
	let savedChange = $state<MeetingChange | null>(null);
	let meetingUnconfirmed = $state(false);
	let writeBusy = $derived(actionStore.saving || actionStore.deleting || savingMeeting);

	// Propose-new-time (iTIP COUNTER) dialog
	let showProposeModal = $state(false);
	let proposing = $state(false);
	let proposeError = $state('');
	let proposeStart = $state('');
	let proposeEnd = $state('');
	let showModal = $state(false);
	let modalMode = $state<'create' | 'edit' | 'detail'>('create');
	let editingEvent = $state.raw<CalendarEvent | null>(null);

	let form = $state({
		title: '',
		calendarId: '',
		startDate: '',
		startTime: '09:00',
		endDate: '',
		endTime: '10:00',
		allDay: false,
		location: '',
		description: '',
		attendees: '',
		optionalAttendees: '',
		delegatedFrom: '',
		color: '', // '' = inherit the calendar's color
		freeBusyStatus: 'busy', // organizer's own busy status; orthogonal to attendee RSVP
		privacy: 'public', // 'private' hides details from shared viewers (server-side redacted)
		reminder: 'none', // "Remind me" offset (minutes before start, or 'none')
		addMeet: false // Meet B1 Task 16: "Add setjoin Meet" toggle (spec §3.2 calendar hook)
	});

	// Compare the editable projections so an unchanged rule never enters a patch.
	const originalRecurrence = $derived(parseEditableRrule(editingEvent?.recurrenceRule));
	let recurrenceParts = $state<RecurrenceParts | null>(null);
	const canSetTentative = $derived(!editingEvent?.status ||
		editingEvent.status === 'confirmed' || editingEvent.status === 'tentative');

	// Resource (room) attendees appended via the RoomFinder, kept apart from the
	// comma-separated people field so they round-trip with role:'resource'.
	let resourceAttendees = $state<EventAttendee[]>([]);

	// Working-hours shading + scheduling prefill (webmail-only, localStorage). Parsed to a
	// whole hour once; workEnd<=workStart disables shading (no inverted band).
	const storedWorkStart = localStorage.getItem('sj-cal-work-start') || '09:00';
	const storedWorkEnd = localStorage.getItem('sj-cal-work-end') || '17:00';
	let workStart = $state(storedWorkStart);
	let workEnd = $state(storedWorkEnd);
	function parseHour(hhmm: string, fallback: number): number {
		const m = /^(\d{1,2}):(\d{2})$/.exec(hhmm || '');
		if (!m) return fallback;
		const h = Number(m[1]);
		return h >= 0 && h <= 23 ? h : fallback;
	}
	let workStartHr = $derived(parseHour(workStart, 9));
	let workEndHr = $derived(parseHour(workEnd, 17));
	function isOffHours(h: number): boolean {
		if (workEndHr <= workStartHr) return false; // graceful: no shading on an inverted/empty range
		return h < workStartHr || h >= workEndHr;
	}
	function persistWorkHours() {
		localStorage.setItem('sj-cal-work-start', workStart);
		localStorage.setItem('sj-cal-work-end', workEnd);
	}

	// Second (display-only) time zone. Native IANA list; a bad stored value is dropped so
	// it can never blank the grid (toLocaleString throws on an invalid timeZone).
	const TIMEZONES: string[] = (() => {
		try { return (Intl as { supportedValuesOf?: (k: string) => string[] }).supportedValuesOf?.('timeZone') ?? []; }
		catch { return []; }
	})();
	function validTz(tz: string): boolean {
		if (!tz) return false;
		try { new Date().toLocaleString(localeCode(), { timeZone: tz }); return true; }
		catch { return false; }
	}
	let tz2 = $state((() => {
		const stored = localStorage.getItem('sj-cal-tz2') || '';
		return validTz(stored) ? stored : '';
	})());
	function persistTz2() {
		localStorage.setItem('sj-cal-tz2', tz2);
	}
	function hourText(h: number) {
		return `${String(h).padStart(2, '0')}:00`;
	}
	// Keep 24 wall-clock rows but never offer a skipped hour as a different instant.
	function localHour(day: Date, h: number) {
		return readLocalMinute(`${localDayKey(day)}T${hourText(h)}`);
	}
	// Label for hour h of the anchor day in tz2, anchored to a real date so the DST offset
	// is correct. Guarded: an invalid tz yields '' rather than throwing.
	function formatHourTz(day: Date, h: number, tz: string): string {
		try {
			return localHour(day, h)?.toLocaleString(dateLocale, {
				timeZone: tz, hour: '2-digit', minute: '2-digit', hourCycle: 'h23'
			}) ?? '';
		} catch {
			return '';
		}
	}

	// A3 dialogs.
	let showRoomFinder = $state(false);
	let showShareDialog = $state(false);
	let shareCalendarId = $state('');
	let shareCalendarName = $state('');
	let showOpenSharedDialog = $state(false);
	let openSharedEmail = $state('');
	let openSharedError = $state('');

	// ICS import dialog.
	let showImportDialog = $state(false);
	let importCalendarId = $state('');
	let importStrategy = $state<'skip' | 'overwrite' | 'rename'>('skip');
	let importing = $state(false);
	let importError = $state('');
	let importResult = $state('');
	let importFileEl = $state<HTMLInputElement | null>(null);

	// Webcal/ICS subscribe dialog (WAVE-5 #10) — a live external URL, unlike
	// import's one-shot file upload.
	let showSubscribeDialog = $state(false);
	let subscribeUrl = $state('');
	let subscribeName = $state('');
	let subscribing = $state(false);
	let subscribeError = $state('');

	// Occurrence-vs-series prompt visibility (the pending event/drag context it
	// acts on is actionStore.scopePending).
	let showScopePrompt = $state(false);
	// Edit vs delete copy/styling for the scope dialog — mirrors the pending
	// action's intent (defaults to 'edit' so a stale read before scopePending is
	// set never renders the destructive delete copy).
	let scopeIntent = $derived(actionStore.scopePending?.intent ?? 'edit');
	let scopedEdit = $state.raw<{ data: Partial<CalendarEvent>; attach: boolean | null } | null>(null);
	// Occurrence patches inherit the master's rule, transparency and Meet link.
	// A split also creates a tail master without copying or applying alarms.
	const seriesOnly = $derived(!!scopedEdit && (scopedEdit.attach !== null ||
		'recurrenceRule' in scopedEdit.data || 'freeBusyStatus' in scopedEdit.data));
	const disableFollowing = $derived(seriesOnly || (scopeIntent === 'edit' &&
		!!(actionStore.scopePending?.event.valarm?.length || scopedEdit?.data.valarm?.length)));

	// Drag-to-reschedule + resize-to-change-duration (timed events, week/day views).
	type DragState = {
		id: string;
		mode: 'move' | 'resize';
		evStart: Date;
		evEnd: Date;
		currentStart: string;
		currentEnd: string;
		baseVersion: number;
		occurrenceToken?: symbol;
		grabMinute: number;         // pointer's minute-from-midnight at grab
		colEl: HTMLElement;         // the .day-column the drag started in (vertical geometry source)
		captureEl: HTMLElement;     // the .timed-event holding pointer capture (for release)
		pointerId: number;
		moved: boolean;
		startX: number;
		startY: number;
	};
	let drag = $state<DragState | null>(null);
	// INVARIANT (d) — boundary: `justDragged` (swallow the click that trails a real
	// drag) is view/drag-boundary state and stays HERE; the re-entrancy `saving`
	// guard spanning saveEvent AND applyScope lives in CalendarActionStore. The
	// pre-drag dragSnapshot/dragPatch pair lives in actionStore.scopePending.
	let justDragged = false;

	// Delegations the user may respond on behalf of.
	let delegations = $state<Delegation[]>([]);

	const dateLocale = $derived.by(() => {
		void $locale;
		return localeCode();
	});
	const days = $derived(Array.from({ length: 7 }, (_, i) =>
		new Date(2024, 0, 7 + i).toLocaleDateString(dateLocale, { weekday: 'short' })
	));
	const localZone = Intl.DateTimeFormat().resolvedOptions().timeZone;
	const HOURS = Array.from({length: 24}, (_, i) => i);

	// Scheduling assistant state
	const SEARCH_DAYS = 7;
	const SLOT_LIMIT = 20;
	const ROSTER_MAX = 32;
	const ROSTER_SUGGESTION_LIMIT = 20;
	const ROSTER_SEARCH_DEBOUNCE_MS = 250;
	const ROSTER_RESULT_TTL_MS = 60_000;
	let showSchedulingModal = $state(false);
	let schedulingLoading = $state(false);
	let schedulingError = $state('');
	let schedulingAttendees = $state('');
	let schedulingDuration = $state(30);
	let schedulingWorkStart = $state(storedWorkStart);
	let schedulingWorkEnd = $state(storedWorkEnd);
	let freeSlots = $state<FreeSlot[]>([]);
	let schedulingStartDate = $state('');
	let schedulingEndDate = $state('');
	let checkedDates = $state<{ from: number; through: number; next: number | null } | null>(null);
	let schedulingSeq = 0;
	let schedulingAbort: AbortController | null = null;
	let schedulingIdentityKey = '';
	let schedulingDirectoryAvailable = false;
	let rosterRetryStart: number | null = null;
	function personalCalendarAccount(session: JmapSession | null) {
		const accountId = session?.primaryAccounts?.['urn:ietf:params:jmap:calendars'];
		if (!isPositiveBigIntId(accountId)) return '';
		const account = session?.accounts?.[accountId];
		if (!account || account.isPersonal !== true) return '';
		const capabilities = account.accountCapabilities;
		if (!capabilities || !Object.prototype.hasOwnProperty.call(capabilities, 'urn:ietf:params:jmap:calendars')) return '';
		return accountId;
	}
	const schedulingAccountId = $derived(personalCalendarAccount($jmapSession));
	function canUseDirectory(session: JmapSession | null, accountId: string) {
		const apps = session?.effectiveCapabilities?.apps;
		if (!accountId || apps?.contacts !== true || apps.calendar !== true) return false;
		if (session?.primaryAccounts?.['urn:ietf:params:jmap:contacts'] !== accountId) return false;
		const account = session?.accounts?.[accountId];
		const capabilities = account?.accountCapabilities;
		return !!capabilities && Object.prototype.hasOwnProperty.call(capabilities, 'urn:ietf:params:jmap:contacts');
	}
	const directoryAvailable = $derived(canUseDirectory($jmapSession, schedulingAccountId));
	let directoryQuery = $state('');
	let directorySuggestions = $state<ContactCard[]>([]);
	let directorySearching = $state(false);
	let directorySearchError = $state('');
	let directoryAbort: AbortController | null = null;
	let directoryTimer: ReturnType<typeof setTimeout> | null = null;
	let directorySeq = 0;
	let selectedContacts = $state<ContactCard[]>([]);
	let requiredEntries = $state<{ address: string; contactId: string | null }[]>([]);
	let rosterLabels = $state<string[]>([]);
	let availabilityResult = $state<AvailabilityResult | null>(null);
	let availabilityCheckedAt = $state<number | null>(null);
	let availabilityExpired = $state(false);
	let availabilityVerifySeq = 0;
	let pickingSlotKey = $state('');
	let availabilityExpiryTimer: ReturnType<typeof setTimeout> | null = null;
	let rosterUnsupported = $state(false);
	let pickedStartInstant = $state('');
	let pickedEndInstant = $state('');
	let optionsOpen = $state(false);
	let dayList = $state<Date | null>(null);
	let selectedTask = $state<Task | null>(null);
	let selectedCell = $state<Date | null>(null);
	const visibleDay = $derived(dayList && getMonthGrid().find((day) => day.date.getTime() === dayList?.getTime()));
	const views = $derived([
		{ value: 'month', label: t('calendar.month') },
		{ value: 'week', label: t('calendar.week') },
		{ value: 'workweek', label: t('calendar.workweek') },
		{ value: 'day', label: t('calendar.day') },
		{ value: 'agenda', label: t('calendar.agenda') },
	] as const);

	function openDay(date: Date) {
		selectedCell = date;
		openCreateModal(date, null);
	}

	function switchView(mode: (typeof views)[number]['value']) {
		if (selectedCell && $viewMode === 'month') {
			selectedDate.set(selectedCell);
			selectedCell = null;
		}
		viewMode.set(mode);
	}

	function dateLabel(date: Date) {
		return date.toLocaleDateString(dateLocale, { dateStyle: 'full' });
	}

	function hourLabel(hour: number) {
		return t('calendar.create_at', { time: hourText(hour) });
	}

	let mounted = $state(false);
	let calendarListReady = $state(false);
	let calendarListSeq = 0;
	let calendarTasks = $state<Task[]>([]);
	let loadedTaskRangeKey = '';
	let refreshError = $state('');
	let alive = true;
	let refreshSeq = 0;
	let offAvailability: (() => void) | null = null;
	let offCalendarSync: (() => void) | null = null;

	// A cached list or an out-of-order completion must not unlock import.
	async function refreshCalendarList() {
		const seq = ++calendarListSeq;
		calendarListReady = false;
		await loadCalendars();
		if (alive && seq === calendarListSeq) calendarListReady = true;
	}

	onMount(async () => {
		try {
			await refreshCalendarList();
			if (!alive) return;
			await loadIdentities();
			if (!alive) return;
			calendarSubscriptions.load().catch(() => {}); // best-effort; sidebar just shows nothing subscribed on failure
			try {
				delegations = await listDelegations();
			} catch {
				delegations = [];
			}
			if (!alive) return;
			// Wave 2.8 (#555): route Calendar wakeups, reconnect catch-up, and
			// session fencing through SyncCoordinator (handles both canonical
			// SyncWakeup frames and legacy StateChange pushes).
			offAvailability = subscribeMailboxInvalidated(() => {
				if (alive && showSchedulingModal) {
					resetScheduleResults();
					resetSchedulingRoster('');
					schedulingAttendees = '';
					schedulingError = t('calendar.roster.changed');
				}
			});
			offCalendarSync = getWebmailSyncCoordinator('member').register(
				createJmapRefreshAdapter({
					consumerId: 'pim:calendar',
					mailboxScopeId: 'primary',
					dataTypes: ['Calendar', 'CalendarEvent', 'Task'],
					debounceMs: PIM_DEBOUNCE_MS,
					refresh: async () => {
						if (!alive) return;
						if (showSchedulingModal) resetScheduleResults();
						if ($sharedOwners.length) await refreshCalendarList();
						if (!alive) return;
						await refreshEvents();
						if (!alive) return;
						// Re-fetch subscription status too — a webcal sync (async first
						// fetch, or the worker's periodic tick) pushes on the same
						// calendar channel.
						calendarSubscriptions.load().catch(() => {});
					},
				}),
			);
		} catch (e) {
			if (alive) {
				error = parseError(e).message;
			}
		} finally {
			// Flip mounted last so the $effect performs the single initial
			// event load (and every subsequent date/view change reload).
			if (alive) mounted = true;
		}
	});

	onDestroy(() => {
		alive = false;
		refreshSeq += 1;
		offAvailability?.();
		offAvailability = null;
		offCalendarSync?.();
		offCalendarSync = null;
		// Drop any in-flight drag listeners if we unmount mid-gesture.
		window.removeEventListener('pointermove', onDragMove);
		window.removeEventListener('pointerup', onDragEnd);
	});

	function clearCalendarTasks() {
		calendarTasks = [];
		selectedTask = null;
		loadedTaskRangeKey = '';
	}

	async function refreshEvents() {
		if (!alive) return;
		const seq = ++refreshSeq;
		refreshError = '';
		let expectedEventSeq: number | undefined;
		const isCurrent = () =>
			alive &&
			seq === refreshSeq &&
			(expectedEventSeq === undefined || eventsStore.loadSeq === expectedEventSeq);
		try {
			const range = getViewRange($selectedDate, $viewMode);
			const rangeKey = `${range.start.toISOString()}..${range.end.toISOString()}`;
			if (rangeKey !== loadedTaskRangeKey) clearCalendarTasks();
			const loadPromise = eventsStore.load(range.start, range.end, { isActive: () => alive });
			expectedEventSeq = eventsStore.loadSeq;
			await loadPromise;
			if (!isCurrent()) return;
			// QoL #16 — surface task due dates on the calendar grid; reuses the
			// same view-range fetch pattern as events without writing Tasks' store.
			const dueTasks = await fetchTasks(
				{ afterDue: range.start.toISOString(), beforeDue: range.end.toISOString() },
				isCurrent
			);
			if (!isCurrent()) return;
			// A task can move between Task/query and Task/get.
			calendarTasks = dueTasks.filter(task => {
				if (!task.dueAt || task.status === 'completed' || task.status === 'cancelled') return false;
				const due = Date.parse(task.dueAt);
				return due > range.start.getTime() && due < range.end.getTime();
			});
			if (selectedTask) {
				selectedTask = calendarTasks.find(task => task.id === selectedTask?.id) ?? null;
			}
			loadedTaskRangeKey = rangeKey;
			refreshError = '';
		} catch (e) {
			if (!alive) return;
			if (isTaskAccessLoss(e)) {
				// Even a superseded read can revoke access while another refresh is in flight.
				refreshSeq++;
				clearCalendarTasks();
			} else if (!isCurrent()) return;
			refreshError = parseError(e).message;
		}
	}

	$effect(() => {
		void $selectedDate; void $viewMode;
		if (!mounted) return;
		refreshEvents();
	});

	function shiftPeriod(direction: number) {
		selectedCell = null;
		const d = new Date($selectedDate);
		if ($viewMode === 'month') {
			// Moving from the 31st into a shorter month must not skip that month.
			const day = d.getDate();
			d.setMonth(d.getMonth() + direction, 1);
			d.setDate(Math.min(day, new Date(d.getFullYear(), d.getMonth() + 1, 0).getDate()));
		} else {
			const step = $viewMode === 'day' ? 1 : $viewMode === 'agenda' ? 30 : 7;
			d.setDate(d.getDate() + direction * step);
		}
		selectedDate.set(d);
	}

	function goToday() {
		selectedCell = null;
		selectedDate.set(new Date());
	}

	function formatMonthYear(date: Date) {
		return date.toLocaleDateString(dateLocale, { month: 'long', year: 'numeric' });
	}

	function formatDateShort(iso: string | null | undefined) {
		if (!iso) return '';
		return new Date(iso).toLocaleDateString(dateLocale, { month: 'short', day: 'numeric' });
	}

	function formatTime(iso: string | null | undefined) {
		if (!iso) return '';
		return new Date(iso).toLocaleTimeString(dateLocale, { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
	}

	function getMonthGrid() {
		const d = new Date($selectedDate);
		const start = new Date(d.getFullYear(), d.getMonth(), 1);
		start.setDate(start.getDate() - start.getDay());
		const cells = [];
		const today = new Date();
		const month = d.getMonth();
		for (let week = 0; week < 6; week++) {
			for (let day = 0; day < 7; day++) {
				const date = new Date(start);
				date.setDate(start.getDate() + week * 7 + day);
				const dayKey = localDayKey(date);
				cells.push({
					date,
					dayNum: date.getDate(),
					isCurrentMonth: date.getMonth() === month,
					isToday: date.toDateString() === today.toDateString(),
					events: getEventsForDay(date),
					tasks: tasksByDay.get(dayKey) || []
				});
			}
		}
		return cells;
	}

	function getWeekDays() {
		const d = new Date($selectedDate);
		const start = new Date(d);
		const workweek = $viewMode === 'workweek';
		// Work Week starts Monday (Mon–Fri, 5 cols); Week starts Sunday (7 cols).
		start.setDate(start.getDate() - (workweek ? (start.getDay() + 6) % 7 : start.getDay()));
		const days = [];
		const today = new Date();
		const count = workweek ? 5 : 7;
		for (let i = 0; i < count; i++) {
			const date = new Date(start);
			date.setDate(start.getDate() + i);
			days.push({
				date,
				isToday: date.toDateString() === today.toDateString(),
				events: getEventsForDay(date)
			});
		}
		return days;
	}

	// QoL #16 — tasks bucketed by due-date day. Done/cancelled tasks are hidden
	// from the grid (matches Outlook/To-Do: completed items don't clutter the calendar).
	const tasksByDay = $derived.by(() => {
		const map = new Map<string, Task[]>();
		for (const task of calendarTasks) {
			if (!task.dueAt) continue;
			const day = localDayKey(new Date(task.dueAt));
			const list = map.get(day) || [];
			list.push(task);
			map.set(day, list);
		}
		return map;
	});

	function getEventsForDay(date: Date) {
		const from = new Date(date).setHours(0, 0, 0, 0);
		const to = new Date(date).setHours(24, 0, 0, 0);
		return eventsStore.events.filter((ev) => {
			if (!$visibleCalendarIds.includes(ev.calendarId)) return false;
			const start = Date.parse(ev.start);
			const end = ev.end ? Date.parse(ev.end) : start;
			// Point events belong only to their start day. Intervals are half-open.
			return start < to && (end === start ? start >= from : end > from);
		});
	}

	function clockMinutes(date: Date) {
		return date.getHours() * 60 + date.getMinutes() + date.getSeconds() / 60 + date.getMilliseconds() / 60000;
	}

	// Clip the paint only. Editing and dragging still use the original event.
	function daySlice(ev: CalendarEvent, date: Date) {
		const from = new Date(date).setHours(0, 0, 0, 0);
		const to = new Date(date).setHours(24, 0, 0, 0);
		const end = Date.parse(ev.end || ev.start);
		const start = new Date(Math.max(from, Date.parse(ev.start)));
		const stop = new Date(Math.min(to, end));
		// The grid uses wall-clock minutes even on a 23- or 25-hour local day.
		const top = clockMinutes(start);
		const bottom = end >= to ? 1440 : clockMinutes(stop);
		const elapsed = (stop.getTime() - start.getTime()) / 60000;
		const duration = bottom > top ? bottom - top : Math.min(elapsed || 30, 1440 - top);
		return { start: start.toISOString(), end: stop.toISOString(), top, duration, endsHere: end <= to };
	}

	function getCalendarColor(calendarId: string) {
		const cal = $calendars.find((c) => c.id === calendarId);
		return safeColor(cal?.color);
	}

	// Per-event color when set (guarded — it's user/shared-calendar-controlled),
	// else the calendar's color. safeColor keeps only #hex, exactly like cal color.
	function eventColor(ev: CalendarEvent): string {
		return ev.color ? safeColor(ev.color) : getCalendarColor(ev.calendarId);
	}

	// Swatch the editor's <input type="color"> shows: the event's own color, else
	// the calendar's. The native input needs a valid #hex (it coerces anything
	// else to #000000), so fall back to a default when the cal color is a token.
	let editorColor = $derived.by(() => {
		if (form.color) return form.color;
		const c = getCalendarColor(form.calendarId);
		return c.startsWith('#') ? c : '#5b8def';
	});

	/**
	 * Return '#000' or '#fff' that achieves >= 4.5:1 contrast against the given
	 * calendar background. Accepts 3- or 6-digit hex ('#abc' / '#aabbcc') or any
	 * other value (falls back to '#fff' so pure CSS token refs stay white).
	 */
	function contrastColor(bg: string): '#000' | '#fff' {
		const hex = bg.replace('#', '');
		let r: number, g: number, b: number;
		if (hex.length === 3) {
			r = parseInt(hex[0] + hex[0], 16);
			g = parseInt(hex[1] + hex[1], 16);
			b = parseInt(hex[2] + hex[2], 16);
		} else if (hex.length === 6) {
			r = parseInt(hex.slice(0, 2), 16);
			g = parseInt(hex.slice(2, 4), 16);
			b = parseInt(hex.slice(4, 6), 16);
		} else {
			// CSS var() or unparseable — keep white (design-system palette colors are dark enough)
			return '#fff';
		}
		// Relative luminance per WCAG 2.1
		const toLinear = (c: number) => { const s = c / 255; return s <= 0.04045 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4); };
		const L = 0.2126 * toLinear(r) + 0.7152 * toLinear(g) + 0.0722 * toLinear(b);
		// White on bg: (1+0.05)/(L+0.05); Black on bg: (L+0.05)/(0+0.05)
		const onWhite = 1.05 / (L + 0.05);
		const onBlack = (L + 0.05) / 0.05;
		return onWhite >= onBlack ? '#fff' : '#000';
	}


	function participationLabel(status: string | undefined) {
		switch (status) {
			case 'accepted': return t('calendar.rsvp_accepted');
			case 'declined': return t('calendar.rsvp_declined');
			case 'tentative': return t('calendar.rsvp_tentative');
			default: return t('calendar.roster.no_response');
		}
	}
	// Required attendees are implicit. Label other participation roles.
	function attendeeRoleLabel(role: string | undefined): string {
		switch (role) {
			case 'optional': return t('calendar.role_optional');
			case 'resource': return t('calendar.role_resource');
			case 'organizer': return t('calendar.role_organizer');
			default: return '';
		}
	}

	function draftValue() {
		return JSON.stringify([form, recurrenceParts, resourceAttendees, pickedStartInstant, pickedEndInstant]);
	}

	function beginEditor() {
		meetingUnconfirmed = false;
		pickedStartInstant = '';
		pickedEndInstant = '';
		draftAtOpen = draftValue();
		dialogError = '';
		invalidField = null;
		showModal = true;
	}

	function openCreateModal(date: Date | null, hour: number | null) {
		modalMode = 'create';
		editingEvent = null;
		const start = new SvelteDate((date ?? selectedCell ?? $selectedDate).getTime());
		start.setHours(hour ?? 9, 0, 0, 0);
		const end = new SvelteDate(start.getTime());
		end.setHours(start.getHours() + 1);
		form = {
			title: '',
			calendarId: writableCalendars[0]?.id || '',
			startDate: localDayKey(start),
			startTime: start.toTimeString().slice(0, 5),
			endDate: localDayKey(end),
			endTime: end.toTimeString().slice(0, 5),
			allDay: false,
			location: '',
			description: '',
			attendees: '',
			optionalAttendees: '',
			delegatedFrom: '',
			color: '',
			freeBusyStatus: 'busy',
			privacy: 'public',
			reminder: 'none',
			addMeet: false
		};
		recurrenceParts = null;
		resourceAttendees = [];
		beginEditor();
	}

	function openEditModal(event: CalendarEvent) {
		modalMode = 'edit';
		editingEvent = event;
		const start = new Date(event.start);
		const end = new Date(event.end || event.start);
		form = {
			title: event.title || '',
			calendarId: event.calendarId || '',
			startDate: localDayKey(start),
			startTime: event.isAllDay ? '09:00' : start.toTimeString().slice(0, 5),
			endDate: localDayKey(end),
			endTime: event.isAllDay ? '10:00' : end.toTimeString().slice(0, 5),
			allDay: event.isAllDay || false,
			location: event.location || '',
			description: event.description || '',
			attendees: event.attendees?.filter((a) => a.role !== 'resource' && a.role !== 'optional').map((a) => a.email).join(', ') || '',
			optionalAttendees: event.attendees?.filter((a) => a.role === 'optional').map((a) => a.email).join(', ') || '',
			delegatedFrom: '',
			color: event.color || '',
			freeBusyStatus: availabilityOf(event),
			privacy: event.privacy || 'public',
			reminder: reminderFromValarm(event),
			addMeet: event.isMeeting ?? false
		};
		recurrenceParts = originalRecurrence;
		resourceAttendees = (event.attendees || []).filter((a) => a.role === 'resource');
		beginEditor();
	}

	let openedFreeBusyOnly = $state(false);

	// Shared occurrences omit privacy. A redacted block can also replace
	// a public event that was already named Busy but had visible details.
	function isBusyBlock(event: CalendarEvent) {
		return event.title === 'Busy' && !event.location && !event.description && !event.recurrenceRule;
	}

	function openDetailModal(event: CalendarEvent) {
		modalMode = 'detail';
		openedFreeBusyOnly = $calendars.find((c) => c.id === event.calendarId)?.shareLevel === 'freebusy';
		editingEvent = event;
		dialogError = '';
		showModal = true;
	}

	$effect(() => {
		const opened = editingEvent;
		if (!opened?.isReadOnly) return;
		const calendar = $calendars.find((c) => c.id === opened.calendarId);
		if (!calendar || (calendar.shareLevel === 'freebusy') !== openedFreeBusyOnly) {
			closeModal();
			return;
		}
		// Personal rows arrive before the shared overlay. Once complete, use
		// only the server's current details for this exact occurrence.
		if (eventsStore.loading) return;
		const refreshed = eventsStore.events.find((event) =>
			event.isReadOnly && event.calendarId === opened.calendarId &&
			event.id === opened.id && event.start === opened.start
		);
		if (!refreshed || refreshed.privacy !== opened.privacy ||
			(isBusyBlock(refreshed) && !isBusyBlock(opened))) closeModal();
		else if (refreshed !== opened) editingEvent = refreshed;
	});

	function requestClose() {
		if (writeBusy) return;
		if (modalMode !== 'detail' && !savedChange && draftAtOpen !== draftValue()) {
			discardOpen = true;
			return;
		}
		closeModal();
	}

	function closeModal() {
		discardOpen = false;
		showModal = false;
		editingEvent = null;
		dialogError = '';
		invalidField = null;
		savedChange = null;
		meetingUnconfirmed = false;
		pickedStartInstant = '';
		pickedEndInstant = '';
	}

	async function showDialogError(message: string, field: keyof typeof form | null = null) {
		if (!showModal) {
			error = message;
			return;
		}
		dialogError = message;
		invalidField = field;
		await tick();
		if (!alive) return;
		const invalid = field && document.getElementById(editorId)?.querySelector<HTMLElement>('[aria-invalid="true"]');
		if (invalid) invalid.focus();
		else dialogAlert?.focus();
	}

	// ── Drag-to-reschedule + resize-to-change-duration ──────────────────────────
	// Timed events in the week/day grids move by dragging and change duration via a
	// bottom resize handle. All-day + read-only events (event or owning calendar) are
	// not draggable. Pointer→time maps with the same fraction-of-column-height ×1440
	// the render uses, so the drag tracks the paint. Move/up run on window listeners
	// (added on pointerdown) so a cross-column move that re-parents the DOM node — or a
	// column emptying mid-drag — never strands the gesture.

	function isEventReadOnly(ev: CalendarEvent): boolean {
		if (ev.isReadOnly) return true;
		return !!$calendars.find((c) => c.id === ev.calendarId)?.isReadOnly;
	}

	function colMinute(colEl: HTMLElement, clientY: number): number {
		const r = colEl.getBoundingClientRect();
		return ((clientY - r.top) / r.height) * 1440;
	}

	// Snap an instant to the nearest 15 minutes (minute-of-day overflow rolls the date).
	function snap15(ms: number): Date {
		const d = new Date(ms);
		const snapped = Math.round((d.getHours() * 60 + d.getMinutes()) / 15) * 15;
		d.setHours(0, snapped, 0, 0);
		return d;
	}

	function startDrag(e: PointerEvent, ev: CalendarEvent, mode: 'move' | 'resize') {
		if (ev.isAllDay || isEventReadOnly(ev)) return;
		if (
			actionStore.isDragBusy(
				ev.id,
				eventsStore.occurrenceToken?.(ev),
				eventsStore.dataVersion,
				Boolean(ev.recurrenceRule)
			)
		) return;
		const el = e.currentTarget as HTMLElement;
		const colEl = el.closest('.day-column') as HTMLElement | null;
		const btn = el.closest('.timed-event') as HTMLElement | null;
		if (!colEl || !btn) return;
		justDragged = false;
		try { btn.setPointerCapture(e.pointerId); } catch { /* touch/older browsers */ }
		drag = {
			id: ev.id, mode,
			evStart: new Date(ev.start),
			evEnd: new Date(ev.end || ev.start),
			currentStart: ev.start,
			currentEnd: ev.end || ev.start,
			baseVersion: eventsStore.dataVersion,
			occurrenceToken: eventsStore.occurrenceToken?.(ev),
			grabMinute: colMinute(colEl, e.clientY),
			colEl, captureEl: btn, pointerId: e.pointerId,
			moved: false, startX: e.clientX, startY: e.clientY
		};
		window.addEventListener('pointermove', onDragMove, { passive: false });
		window.addEventListener('pointerup', onDragEnd);
	}

	function onDragMove(e: PointerEvent) {
		const d = drag;
		if (!d) return;
		if (!d.moved) {
			if (Math.hypot(e.clientX - d.startX, e.clientY - d.startY) < 4) return;
			d.moved = true;
		}
		e.preventDefault();
		// Columns are equal-height flex siblings, so d.colEl's rect gives the vertical
		// mapping for any column the pointer is over; only the day (X) can change.
		const pointerMinute = colMinute(d.colEl, e.clientY);
		let newStart: Date;
		let newEnd: Date;
		if (d.mode === 'resize') {
			newStart = d.evStart;
			const dayBase = new SvelteDate(`${d.colEl.dataset.day}T00:00`);
			newEnd = snap15(dayBase.setMinutes(Math.round(pointerMinute)));
			const minEnd = d.evStart.getTime() + 15 * 60000;   // duration floor: 15 min
			if (newEnd.getTime() < minEnd) newEnd = new Date(minEnd);
		} else {
			newStart = snap15(d.evStart.getTime() + (pointerMinute - d.grabMinute) * 60000);
			// Week view: retarget the day to whichever column the pointer is over.
			const overCol = (document.elementFromPoint(e.clientX, e.clientY) as HTMLElement | null)
				?.closest('.day-column[data-day]') as HTMLElement | null;
			const key = overCol?.dataset.day;
			const grabbedDay = d.colEl.dataset.day;
			if (key && grabbedDay && key !== grabbedDay) {
				// Move by calendar days, even when grabbing an overnight continuation.
				const days = (Date.parse(key) - Date.parse(grabbedDay)) / 86400000;
				newStart.setDate(newStart.getDate() + days);
			}
			newEnd = new Date(newStart.getTime() + (d.evEnd.getTime() - d.evStart.getTime()));
		}
		// Optimistic drag preview — the grid paints the move immediately.
		const nextStart = newStart.toISOString();
		const nextEnd = newEnd.toISOString();
		if (
			eventsStore.patchEventTimes(d.id, nextStart, nextEnd, {
				expectedStart: d.currentStart,
				expectedEnd: d.currentEnd,
				expectedVersion: d.baseVersion,
				occurrenceToken: d.occurrenceToken
			}) !== false
		) {
			d.currentStart = nextStart;
			d.currentEnd = nextEnd;
		}
	}

	function onDragEnd() {
		const d = drag;
		if (!d) return;
		window.removeEventListener('pointermove', onDragMove);
		window.removeEventListener('pointerup', onDragEnd);
		try { d.captureEl.releasePointerCapture(d.pointerId); } catch { /* already released/removed */ }
		drag = null;
		if (!d.moved) return;                        // a plain click → onEventClick opens the detail modal
		justDragged = true;
		if (eventsStore.dataVersion !== d.baseVersion) return;
		const ev = eventsStore.events.find(
			(x) =>
				x.id === d.id &&
				x.start === d.currentStart &&
				(x.end ?? x.start) === d.currentEnd &&
				(!d.occurrenceToken || !eventsStore.occurrenceToken || eventsStore.occurrenceToken(x) === d.occurrenceToken)
		);
		if (!ev) return;
		// Pre-drag times: the rollback + recurrence-id source for the commit/scope paths.
		const snapshot = {
			id: d.id,
			start: d.evStart.toISOString(),
			end: d.evEnd.toISOString(),
			expectedStart: d.currentStart,
			expectedEnd: d.currentEnd,
			expectedVersion: d.baseVersion,
			occurrenceToken: d.occurrenceToken
		};
		const patch: Partial<CalendarEvent> = { start: ev.start, end: ev.end };
		const alarms = shiftedAlarms(ev.valarm, Date.parse(ev.start) - d.evStart.getTime());
		if (alarms) patch.valarm = alarms;
		commitDragPatch(ev, patch, snapshot);
	}

	// Commit a finished drag through the action store. A recurring event is routed
	// through the occurrence-vs-series dialog instead (the store stashes the drag
	// patch + snapshot); a failed commit is rolled back to the pre-drag times by
	// the store — only the error banner copy is ours.
	async function commitDragPatch(
		ev: CalendarEvent,
		patch: Partial<CalendarEvent>,
		snapshot: {
			id: string;
			start: string;
			end: string;
			expectedStart?: string;
			expectedEnd?: string;
			expectedVersion?: number;
			occurrenceToken?: symbol;
		}
	) {
		try {
			const res = await actionStore.dispatch({ type: 'dragCommit', event: ev, patch, snapshot });
			// Only times are optimistic. Keep the original alarms on rollback, and
			// update the exact preview after success for subsequent moves without a reload.
			if (!ev.recurrenceRule && patch.valarm && eventsStore.events.includes(ev)) {
				ev.valarm = patch.valarm;
			}
			if (alive && res && typeof res === 'object' && res.scopeRequired) showScopePrompt = true;
		} catch (e) {
			if (alive) error = parseError(e).message;
		}
	}

	function onEventClick(ev: CalendarEvent) {
		if (justDragged) { justDragged = false; return; }
		openDetailModal(ev);
	}

	function cancelScope() {
		showScopePrompt = false;
		scopedEdit = null;
		// Cancelling a recurring drag rolls the optimistic change back to the
		// pre-drag times (rollback owned by the action store).
		void actionStore.dispatch({ type: 'cancelScope' });
	}

	function invalid(field: keyof typeof form, key: string): never {
		invalidField = field;
		throw new Error(t(key));
	}

	function availabilityOf(event: CalendarEvent) {
		return event.status === 'tentative' ? 'tentative' : event.freeBusyStatus || 'busy';
	}

	function buildEventData(): Partial<CalendarEvent> {
		if (!form.title.trim()) invalid('title', 'calendar.editor.title_required');
		if (!form.startDate) invalid('startDate', 'calendar.editor.start_required');
		if (!form.endDate) invalid('endDate', 'calendar.editor.end_required');
		const original = !!editingEvent?.isAllDay === form.allDay ? editingEvent : null;
		const start = readLocalMinute(`${form.startDate}T${form.allDay ? '00:00' : form.startTime}`, pickedStartInstant || original?.start);
		const end = readLocalMinute(`${form.endDate}T${form.allDay ? '00:00' : form.endTime}`, pickedEndInstant || original?.end);
		if (!start) invalid(form.allDay ? 'startDate' : 'startTime', 'calendar.editor.start_invalid');
		if (!end) invalid(form.allDay ? 'endDate' : 'endTime', 'calendar.editor.end_invalid');
		if (end < start) {
			invalid(form.endDate < form.startDate ? 'endDate' : 'endTime', 'calendar.editor.end_before_start');
		}
		const calendarId = editingEvent?.calendarId ?? (form.calendarId || writableCalendars[0]?.id);
		if (!writableCalendars.some((cal) => cal.id === calendarId)) {
			invalid('calendarId', 'calendar.editor.no_calendar');
		}
		const eventData: Partial<CalendarEvent> = {
			title: form.title,
			start: start.toISOString(),
			end: end.toISOString(),
			isAllDay: form.allDay,
			location: form.location,
			description: form.description,
			color: form.color || null, // '' → null clears it, inheriting the calendar color
			privacy: form.privacy as CalendarEvent['privacy']
		};
		const rule = recurrenceParts ? buildRrule(recurrenceParts) : null;
		if (!editingEvent || rule !== (originalRecurrence ? buildRrule(originalRecurrence) : null)) {
			eventData.recurrenceRule = rule;
			// Existing zones are preserved by omission, including when editing abroad.
			if (rule && !editingEvent?.timeZone) eventData.timeZone = localZone;
		}
		if (!editingEvent || form.freeBusyStatus !== availabilityOf(editingEvent)) {
			eventData.freeBusyStatus = form.freeBusyStatus;
			if (canSetTentative) {
				if (form.freeBusyStatus === 'tentative') eventData.status = 'tentative';
				else if (!editingEvent || availabilityOf(editingEvent) === 'tentative') eventData.status = 'confirmed';
			}
		}
		if (!editingEvent || form.reminder !== reminderFromValarm(editingEvent)) {
			eventData.valarm = buildValarm(start, form.reminder);
		} else {
			const alarms = shiftedAlarms(editingEvent.valarm, start.getTime() - Date.parse(editingEvent.start));
			if (alarms) eventData.valarm = alarms;
		}
		// Calendar assignment and participant reconciliation are create-only.
		if (editingEvent) return eventData;
		eventData.calendarId = calendarId;
		const people: EventAttendee[] = form.attendees
			? form.attendees.split(',').map((e) => ({ email: e.trim(), participationStatus: 'needs-action' }))
			: [];
		// Optional attendees round-trip with role:'optional' (the reducer defaults required people
		// to role:'required'); the three buckets stay disjoint so optional people don't leak into resources.
		const optionalPeople: EventAttendee[] = form.optionalAttendees
			? form.optionalAttendees.split(',').map((e) => ({ email: e.trim(), role: 'optional', participationStatus: 'needs-action' }))
			: [];
		const allAttendees = [...people, ...optionalPeople, ...resourceAttendees];
		if (allAttendees.length > 0) eventData.attendees = allAttendees;
		if (form.delegatedFrom) {
			(eventData as Record<string, unknown>).delegatedFrom = form.delegatedFrom;
		}
		return eventData;
	}

	// The event is already committed by this point. Retrying must never replay its write.
	async function finishMeeting(change: MeetingChange) {
		if (savingMeeting || !$effectiveCaps.enabledApps.includes('meet')) return;
		savingMeeting = true;
		dialogError = '';
		try {
			if (meetingUnconfirmed) {
				const event = await readCalendarEvent(change.id);
				if (!alive) return;
				// CalendarEvent/get emits a non-null flag on this server. A partial
				// response cannot verify that an earlier detach was applied.
				if (!event || event.id !== change.id || event.isMeeting !== change.attach) {
					await showDialogError(t('calendar.meet.unconfirmed'));
					return;
				}
			} else if (change.attach) {
				await meetApi.createMeeting({
					title: change.title, calendarEventId: Number(change.id),
					scheduledStart: change.start, scheduledEnd: change.end
				});
			} else {
				await updateEvent(change.id, { isMeeting: false });
			}
		} catch (e) {
			if (!alive) return;
			const refused = e instanceof meetApi.MeetError && e.status >= 400 && e.status < 500 &&
				e.status !== 408 && e.status !== 409;
			// A read failure can never turn an uncertain write into a safe retry.
			meetingUnconfirmed = meetingUnconfirmed || !refused;
			const message = meetingUnconfirmed ? 'calendar.meet.unconfirmed' : 'calendar.meet.refused';
			await showDialogError(`${t(message)} ${parseError(e).message}`);
			return;
		} finally {
			savingMeeting = false;
		}
		if (!alive) return;
		closeModal();
		// The meeting receipt is final. Refresh failures belong to the calendar list.
		await refreshEvents();
	}

	async function finishEventSave(id: string, data: Partial<CalendarEvent>, attach: boolean | null) {
		if (attach === null) {
			closeModal();
			return;
		}
		savedChange = { id, attach, title: data.title ?? '', start: data.start, end: data.end };
		if (!/^[1-9]\d*$/.test(id) || !Number.isSafeInteger(Number(id))) {
			savedChange.id = '';
			await showDialogError(t('calendar.meet.missing_event'));
			return;
		}
		if (!$effectiveCaps.enabledApps.includes('meet')) {
			await showDialogError(t('calendar.meet.unconfirmed'));
			return;
		}
		await finishMeeting(savedChange);
	}

	async function saveEvent() {
		if (writeBusy || savedChange || showScopePrompt || discardOpen) return;
		dialogError = '';
		invalidField = null;
		try {
			const eventData = buildEventData();
			const original = editingEvent;
			const attach = form.addMeet !== !!original?.isMeeting ? form.addMeet : null;
			if (original?.recurrenceRule) {
				scopedEdit = { data: eventData, attach };
				actionStore.requestScope(original);
				showScopePrompt = true;
				return;
			}
			const result = await actionStore.dispatch(original
				? { type: 'update', id: original.id, eventData }
				: { type: 'create', eventData });
			if (!alive) return;
			const id = original?.id ?? (typeof result === 'string' ? result : '');
			await finishEventSave(id, eventData, attach);
		} catch (e) {
			if (alive) await showDialogError(parseError(e).message, invalidField);
		}
	}

	function seriesPatch(event: CalendarEvent, data: Partial<CalendarEvent>, attach: boolean | null) {
		const { start, end, ...fields } = data;
		// Removing recurrence keeps the slot shown in the editor. Absolute
		// reminders and new Meet schedules also depend on the submitted bounds.
		if (!start || !end || data.recurrenceRule === null || data.valarm?.length || attach ||
			!!data.isAllDay !== !!event.isAllDay) return data;

		// A metadata edit must not restart the series at the selected slot.
		// All-day controls show only local dates. A projected 24-hour slot
		// can end at 01:00 after the spring transition.
		const unchanged = (input: string, original: string) => event.isAllDay
			? localDayKey(new SvelteDate(input)) === localDayKey(new SvelteDate(original))
			: Date.parse(input) === Date.parse(original);
		return unchanged(start, event.start) && unchanged(end, event.end ?? event.start) ? fields : data;
	}

	async function applyScope(scope: 'this' | 'following' | 'series') {
		const pending = actionStore.scopePending;
		if (!pending || writeBusy || !showScopePrompt) return;
		if ((scope === 'this' && seriesOnly) || (scope === 'following' && disableFollowing)) return;
		const edit = scopedEdit;
		scopedEdit = null;
		error = '';
		showScopePrompt = false;
		try {
			// The store uses its own snapshot for drags and never reads the form on delete.
			await actionStore.dispatch({ type: 'applyScope', scope, eventData: () => {
				if (!edit) return buildEventData();
				return scope === 'series' ? seriesPatch(pending.event, edit.data, edit.attach) : edit.data;
			} });
			if (!alive) return;
			if (edit) await finishEventSave(pending.event.id, edit.data, edit.attach);
			else closeModal();
		} catch (e) {
			if (alive) await showDialogError(parseError(e).message);
		}
	}

	async function handleDelete() {
		if (!editingEvent || writeBusy || savedChange) return;
		dialogError = '';
		invalidField = null;
		try {
			const res = await actionStore.dispatch({ type: 'delete', event: editingEvent });
			if (alive && res && typeof res === 'object' && res.scopeRequired) { showScopePrompt = true; return; }
			if (alive) closeModal();
		} catch (e) {
			if (alive) await showDialogError(parseError(e).message);
		}
	}

	async function handleRsvp(status: string) {
		const opened = editingEvent;
		if (!opened || actionStore.responding) return;
		error = '';
		dialogError = '';
		try {
			await actionStore.dispatch({ type: 'rsvp', id: opened.id, status });
			if (!alive || editingEvent !== opened || modalMode !== 'detail') return;
			// All projected instances share a master ID. Keep the selected instant
			// even when the refreshed window starts on the other side of DST.
			const updated = eventsStore.events.find((event) =>
				event.calendarId === opened.calendarId && event.id === opened.id &&
				(!opened.recurrenceRule || Date.parse(event.start) === Date.parse(opened.start))
			);
			if (updated) editingEvent = updated;
			else closeModal();
		} catch (e) {
			if (!alive) return;
			const message = parseError(e).message;
			if (editingEvent === opened && modalMode === 'detail') await showDialogError(message);
			else error = message;
		}
	}

	function openProposeModal() {
		if (!editingEvent) return;
		proposeError = '';
		proposeStart = localMinute(new Date(editingEvent.start));
		proposeEnd = editingEvent.end ? localMinute(new Date(editingEvent.end)) : '';
		showProposeModal = true;
	}

	async function handlePropose() {
		if (!editingEvent || proposing) return;
		const start = readLocalMinute(proposeStart, editingEvent.start);
		const end = readLocalMinute(proposeEnd, editingEvent.end);
		if (!start || !end || end < start) {
			proposeError = t(!start ? 'calendar.editor.start_invalid'
				: !end ? 'calendar.editor.end_invalid' : 'calendar.editor.end_before_start');
			return;
		}
		proposeError = '';
		proposing = true;
		try {
			await proposeNewTime(editingEvent.id, start.toISOString(), end.toISOString());
			showProposeModal = false;
		} catch (e) {
			proposeError = parseError(e).message;
		} finally {
			proposing = false;
		}
	}

	function openSchedulingModal() {
		const from = new SvelteDate((selectedCell ?? $selectedDate).getTime());
		from.setHours(0, 0, 0, 0);
		const to = new SvelteDate(from.getTime());
		to.setDate(to.getDate() + 1);
		openSchedule(from, to, $user?.email ?? '');
	}

	function openSchedulingFromEditor() {
		const from = readLocalMinute(`${form.startDate}T${form.allDay ? '00:00' : form.startTime}`, pickedStartInstant || undefined);
		if (!from) {
			void showDialogError(t('calendar.editor.start_invalid'), form.startDate ? 'startTime' : 'startDate');
			return;
		}
		const to = new SvelteDate(from.getTime());
		to.setDate(to.getDate() + SEARCH_DAYS);
		openSchedule(from, to, form.attendees || $user?.email || '', form.attendees);
	}

	function openSchedule(from: Date, to: Date, attendees: string, requiredText = '') {
		schedulingStartDate = localMinute(from);
		schedulingEndDate = localMinute(to);
		schedulingAttendees = attendees;
		schedulingDuration = 30;
		schedulingWorkStart = workStart;
		schedulingWorkEnd = workEnd;
		resetScheduleResults();
		resetSchedulingRoster(requiredText);
		showSchedulingModal = true;
	}

	// A3: open another user's shared calendar by owner email (viewer is the auth user).
	async function handleOpenShared() {
		const email = openSharedEmail.trim();
		if (!email) return;
		openSharedError = '';
		try {
			const cals = await openSharedCalendar(email);
			if (cals.length === 0) {
				openSharedError = parseError(new Error('No shared calendar found')).message;
				return;
			}
			showOpenSharedDialog = false;
			openSharedEmail = '';
			await refreshEvents();
		} catch (e) {
			openSharedError = parseError(e).message;
		}
	}

	function openShareFor(calendarId: string, name: string) {
		shareCalendarId = calendarId;
		shareCalendarName = name;
		showShareDialog = true;
	}

	// Print the current view's agenda: the already-loaded events, filtered to the visible
	// calendars + the current view range, escaped in printAgenda. Pure client-side.
	function printCurrentView() {
		const range = getViewRange($selectedDate, $viewMode);
		const list = eventsStore.events
			.filter((ev) => $visibleCalendarIds.includes(ev.calendarId))
			.filter((ev) => {
				const s = new Date(ev.start).getTime();
				return s >= range.start.getTime() && s < range.end.getTime();
			});
		printAgenda(list, `${t('calendar.print')} — ${formatMonthYear($selectedDate)}`);
	}

	// Only writable calendars can receive an import.
	let writableCalendars = $derived($calendars.filter((c) => !c.isReadOnly));

	let canOpenImport = $derived(calendarListReady && writableCalendars.length > 0 && !importing);
	let importTargetReady = $derived(
		calendarListReady && !!importCalendarId && writableCalendars.some((c) => c.id === importCalendarId)
	);

	function openImportDialog() {
		if (!canOpenImport) return;
		importCalendarId = writableCalendars[0].id;
		importStrategy = 'skip';
		importError = '';
		importResult = '';
		showImportDialog = true;
	}

	async function runImport() {
		if (!alive || !showImportDialog || importing) return;
		const file = importFileEl?.files?.[0];
		if (!file) { importError = t('calendar.import.no_file'); return; }
		if (!importTargetReady) { importError = t('calendar.import.no_calendar'); return; }
		const calendarId = importCalendarId;
		const strategy = importStrategy;
		importError = '';
		importResult = '';
		importing = true;
		try {
			const text = await file.text();
			if (!alive || !showImportDialog) return;
			if (!importTargetReady || importCalendarId !== calendarId) {
				importError = t('calendar.import.no_calendar');
				return;
			}
			const res = await importEvents(calendarId, text, strategy);
			if (!alive) return;
			if (showImportDialog) {
				importResult = t('calendar.import.done', { imported: String(res.imported), skipped: String(res.skipped) });
			}
			await refreshEvents();
		} catch (e) {
			if (alive && showImportDialog) importError = parseError(e).message;
		} finally {
			if (alive) importing = false;
		}
	}

	function openSubscribeDialog() {
		subscribeUrl = '';
		subscribeName = '';
		subscribeError = '';
		showSubscribeDialog = true;
	}

	async function runSubscribe() {
		if (subscribing) return;
		const url = subscribeUrl.trim();
		if (!url) { subscribeError = t('calendar.subscribe.no_url'); return; }
		subscribeError = '';
		subscribing = true;
		try {
			await calendarSubscriptions.subscribe(url, subscribeName.trim() || undefined);
			await refreshCalendarList(); // the new read-only calendar itself
			showSubscribeDialog = false;
		} catch (e) {
			subscribeError = parseError(e).message;
		} finally {
			subscribing = false;
		}
	}

	let pendingUnsubscribe = $state<{ id: number; name: string } | null>(null);
	let unsubscribing = $state(false);

	function unsubscribeCalendar(subscriptionId: number, calendarName: string) {
		pendingUnsubscribe = { id: subscriptionId, name: calendarName };
	}

	async function confirmUnsubscribe() {
		if (!pendingUnsubscribe || unsubscribing) return;
		unsubscribing = true;
		const target = pendingUnsubscribe;
		try {
			await calendarSubscriptions.unsubscribe(target.id);
			pendingUnsubscribe = null;
			await refreshCalendarList();
		} catch (e) {
			error = parseError(e).message;
			pendingUnsubscribe = null;
		} finally {
			unsubscribing = false;
		}
	}

	function onRoomPicked(attendee: EventAttendee) {
		if (!resourceAttendees.some((a) => a.email === attendee.email)) {
			resourceAttendees = [...resourceAttendees, attendee];
		}
	}

	let sendingUpdate = $state(false);
	async function handleSendUpdate() {
		if (!editingEvent || sendingUpdate) return;
		dialogError = '';
		sendingUpdate = true;
		try {
			await sendMeetingUpdate(editingEvent.id);
		} catch (e) {
			if (alive) await showDialogError(parseError(e).message);
		} finally {
			sendingUpdate = false;
		}
	}

	let respondingOnBehalf = $state(false);
	async function handleRespondOnBehalf(status: string, managerEmail: string) {
		if (!editingEvent || respondingOnBehalf) return;
		dialogError = '';
		respondingOnBehalf = true;
		try {
			await rsvpOnBehalf(editingEvent.id, status, managerEmail);
			await refreshEvents();
		} catch (e) {
			if (alive) await showDialogError(parseError(e).message);
		} finally {
			respondingOnBehalf = false;
		}
	}

	// The organizer the current user may respond for (delegate). Matches the open event's
	// organizer email against the user's delegations.
	let delegateForEvent = $derived(
		editingEvent?.organizer?.email
			? delegations.find((d) => d.email === editingEvent!.organizer!.email)
			: undefined
	);

	// A meeting (has attendees) the user organizes → eligible for "Send update".
	let isOrganizedMeeting = $derived(
		!!editingEvent &&
			(editingEvent.attendees?.length ?? 0) > 0 &&
			(!editingEvent.organizer || editingEvent.organizer.email === ($user?.email || ''))
	);

	// QoL #12 — organizer-only RSVP roster: accepted/declined/tentative/no-response
	// counts, computed client-side from the attendee data already on the wire.
	let rsvpCounts = $derived.by(() => {
		const counts = { accepted: 0, declined: 0, tentative: 0, noResponse: 0 };
		for (const a of editingEvent?.attendees ?? []) {
			if (a.participationStatus === 'accepted') counts.accepted++;
			else if (a.participationStatus === 'declined') counts.declined++;
			else if (a.participationStatus === 'tentative') counts.tentative++;
			else counts.noResponse++;
		}
		return counts;
	});

	// Non-responders sorted to the top so the organizer sees who to nudge first.
	let sortedAttendees = $derived.by(() => {
		const list = editingEvent?.attendees ?? [];
		const responded = (s?: string) => s === 'accepted' || s === 'declined' || s === 'tentative';
		return [...list].sort((a, b) => Number(responded(a.participationStatus)) - Number(responded(b.participationStatus)));
	});

	function parseRequiredAddresses(text: string): { address: string; contactId: string | null }[] {
		const entries: { address: string; contactId: string | null }[] = [];
		for (const raw of text.split(',')) {
			const address = raw.trim();
			if (address && address.toLowerCase() !== $user?.email.trim().toLowerCase()) entries.push({ address, contactId: null });
		}
		return entries;
	}

	function validContactCard(card: ContactCard): boolean {
		return !!card && isPositiveBigIntId(card.id);
	}

	function contactAddressSet(card: ContactCard): Set<string> {
		const addresses = new SvelteSet<string>();
		const add = (value: string | undefined) => {
			if (typeof value === 'string' && value.trim()) addresses.add(value.trim().toLowerCase());
		};
		add(card.email);
		for (const address of card.addresses ?? []) add(address.email);
		for (const email of card.emails ?? []) add(email.address);
		return addresses;
	}

	function displayNameForCard(card: ContactCard): string {
		return card.displayName?.trim() || card.email?.trim() || card.emails?.[0]?.address?.trim() || t('calendar.roster.unnamed_person');
	}

	function sameAddressSet(left: Set<string>, right: Set<string>): boolean {
		return left.size === right.size && [...left].every((value) => right.has(value));
	}

	function rosterSnapshot(
		entries = requiredEntries,
		contacts = selectedContacts
	): { ids: AvailabilityQuery['personIds']; labels: string[] } {
		const ids: AvailabilityQuery['personIds'] = [];
		const labels: string[] = [($user?.email?.trim()) || t('calendar.roster.organizer')];
		const seen = new SvelteSet<string>();
		const used = new SvelteSet<string>();
		for (const entry of entries) {
			if (entry.contactId !== null) {
				if (seen.has(entry.contactId)) continue;
				seen.add(entry.contactId);
				used.add(entry.contactId);
				const contact = contacts.find((item) => item.id === entry.contactId);
				ids.push(entry.contactId);
				labels.push(contact ? displayNameForCard(contact) : entry.address);
			} else {
				ids.push(null);
				labels.push(entry.address);
			}
		}
		for (const contact of contacts) {
			if (used.has(contact.id) || seen.has(contact.id)) continue;
			seen.add(contact.id);
			used.add(contact.id);
			ids.push(contact.id);
			labels.push(displayNameForCard(contact));
		}
		return { ids, labels };
	}

	function errorText(error: unknown): string {
		if (error instanceof Error) return error.message;
		if (typeof error === 'object' && error !== null) {
			const record = error as Record<string, unknown>;
			return ['code', 'name', 'message', 'type']
				.map((key) => record[key])
				.filter((value): value is string => typeof value === 'string')
				.join(' ');
		}
		return typeof error === 'string' ? error : '';
	}

	function isUnknownMethod(error: unknown): boolean {
		return /unknown[\s_-]*method/i.test(errorText(error));
	}

	function isAbortError(error: unknown): boolean {
		return error instanceof Error && error.name === 'AbortError';
	}

	function abortSchedulingRequests() {
		schedulingAbort?.abort();
		schedulingAbort = null;
		if (availabilityExpiryTimer !== null) {
			clearTimeout(availabilityExpiryTimer);
			availabilityExpiryTimer = null;
		}
	}

	function clearAvailabilityResult() {
		availabilityResult = null;
		availabilityCheckedAt = null;
		availabilityExpired = false;
		pickingSlotKey = '';
		availabilityVerifySeq++;
		rosterUnsupported = false;
		if (availabilityExpiryTimer !== null) {
			clearTimeout(availabilityExpiryTimer);
			availabilityExpiryTimer = null;
		}
	}

	function abortDirectorySearch(clearText: boolean) {
		if (directoryTimer !== null) {
			clearTimeout(directoryTimer);
			directoryTimer = null;
		}
		directoryAbort?.abort();
		directoryAbort = null;
		directorySeq++;
		directorySearching = false;
		directorySuggestions = [];
		directorySearchError = '';
		if (clearText) directoryQuery = '';
	}

	function invalidateAvailability() {
		rosterRetryStart = null;
		schedulingSeq++;
		abortSchedulingRequests();
		schedulingLoading = false;
		schedulingError = '';
		checkedDates = null;
		freeSlots = [];
		clearAvailabilityResult();
		rosterLabels = [];
	}

	function resetScheduleResults() {
		rosterRetryStart = null;
		schedulingSeq++;
		abortSchedulingRequests();
		abortDirectorySearch(false);
		schedulingError = '';
		schedulingLoading = false;
		checkedDates = null;
		freeSlots = [];
		clearAvailabilityResult();
		rosterLabels = [];
	}

	function resetSchedulingRoster(requiredText: string) {
		abortDirectorySearch(true);
		selectedContacts = [];
		requiredEntries = parseRequiredAddresses(requiredText);
		rosterLabels = [];
		if (requiredEntries.length > ROSTER_MAX) {
			schedulingError = t('calendar.roster.too_many', { n: String(ROSTER_MAX) });
		}
	}

	function formatLastChecked(timestamp: number): string {
		return new Intl.DateTimeFormat(dateLocale, {
			timeZone: localZone,
			hour: '2-digit',
			minute: '2-digit',
			second: '2-digit',
			hourCycle: 'h23'
		}).format(new SvelteDate(timestamp));
	}

	function expireRosterAvailability(seq: number) {
		if (!alive || !showSchedulingModal || seq !== schedulingSeq) return;
		availabilityExpired = true;
		availabilityResult = null;
		pickingSlotKey = '';
		availabilityVerifySeq++;
		abortSchedulingRequests();
		schedulingLoading = false;
	}

	function scheduleAvailabilityExpiry(seq: number) {
		if (availabilityExpiryTimer !== null) clearTimeout(availabilityExpiryTimer);
		availabilityExpiryTimer = setTimeout(() => {
			availabilityExpiryTimer = null;
			expireRosterAvailability(seq);
		}, ROSTER_RESULT_TTL_MS);
	}

	function onDirectoryQueryChanged() {
		abortDirectorySearch(false);
		directorySearchError = '';
		if (!showSchedulingModal || !directoryAvailable) return;
		const text = directoryQuery.trim();
		if (!text) return;
		const seq = directorySeq;
		const accountId = schedulingAccountId;
		const session = $jmapSession;
		const self = $user?.email?.toLowerCase() ?? '';
		const controller = new AbortController();
		directoryAbort = controller;
		const currentSearch = () => alive && showSchedulingModal && directoryAvailable &&
			seq === directorySeq && accountId === schedulingAccountId &&
			session === $jmapSession && self === ($user?.email?.toLowerCase() ?? '') &&
			!controller.signal.aborted;
		directoryTimer = setTimeout(() => {
			directoryTimer = null;
			if (!currentSearch()) return;
			directorySearching = true;
			void (async () => {
				try {
					const cards = await searchCalendarPeople(text, controller.signal, currentSearch, { accountId, username: session?.username ?? '' });
					if (!currentSearch()) return;
					if (Array.isArray(cards)) {
						const seenCards = new SvelteSet<string>();
						directorySuggestions = cards
							.filter((card) => validContactCard(card))
							.filter((card) => {
								if (seenCards.has(card.id)) return false;
								seenCards.add(card.id);
								return true;
							})
							.slice(0, ROSTER_SUGGESTION_LIMIT);
					} else {
						directorySuggestions = [];
					}
				} catch (e) {
					if (!currentSearch() || isAbortError(e) || controller.signal.aborted) return;
					directorySearchError = parseError(e).message;
				} finally {
					if (currentSearch()) directorySearching = false;
				}
			})();
		}, ROSTER_SEARCH_DEBOUNCE_MS);
	}

	function selectDirectoryCard(card: ContactCard) {
		if (!showSchedulingModal || !directoryAvailable || !validContactCard(card)) return;
		const self = $user?.email.trim().toLowerCase();
		if (self && contactAddressSet(card).has(self)) {
			const addresses = contactAddressSet(card);
			requiredEntries = requiredEntries.filter((entry) => !addresses.has(entry.address.toLowerCase()));
			abortDirectorySearch(true);
			invalidateAvailability();
			return;
		}
		const existingIndex = selectedContacts.findIndex((item) => item.id === card.id);
		if (existingIndex >= 0) {
			const existing = selectedContacts[existingIndex];
			const oldAddresses = contactAddressSet(existing);
			const newAddresses = contactAddressSet(card);
			if (!sameAddressSet(oldAddresses, newAddresses)) {
				selectedContacts = selectedContacts.map((item, index) => index === existingIndex ? card : item);
				requiredEntries = requiredEntries.map((entry) => {
					if (entry.contactId === card.id && !newAddresses.has(entry.address.toLowerCase())) {
						return { ...entry, contactId: null };
					}
					if (entry.contactId === null && newAddresses.has(entry.address.toLowerCase())) {
						return { ...entry, contactId: card.id };
					}
					return entry;
				});
				abortDirectorySearch(true);
				invalidateAvailability();
			} else {
				abortDirectorySearch(true);
			}
			return;
		}
		const addresses = contactAddressSet(card);
		const nextEntries = requiredEntries.map((entry) =>
			entry.contactId === null && addresses.has(entry.address.toLowerCase())
				? { ...entry, contactId: card.id }
				: entry
		);
		const nextContacts = [...selectedContacts, card];
		const snapshot = rosterSnapshot(nextEntries, nextContacts);
		if (snapshot.ids.length > ROSTER_MAX) {
			abortDirectorySearch(false);
			directorySearchError = t('calendar.roster.too_many', { n: String(ROSTER_MAX) });
			return;
		}
		requiredEntries = nextEntries;
		selectedContacts = nextContacts;
		abortDirectorySearch(true);
		invalidateAvailability();
	}

	function removeRequiredEntry(index: number) {
		requiredEntries = requiredEntries.filter((_, itemIndex) => itemIndex !== index);
		abortDirectorySearch(false);
		invalidateAvailability();
	}

	function removeSelectedContact(id: string) {
		selectedContacts = selectedContacts.filter((contact) => contact.id !== id);
		requiredEntries = requiredEntries.map((entry) =>
			entry.contactId === id ? { ...entry, contactId: null } : entry
		);
		abortDirectorySearch(false);
		invalidateAvailability();
	}

	// Reuse the wire contract at the store boundary, including for a recheck.
	function validateAvailabilityResult(
		value: unknown, query: AvailabilityQuery, accountId: string
	): AvailabilityResult | null {
		try {
			return checkedAvailability(accountId, query, value);
		} catch {
			return null;
		}
	}

	function retrySchedulingSearch() {
		void handleRosterFindFreeSlots(false, rosterRetryStart);
	}

	// Store notifications are synchronous. A switch away and back in the
	// same render must still retire selected people and pending rechecks.
	onMount(() => derived(
		[jmapSession, user, authGeneration, impersonating],
		([session, actor, generation, delegated]) => {
			const accountId = personalCalendarAccount(session);
			const key = JSON.stringify([
				generation, delegated, actor?.userId, actor?.email?.toLowerCase(),
				session?.username, accountId, session?.effectiveCapabilities?.apps?.calendar === true
			]);
			return { key, directory: canUseDirectory(session, accountId) };
		}
	).subscribe(({ key, directory }) => {
		const scopeChanged = key !== schedulingIdentityKey;
		const directoryChanged = directory !== schedulingDirectoryAvailable;
		schedulingIdentityKey = key;
		schedulingDirectoryAvailable = directory;
		resetScheduleResults();
		if (!scopeChanged && !directoryChanged) return;
		pickedStartInstant = '';
		pickedEndInstant = '';
		if (scopeChanged) {
			schedulingAttendees = '';
			resetSchedulingRoster('');
		} else {
			// Only text deliberately entered in this draft survives a
			// directory availability change. Cards require a fresh selection.
			abortDirectorySearch(true);
			selectedContacts = [];
			requiredEntries = requiredEntries.map(({ address }) => ({ address, contactId: null }));
		}
	}));

	$effect(() => {
		const recheck = (event: Event) => {
			if (document.visibilityState !== 'visible' || !showSchedulingModal || !directoryAvailable) return;
			if (availabilityCheckedAt == null) return;
			const stale = availabilityExpired || Date.now() - availabilityCheckedAt >= ROSTER_RESULT_TTL_MS;
			if (!stale && event.type !== 'visibilitychange') return;
			// A throttled timer must not let a stale in-flight pick win on return.
			expireRosterAvailability(schedulingSeq);
			retrySchedulingSearch();
		};
		document.addEventListener('visibilitychange', recheck);
		window.addEventListener('focus', recheck);
		return () => {
			document.removeEventListener('visibilitychange', recheck);
			window.removeEventListener('focus', recheck);
		};
	});

	$effect(() => {
		return () => {
			schedulingSeq++;
			availabilityVerifySeq++;
			abortSchedulingRequests();
			abortDirectorySearch(true);
		};
	});

	function closeSchedulingModal() {
		showSchedulingModal = false;
		resetScheduleResults();
		resetSchedulingRoster('');
	}

	function minutesSinceMidnight(time: string) {
		const [hours, minutes] = time.split(':').map(Number);
		return hours * 60 + minutes;
	}

	async function handleFindFreeSlots(continueSearch = false) {
		if (directoryAvailable) {
			await handleRosterFindFreeSlots(continueSearch);
			return;
		}
		const next = continueSearch ? checkedDates?.next : null;
		if (schedulingLoading || (continueSearch && next == null)) return;
		// Keep the previous page until its replacement succeeds, so a failed
		// continuation can be retried without reloading the preceding dates.
		if (continueSearch) schedulingError = '';
		else resetScheduleResults();
		const attendees = schedulingAttendees.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
		if (!attendees.length) {
			schedulingError = t('calendar.scheduling.email_required');
			return;
		}
		// Despite its wire name, userIds is a list of calendar *mailbox* IDs.
		// Directory person IDs and delegated mail accounts cannot establish
		// availability. Never present a partial lookup as a group result.
		const session = $jmapSession;
		const mailbox = session?.primaryAccounts?.['urn:ietf:params:jmap:calendars'];
		const account = mailbox && session?.accounts?.[mailbox];
		const self = $user?.email.toLowerCase();
		if (!self || !mailbox || !/^[1-9]\d*$/.test(mailbox) || !account || !account.isPersonal ||
			account.name.toLowerCase() !== self || attendees.some((email) => email !== self)) {
			schedulingError = t('calendar.scheduling.unavailable');
			return;
		}
		const start = readLocalMinute(schedulingStartDate);
		const end = readLocalMinute(schedulingEndDate);
		if (!start || !end || end <= start || !schedulingWorkStart || !schedulingWorkEnd || schedulingWorkStart >= schedulingWorkEnd) {
			schedulingError = t('calendar.scheduling.invalid');
			return;
		}
		if (minutesSinceMidnight(schedulingWorkEnd) - minutesSinceMidnight(schedulingWorkStart) < schedulingDuration) {
			schedulingError = t('calendar.scheduling.short_workday', { n: String(schedulingDuration) });
			return;
		}
		const seq = schedulingSeq;
		const current = () => alive && seq === schedulingSeq && session === $jmapSession && self === $user?.email.toLowerCase();
		schedulingLoading = true;
		try {
			// The wire working-hour fields have no zone. Clip each local day
			// to exact instants, including offset changes, before asking the
			// server for its ranked slots within the window.
			const slots: FreeSlot[] = [];
			let freeCount = 0;
			const day = new SvelteDate(next ?? start.getTime());
			day.setHours(0, 0, 0, 0);
			const first = day.getTime();
			let through = first;
			// Count even dates with no usable interval. Keep work bounded for
			// arbitrarily long ranges and advance by local dates across DST.
			for (let i = 0; i < SEARCH_DAYS && day < end && freeCount < SLOT_LIMIT; i++) {
				through = day.getTime();
				const key = localDayKey(day);
				const opens = readLocalMinute(`${key}T${schedulingWorkStart}`);
				const closes = readLocalMinute(`${key}T${schedulingWorkEnd}`);
				if (!opens || !closes) {
					schedulingError = t('calendar.scheduling.invalid');
					return;
				}
				const from = opens > start ? opens : start;
				const to = closes < end ? closes : end;
				if (to.getTime() - from.getTime() >= schedulingDuration * 60000) {
					const result = await findFreeSlots({
						userIds: [mailbox], start: from.toISOString(), end: to.toISOString(),
						durationMinutes: schedulingDuration, workingStartTime: '00:00',
						workingEndTime: '24:00', maxSlots: SLOT_LIMIT
					});
					if (!current()) return;
					// Conflicts are fallback suggestions. They must not displace a free
					// time later in this page or exhaust the search on a busy day.
					for (const slot of result) {
						slots.push(slot);
						if (slot.conflictCount === 0) freeCount++;
					}
				}
				day.setDate(day.getDate() + 1);
			}
			// The editor's default range can end exactly at the next workday's
			// opening time. Don't offer a page that cannot fit any meeting.
			const nextOpen = readLocalMinute(`${localDayKey(day)}T${schedulingWorkStart}`);
			const hasMore = day < end && (!nextOpen || end.getTime() - nextOpen.getTime() >= schedulingDuration * 60000);
			checkedDates = { from: first, through, next: hasMore ? day.getTime() : null };
			freeSlots = slots.sort((a, b) =>
				a.conflictCount - b.conflictCount || b.score - a.score || Date.parse(a.start) - Date.parse(b.start)
			).slice(0, SLOT_LIMIT);
			if (!slots.length) schedulingError = t('calendar.scheduling.none');
		} catch (e) {
			if (current()) schedulingError = parseError(e).message;
		} finally {
			if (seq === schedulingSeq) schedulingLoading = false;
		}
	}

	async function handleRosterFindFreeSlots(continueSearch: boolean, refreshStart: number | null = null) {
		const next = continueSearch ? checkedDates?.next : refreshStart;
		if (schedulingLoading || (continueSearch && next == null)) return;
		if (next == null) {
			resetScheduleResults();
		} else {
			schedulingSeq++;
			abortSchedulingRequests();
			clearAvailabilityResult();
			schedulingError = '';
		}
		const seq = schedulingSeq;
		const snapshot = rosterSnapshot();
		if (snapshot.ids.length > ROSTER_MAX) {
			schedulingError = t('calendar.roster.too_many', { n: String(ROSTER_MAX) });
			return;
		}
		const start = readLocalMinute(schedulingStartDate);
		const end = readLocalMinute(schedulingEndDate);
		if (!start || !end || end <= start || !schedulingWorkStart || !schedulingWorkEnd || schedulingWorkStart >= schedulingWorkEnd) {
			schedulingError = t('calendar.scheduling.invalid');
			return;
		}
		if (minutesSinceMidnight(schedulingWorkEnd) - minutesSinceMidnight(schedulingWorkStart) < schedulingDuration) {
			schedulingError = t('calendar.scheduling.short_workday', { n: String(schedulingDuration) });
			return;
		}
		const accountId = schedulingAccountId;
		const session = $jmapSession;
		const self = $user?.email?.toLowerCase() ?? '';
		if (!accountId || !directoryAvailable || !self) {
			schedulingError = t('calendar.scheduling.unavailable');
			return;
		}
		const day = new SvelteDate(next ?? start.getTime());
		day.setHours(0, 0, 0, 0);
		const first = day.getTime();
		rosterRetryStart = first;
		let through = first;
		const pageWindows: AvailabilityInterval[] = [];
		for (let i = 0; i < SEARCH_DAYS && day < end; i++) {
			through = day.getTime();
			const key = localDayKey(day);
			const opens = readLocalMinute(`${key}T${schedulingWorkStart}`);
			const closes = readLocalMinute(`${key}T${schedulingWorkEnd}`);
			if (!opens || !closes) {
				schedulingError = t('calendar.scheduling.invalid');
				return;
			}
			const from = opens > start ? opens : start;
			const to = closes < end ? closes : end;
			if (to.getTime() - from.getTime() >= schedulingDuration * 60000) {
				pageWindows.push({ start: from.toISOString(), end: to.toISOString() });
			}
			day.setDate(day.getDate() + 1);
		}
		if (pageWindows.length === 0) {
			const nextOpen = readLocalMinute(`${localDayKey(day)}T${schedulingWorkStart}`);
			const hasMore = day < end && (!nextOpen || end.getTime() - nextOpen.getTime() >= schedulingDuration * 60000);
			checkedDates = { from: first, through, next: hasMore ? day.getTime() : null };
			schedulingError = t('calendar.scheduling.short_workday', { n: String(schedulingDuration) });
			return;
		}
		const controller = new AbortController();
		schedulingAbort = controller;
		schedulingLoading = true;
		rosterLabels = snapshot.labels;
		const current = () => alive && showSchedulingModal && seq === schedulingSeq &&
			accountId === schedulingAccountId && session === $jmapSession &&
			self === ($user?.email?.toLowerCase() ?? '') && !controller.signal.aborted;
		const query: AvailabilityQuery = {
			personIds: snapshot.ids,
			windows: pageWindows,
			durationMinutes: schedulingDuration,
			timeZone: localZone
		};
		try {
			if (!current()) return;
			const response = await readCalendarAvailability(query, controller.signal, current, { accountId, username: session?.username ?? '' });
			if (!current()) return;
			const result = validateAvailabilityResult(response, query, accountId);
			if (!result) {
				clearAvailabilityResult();
				schedulingError = t('calendar.roster.invalid_result');
				return;
			}
			let checkedThrough = through;
			let nextDay = day;
			if (result.windows.length < pageWindows.length) {
				const lastWindow = result.windows[result.windows.length - 1];
				const lastDay = new SvelteDate(Date.parse(lastWindow.start));
				lastDay.setHours(0, 0, 0, 0);
				checkedThrough = lastDay.getTime();
				lastDay.setDate(lastDay.getDate() + 1);
				nextDay = lastDay;
			}
			const nextOpen = readLocalMinute(`${localDayKey(nextDay)}T${schedulingWorkStart}`);
			const hasMore = nextDay < end && (!nextOpen || end.getTime() - nextOpen.getTime() >= schedulingDuration * 60000);
			checkedDates = { from: first, through: checkedThrough, next: hasMore ? nextDay.getTime() : null };
			availabilityResult = result;
			availabilityCheckedAt = Date.now();
			availabilityExpired = false;
			rosterLabels = snapshot.labels;
			scheduleAvailabilityExpiry(seq);
		} catch (e) {
			if (!current()) return;
			clearAvailabilityResult();
			if (!continueSearch) checkedDates = null;
			if (isUnknownMethod(e)) {
				rosterUnsupported = true;
				schedulingError = t('calendar.roster.unsupported');
			} else {
				schedulingError = t('calendar.roster.load_failed');
			}
		} finally {
			if (seq === schedulingSeq) schedulingLoading = false;
			if (schedulingAbort === controller) schedulingAbort = null;
		}
	}

	async function pickRosterSlot(slot: AvailabilitySlot) {
		if (!availabilityResult || schedulingLoading || availabilityExpired || !showSchedulingModal) return;
		if (availabilityCheckedAt == null || Date.now() - availabilityCheckedAt >= ROSTER_RESULT_TTL_MS) {
			expireRosterAvailability(schedulingSeq);
			return;
		}
		const selectedWindow = availabilityResult.windows[slot.windowIndex];
		if (!selectedWindow || selectedWindow.people.some((person) => person.state !== 'known')) return;
		const startMs = Date.parse(slot.start);
		const endMs = Date.parse(slot.end);
		if (!Number.isFinite(startMs) || !Number.isFinite(endMs) || endMs <= startMs) return;
		const snapshot = rosterSnapshot();
		if (snapshot.ids.length > ROSTER_MAX) {
			schedulingError = t('calendar.roster.too_many', { n: String(ROSTER_MAX) });
			return;
		}
		const accountId = schedulingAccountId;
		const session = $jmapSession;
		const self = $user?.email?.toLowerCase() ?? '';
		if (!accountId || !directoryAvailable || !self) return;
		const verifySeq = ++availabilityVerifySeq;
		const seq = schedulingSeq;
		const controller = new AbortController();
		schedulingAbort?.abort();
		schedulingAbort = controller;
		schedulingLoading = true;
		pickingSlotKey = `${slot.windowIndex}-${slot.start}-${slot.end}`;
		const current = () => alive && showSchedulingModal && seq === schedulingSeq &&
			verifySeq === availabilityVerifySeq && accountId === schedulingAccountId &&
			session === $jmapSession && self === ($user?.email?.toLowerCase() ?? '') &&
			!controller.signal.aborted;
		const query: AvailabilityQuery = {
			personIds: snapshot.ids,
			windows: [{ start: slot.start, end: slot.end }],
			durationMinutes: schedulingDuration,
			timeZone: localZone
		};
		try {
			if (!current()) return;
			const response = await readCalendarAvailability(query, controller.signal, current, { accountId, username: session?.username ?? '' });
			if (!current()) return;
			const result = validateAvailabilityResult(response, query, accountId);
			if (!result) {
				clearAvailabilityResult();
				checkedDates = null;
				schedulingError = t('calendar.roster.invalid_result');
				return;
			}
			const exactWindow = result.windows[0];
			if (!exactWindow || exactWindow.people.some((person) => person.state !== 'known' || person.busy.length > 0)) {
				availabilityResult = result;
				availabilityCheckedAt = Date.now();
				availabilityExpired = false;
				rosterLabels = snapshot.labels;
				checkedDates = null;
				schedulingError = t('calendar.roster.changed');
				scheduleAvailabilityExpiry(seq);
				return;
			}
			const fromEditor = showModal;
			const participants = selectedContacts.map((card) => card.email?.trim())
				.filter((address): address is string => !!address);
			closeSchedulingModal();
			if (!fromEditor) openCreateModal(new SvelteDate(slot.start), new SvelteDate(slot.start).getHours());
			pickedStartInstant = slot.start;
			pickedEndInstant = slot.end;
			const start = new SvelteDate(slot.start);
			const end = new SvelteDate(slot.end);
			form.startDate = localDayKey(start);
			form.startTime = start.toTimeString().slice(0, 5);
			form.endDate = localDayKey(end);
			form.endTime = end.toTimeString().slice(0, 5);
			form.allDay = false;
			if (!fromEditor) {
				form.attendees = participants.join(', ');
				draftAtOpen = draftValue();
			}
		} catch (e) {
			if (!current()) return;
			clearAvailabilityResult();
			checkedDates = null;
			if (isUnknownMethod(e)) {
				rosterUnsupported = true;
				schedulingError = t('calendar.roster.unsupported');
			} else {
				schedulingError = t('calendar.roster.changed');
			}
		} finally {
			if (schedulingAbort === controller) {
				schedulingAbort = null;
				schedulingLoading = false;
				pickingSlotKey = '';
			}
		}
	}

	function createFromSlot(slot: FreeSlot) {
		const attendees = schedulingAttendees;
		closeSchedulingModal();
		const start = new SvelteDate(slot.start);
		const end = new SvelteDate(slot.end);
		const fromEditor = showModal;
		if (!fromEditor) openCreateModal(start, start.getHours());
		pickedStartInstant = slot.start;
		pickedEndInstant = slot.end;
		form.startDate = localDayKey(start);
		form.startTime = start.toTimeString().slice(0, 5);
		form.endDate = localDayKey(end);
		form.endTime = end.toTimeString().slice(0, 5);
		form.allDay = false;
		if (!fromEditor) {
			form.attendees = attendees;
			draftAtOpen = draftValue();
		}
	}


	let agendaEvents = $derived(eventsStore.events
		.filter((ev) => $visibleCalendarIds.includes(ev.calendarId))
		.filter((ev) => new Date(ev.start) >= new Date($selectedDate))
		.sort((a, b) => new Date(a.start).getTime() - new Date(b.start).getTime()));

	// QoL #16 — tasks due on/after the agenda's start date, done/cancelled hidden.
	let agendaTasks = $derived(calendarTasks
		.filter((task) => task.dueAt && new Date(task.dueAt) >= new Date($selectedDate))
		.sort((a, b) => new Date(a.dueAt!).getTime() - new Date(b.dueAt!).getTime()));

	let userIsAttendee = $derived(editingEvent && (editingEvent.attendees || []).some(
		(a) => a.email === ($user?.email || '')
	));
</script>

{#if error || refreshError}
	<div class="cal-error">{error || refreshError}</div>
{/if}

{#snippet calendarActions()}
	<Button variant="secondary" size="sm" onclick={openSchedulingModal}>{t('calendar.find_time')}</Button>
	<Button variant="secondary" size="sm" onclick={() => { openSharedError = ''; showOpenSharedDialog = true; }}>{t('calendar.open_shared.title')}</Button>
	<Button variant="secondary" size="sm" disabled={!canOpenImport} onclick={openImportDialog}>{t('calendar.import')}</Button>
	<Button variant="secondary" size="sm" onclick={openSubscribeDialog}>{t('calendar.subscribe.button')}</Button>
	<Button variant="secondary" size="sm" onclick={printCurrentView}>{t('calendar.print')}</Button>
{/snippet}

{#snippet calendarSettings(zoneId: string)}
	<h3 class="sidebar-title">{t('calendar.calendars')}</h3>
	<ul class="calendar-list">
		{#each $calendars as cal (cal.id)}
			{@const sub = calendarSubscriptions.forCalendar(cal.id)}
			<li>
				<div class="cal-item">
					<span class="cal-dot" style="background:{safeColor(cal.color)}"></span>
					<Checkbox
						checked={$selectedCalendarIds.includes(cal.id)}
						onchange={() => toggleCalendarVisibility(cal.id)}
						label={cal.name}
					/>
					{#if sub}
						<Tooltip text={t('calendar.subscribe.subscribed_title')}>
							<span class="cal-sub-icon">
								<Icon name="Globe" size={14} />
							</span>
						</Tooltip>
						<span class="cal-sub-synced">{formatSyncedAgo(sub.lastFetchAt)}</span>
						<IconButton label={t('calendar.subscribe.unsubscribe')} variant="ghost" size="sm" onclick={() => unsubscribeCalendar(sub.id, cal.name)}>
							<Icon name="X" size={14} />
						</IconButton>
					{:else if cal.isShared || cal.isReadOnly}
						<Tooltip text={t('calendar.open_shared.readonly')}>
							<span class="cal-badge">{t('calendar.open_shared.shared_badge')}</span>
						</Tooltip>
					{:else}
						<IconButton label={t('calendar.share.open')} variant="ghost" size="sm" onclick={() => openShareFor(cal.id, cal.name)}>
							<Icon name="Users" size={14} />
						</IconButton>
					{/if}
				</div>
				{#if sub?.lastStatus === 'error' || sub?.lastStatus === 'partial'}
					{@const failed = sub.lastStatus === 'error'}
					<p class="sync-issue">
						<span class="cal-sub-dot" class:cal-sub-dot--error={failed} class:cal-sub-dot--partial={!failed}></span>
						<strong>{t(failed ? 'calendar.subscribe.failed' : 'calendar.subscribe.partial')}</strong>
						{sub.lastError || t(failed ? 'calendar.subscribe.status_error' : 'calendar.subscribe.status_partial')}
					</p>
				{/if}
			</li>
		{/each}
	</ul>

	<h3 class="sidebar-title">{t('calendar.view_options')}</h3>
	<div class="view-opts">
		<div class="opt-group">
			<span class="field-sublabel">{t('calendar.scheduling.working_hours')}</span>
			<div class="time-row">
				<Input type="time" aria-label={t('calendar.scheduling.work_start')} bind:value={workStart} onchange={persistWorkHours} />
				<span class="time-sep">&ndash;</span>
				<Input type="time" aria-label={t('calendar.scheduling.work_end')} bind:value={workEnd} onchange={persistWorkHours} />
			</div>
		</div>
		<div class="opt-group">
			<label class="field-sublabel" for={zoneId}>{t('calendar.second_timezone')}</label>
			<select id={zoneId} class="tz2-select" bind:value={tz2} onchange={persistTz2}>
				<option value="">{t('calendar.second_timezone_none')}</option>
				{#each TIMEZONES as tz (tz)}
					<option value={tz}>{tz}</option>
				{/each}
			</select>
		</div>
	</div>
{/snippet}

<div class="calendar-shell">
<PimShell title={t('calendar.title')}>
	{#snippet topbarActions()}
		<div class="wide-tools">{@render calendarActions()}</div>
		<Button variant="primary" onclick={() => openCreateModal(null, null)}>
			{t('calendar.new_event')}
		</Button>
		<div class="compact-tools">
			<IconButton label={t('calendar.options')} aria-haspopup="dialog" aria-expanded={optionsOpen} onclick={() => (optionsOpen = true)}>
				<Icon name="MoreHorizontal" size={18} />
			</IconButton>
		</div>
	{/snippet}

	{#snippet sidebar()}
		{@render calendarSettings('cal-tz2')}
	{/snippet}

	{#snippet main()}
		<div class="calendar-app">
			<div class="toolbar">
				<div class="nav">
					<IconButton label={t('calendar.previous')} onclick={() => shiftPeriod(-1)}>
						<Icon name="ChevronLeft" size={16} />
					</IconButton>
					<Button variant="secondary" onclick={goToday}>{t('calendar.today')}</Button>
					<IconButton label={t('calendar.next')} onclick={() => shiftPeriod(1)}>
						<Icon name="ChevronRight" size={16} />
					</IconButton>
					<span id={editorId + '-period'} class="nav-title" aria-live="polite">
						{$viewMode === 'day' ? dateLabel($selectedDate) : formatMonthYear($selectedDate)}
					</span>
				</div>
				<div class="view-toggle">
					{#each views as view (view.value)}
						<Button variant={$viewMode === view.value ? 'primary' : 'ghost'} size="sm"
							aria-pressed={$viewMode === view.value} onclick={() => switchView(view.value)}>{view.label}</Button>
					{/each}
				</div>
				<div class="compact-view">
					<Select aria-label={t('calendar.view')} value={$viewMode} options={[...views]}
						onchange={(e) => {
							const value = e.currentTarget.value;
							const view = views.find((entry) => entry.value === value);
							if (view) switchView(view.value);
						}} />
				</div>
			</div>
			{#if eventsStore.loading}
				<div class="cal-loading">
					<ListSkeleton rows={6} variant="grid" label={t('loading.calendar')} />
				</div>
			{:else if $viewMode === 'month'}
				<div class="month-grid">
					{#each days as day (day)}
						<div class="day-header">{day}</div>
					{/each}
					{#each getMonthGrid() as cell (cell.date.getTime())}
						{@const selected = localDayKey(selectedCell ?? $selectedDate) === localDayKey(cell.date)}
						{@const remaining = cell.events.length + cell.tasks.length - 3}
						<div class="month-day" class:other-month={!cell.isCurrentMonth} class:today={cell.isToday} class:selected>
							<div
								class="month-cell"
								role="button"
								tabindex="0"
								aria-label={t('calendar.create_on', { date: dateLabel(cell.date) })}
								aria-current={cell.isToday ? 'date' : undefined}
								aria-pressed={selected}
								onclick={() => openDay(cell.date)}
								onkeydown={(e) => {
									if (e.key === 'Enter' || e.key === ' ') {
										e.preventDefault();
										openDay(cell.date);
									}
								}}
							>
								<span class="day-num">{cell.dayNum}</span>
							</div>
							{#each cell.events.slice(0, 3) as ev, i (`${ev.id}-${i}`)}
								<button
									type="button"
									class="event-pill"
									style="background:{eventColor(ev)};color:{contrastColor(eventColor(ev))}"
									onclick={() => { selectedCell = cell.date; openDetailModal(ev); }}
								>
									{ev.title || t('calendar.untitled')}{#if !ev.isAllDay}{` ${formatTime(ev.start)}`}{/if}
								</button>
							{/each}
							{#each cell.tasks.slice(0, Math.max(0, 3 - cell.events.length)) as task (task.id)}
								<button
									type="button"
									class="event-pill task-pill"
									style="color:{priorityColor(task.priority)}"
									onclick={() => { selectedCell = cell.date; selectedTask = task; }}
								>
									<Icon name="CheckSquare" size={12} />
									<span>{task.title}</span>
								</button>
							{/each}
							{#if remaining > 0}
								<button type="button" class="more-events" aria-haspopup="dialog"
									onclick={() => { selectedCell = cell.date; dayList = cell.date; }}>
									{t('calendar.more_events', { n: String(remaining) })}
								</button>
							{/if}
						</div>
					{/each}
				</div>
			{:else if $viewMode === 'week' || $viewMode === 'workweek'}
				{@const weekDays = getWeekDays()}
				<div class="time-grid week-grid">
					<div class="time-gutter">
						{#each HOURS as h (h)}
							<div class="time-label">{hourText(h)}</div>
						{/each}
					</div>
					{#if tz2}
						<!-- A weekend selection is outside Work Week and can have a different UTC offset. -->
						{@const clockDay = weekDays.find((day) => day.date.toDateString() === $selectedDate.toDateString()) ?? weekDays[0]}
						<div class="time-gutter">
							{#each HOURS as h (h)}
								<div class="time-label">{formatHourTz(clockDay.date, h, tz2)}</div>
							{/each}
						</div>
					{/if}
					{#each weekDays as day (day.date.getTime())}
						{@const dayLabel = dateLabel(day.date)}
						<div class="day-column" class:today={day.isToday} data-day={localDayKey(day.date)}>
							<div class="day-column-header">
								<span class="day-name">{days[day.date.getDay()]}</span>
								<span class="day-number" class:highlight={day.isToday}>{day.date.getDate()}</span>
							</div>
							{#each HOURS as h (h)}
								<button
									type="button"
									class="hour-slot"
									class:off-hours={isOffHours(h)}
									aria-label="{dayLabel} {hourLabel(h)}"
									disabled={!localHour(day.date, h)}
									onclick={() => openCreateModal(day.date, h)}
								></button>
							{/each}
							{#each day.events as ev, i (`${ev.id}-${i}`)}
								{#if !ev.isAllDay}
									{@const slice = daySlice(ev, day.date)}
									<button
										type="button"
										class="timed-event"
										class:draggable={!isEventReadOnly(ev)}
										class:dragging={drag?.id === ev.id && drag?.moved}
										style="top:{slice.top / 1440 * 100}%;height:{slice.duration / 1440 * 100}%;background:{eventColor(ev)};color:{contrastColor(eventColor(ev))}"
										onpointerdown={(e) => startDrag(e, ev, 'move')}
										onclick={(e) => { e.stopPropagation(); onEventClick(ev); }}
									>
										<span class="ev-time">{formatTime(slice.start)}</span> {ev.title}
										{#if slice.endsHere && !isEventReadOnly(ev)}
											<div
												class="resize-handle"
												role="button"
												tabindex={-1}
												aria-label={t('calendar.drag.resize')}
												onpointerdown={(e) => { e.stopPropagation(); startDrag(e, ev, 'resize'); }}
											></div>
										{/if}
									</button>
								{:else}
									<button
										type="button"
										class="allday-event"
										style="background:{eventColor(ev)};color:{contrastColor(eventColor(ev))}"
										onclick={(e) => { e.stopPropagation(); openDetailModal(ev); }}
									>
										{ev.title}
									</button>
								{/if}
							{/each}
						</div>
					{/each}
				</div>
			{:else if $viewMode === 'day'}
				<div class="time-grid day-grid">
					<div class="time-gutter">
						{#each HOURS as h (h)}
							<div class="time-label">{hourText(h)}</div>
						{/each}
					</div>
					{#if tz2}
						<div class="time-gutter">
							{#each HOURS as h (h)}
								<div class="time-label">{formatHourTz($selectedDate, h, tz2)}</div>
							{/each}
						</div>
					{/if}
					<div class="day-column"
						class:today={$selectedDate.toDateString() === new SvelteDate().toDateString()}
						data-day={localDayKey($selectedDate)}>
						{#each HOURS as h (h)}
							<button
								type="button"
								class="hour-slot"
								class:off-hours={isOffHours(h)}
								aria-label={hourLabel(h)}
								aria-describedby={editorId + '-period'}
								disabled={!localHour($selectedDate, h)}
								onclick={() => openCreateModal($selectedDate, h)}
							></button>
						{/each}
						{#each getEventsForDay($selectedDate) as ev, i (`${ev.id}-${i}`)}
							{#if !ev.isAllDay}
								{@const slice = daySlice(ev, $selectedDate)}
								<button
									type="button"
									class="timed-event"
									class:draggable={!isEventReadOnly(ev)}
									class:dragging={drag?.id === ev.id && drag?.moved}
									style="top:{slice.top / 1440 * 100}%;height:{slice.duration / 1440 * 100}%;background:{eventColor(ev)};color:{contrastColor(eventColor(ev))}"
									onpointerdown={(e) => startDrag(e, ev, 'move')}
									onclick={(e) => { e.stopPropagation(); onEventClick(ev); }}
								>
									<div class="ev-title">{ev.title}</div>
									<div class="ev-time">{formatTime(slice.start)} – {formatTime(slice.end)}</div>
									{#if ev.location}<div class="ev-loc">{ev.location}</div>{/if}
									{#if slice.endsHere && !isEventReadOnly(ev)}
										<div
											class="resize-handle"
											role="button"
											tabindex={-1}
											aria-label={t('calendar.drag.resize')}
											onpointerdown={(e) => { e.stopPropagation(); startDrag(e, ev, 'resize'); }}
										></div>
									{/if}
								</button>
							{:else}
								<button
									type="button"
									class="allday-event"
									style="background:{eventColor(ev)};color:{contrastColor(eventColor(ev))}"
									onclick={(e) => { e.stopPropagation(); openDetailModal(ev); }}
								>
									{ev.title}
								</button>
							{/if}
						{/each}
					</div>
				</div>
			{:else}
				<div class="agenda-view">
					{#if agendaEvents.length === 0 && agendaTasks.length === 0}
						<EmptyState title={t('calendar.no_events')} />
					{:else}
						{#each agendaEvents as ev, i (`${ev.id}-${i}`)}
							<button
								type="button"
								class="agenda-item"
								onclick={(e) => { e.stopPropagation(); openDetailModal(ev); }}
							>
								<span class="color-bar" style="background:{eventColor(ev)}"></span>
								<div class="agenda-info">
									<div class="agenda-title">{ev.title}</div>
									<div class="agenda-time">
										{#if ev.isAllDay}
											{formatDateShort(ev.start)} ({t('calendar.all_day')})
										{:else}
											{formatDateShort(ev.start)}, {formatTime(ev.start)} – {formatTime(ev.end)}
										{/if}
									</div>
									{#if ev.location}<div class="agenda-loc">{ev.location}</div>{/if}
								</div>
							</button>
						{/each}
						{#each agendaTasks as task (task.id)}
							<button
								type="button"
								class="agenda-item task-agenda-item"
								onclick={() => (selectedTask = task)}
							>
								<span class="color-bar" style="background:{priorityColor(task.priority)}"></span>
								<div class="agenda-info">
									<div class="agenda-title">{task.title}</div>
									<div class="agenda-time">{t('calendar.task_due')}: {formatDateShort(task.dueAt)}</div>
								</div>
							</button>
						{/each}
					{/if}
				</div>
			{/if}
		</div>
	{/snippet}
</PimShell>

<Drawer mode="overlay" open={optionsOpen} title={t('calendar.options')} onClose={() => (optionsOpen = false)}>
	<div class="drawer-actions">{@render calendarActions()}</div>
	{@render calendarSettings(editorId + '-drawer-zone')}
</Drawer>

<Drawer mode="overlay" open={!!dayList} title={dayList ? t('calendar.day_items', { date: dateLabel(dayList) }) : ''}
	onClose={() => (dayList = null)}>
	{#if visibleDay}
		{#each visibleDay.events as event, i (`${event.id}-${i}`)}
			<button type="button" class="agenda-item" onclick={() => openDetailModal(event)}>
				<span>{event.isAllDay ? t('calendar.all_day') : formatTime(event.start)}</span>
				<strong>{event.title || t('calendar.untitled')}</strong>
			</button>
		{/each}
		{#each visibleDay.tasks as task (task.id)}
			<button type="button" class="agenda-item" onclick={() => (selectedTask = task)}>
				<Icon name="CheckSquare" size={16} />
				<strong>{task.title}</strong>
			</button>
		{/each}
	{/if}
</Drawer>

<Drawer mode="overlay" open={!!selectedTask} title={selectedTask?.title ?? t('calendar.task_title')}
	onClose={() => (selectedTask = null)}>
	{#if selectedTask}
		<p>{t('calendar.task_number', { id: selectedTask.id })}</p>
		<p>{t('calendar.task_due')} {formatDateShort(selectedTask.dueAt)} {formatTime(selectedTask.dueAt)}</p>
		{#if selectedTask.reminderAt}
			<p>{t('tasks.form.reminder')} <time datetime={selectedTask.reminderAt}>{formatDateShort(selectedTask.reminderAt)} {formatTime(selectedTask.reminderAt)}</time></p>
		{/if}
		{#if selectedTask.description}<p class="detail-desc">{selectedTask.description}</p>{/if}
	{/if}
</Drawer>

{#snippet saveFeedback()}
	{#if dialogError}
		<div class="cal-error" role="alert" tabindex="-1" bind:this={dialogAlert}>{dialogError}</div>
	{/if}
{/snippet}

<Dialog
	open={showModal && modalMode !== 'detail'}
	title={savedChange ? savedChange.title : t(modalMode === 'create' ? 'calendar.new_event' : 'calendar.edit_event')}
	onClose={requestClose}
	wide
>
	{@render saveFeedback()}
	{#if savedChange}
		{#if savingMeeting}
			<p role="status">{t('calendar.meet.working')}</p>
		{/if}
	{:else}
		<form id={editorId} novalidate onsubmit={(e) => { e.preventDefault(); void saveEvent(); }}>
			<fieldset class="editor-fields" disabled={writeBusy}>
			<div class="form-group">
				<Input label={t('calendar.event_title')} bind:value={form.title} error={invalidField === 'title' ? dialogError : undefined} placeholder={t('calendar.event_title_placeholder')} required />
			</div>
			<div class="form-group">
				<Select label={t('calendar.calendar')} disabled={!!editingEvent} bind:value={form.calendarId} options={writableCalendars.map((cal) => ({ value: cal.id, label: cal.name }))} />
			</div>
			<div class="form-row">
				<div class="form-group">
					<Input label={t('calendar.start_date')} type="date" bind:value={form.startDate} error={invalidField === 'startDate' ? dialogError : undefined} required />
				</div>
				{#if !form.allDay}
					<div class="form-group">
						<Input label={t('calendar.start_time')} type="time" bind:value={form.startTime} error={invalidField === 'startTime' ? dialogError : undefined} />
					</div>
				{/if}
			</div>
			<div class="form-row">
				<div class="form-group">
					<Input label={t('calendar.end_date')} type="date" bind:value={form.endDate} error={invalidField === 'endDate' ? dialogError : undefined} required />
				</div>
				{#if !form.allDay}
					<div class="form-group">
						<Input label={t('calendar.end_time')} type="time" bind:value={form.endTime} error={invalidField === 'endTime' ? dialogError : undefined} />
					</div>
				{/if}
			</div>
			<div class="form-group">
				<Checkbox checked={form.allDay} onchange={(e) => form.allDay = e.currentTarget.checked} label={t('calendar.all_day')} />
			</div>
			<div class="form-group">
				<Input label={t('calendar.location')} bind:value={form.location} placeholder={t('calendar.location_placeholder')} />
			</div>
			<div class="form-group">
				<Textarea label={t('calendar.description')} bind:value={form.description} placeholder={t('calendar.description_placeholder')} rows={3} />
			</div>
			<div class="form-group">
				<span class="field-sublabel">{t('calendar.event_color')}</span>
				<div class="event-color-controls">
					<input
						type="color"
						class="event-color-input"
						aria-label={t('calendar.event_color')}
						value={editorColor}
						oninput={(e) => (form.color = (e.currentTarget as HTMLInputElement).value)}
					/>
					{#if form.color}
						<Button type="button" variant="ghost" size="sm" onclick={() => (form.color = '')}>
							{t('calendar.event_color_inherit')}
						</Button>
					{/if}
				</div>
			</div>
			<div class="form-group">
				<Select label={t('calendar.show_as')} bind:value={form.freeBusyStatus} options={[
					{ value: 'free', label: t('calendar.show_as_free') },
					{ value: 'busy', label: t('calendar.show_as_busy') },
					...(canSetTentative ? [{ value: 'tentative', label: t('calendar.show_as_tentative') }] : [])
				]} />
			</div>
			<div class="form-group">
				<Select label={t('calendar.reminder')} bind:value={form.reminder}
					options={REMINDER_OPTIONS.map((v) => ({ value: v, label: reminderLabel(v) }))} />
			</div>
			<div class="form-group">
				<Checkbox
					checked={form.privacy === 'private'}
					onchange={(e) => (form.privacy = e.currentTarget.checked ? 'private' : 'public')}
					label={t('calendar.private')}
				/>
			</div>
			<div class="form-group">
				{#if editingEvent?.recurrenceRule && !originalRecurrence}
					<Input label={t('calendar.recurrence.repeat')} readonly value={editingEvent.recurrenceRule} />
				{:else}
					<RecurrenceEditor value={recurrenceParts} onChange={(p) => (recurrenceParts = p)} />
				{/if}
			</div>
			{#if $effectiveCaps.enabledApps.includes('meet')}
				<div class="form-group">
					<Checkbox checked={form.addMeet} onchange={(e) => (form.addMeet = e.currentTarget.checked)} label={t('meet.calendar.addMeet')} />
				</div>
			{/if}
			<div class="form-group">
				<Input label={t('calendar.attendees')} readonly={!!editingEvent} bind:value={form.attendees} placeholder={t('calendar.attendees_placeholder')} />
			</div>
			<div class="form-group">
				<Input label={t('calendar.optional_attendees')} readonly={!!editingEvent} bind:value={form.optionalAttendees} placeholder={t('calendar.attendees_placeholder')} />
			</div>
			<div class="form-group editor-actions">
				<Button type="button" variant="secondary" size="sm" disabled={!!editingEvent} onclick={() => (showRoomFinder = true)}>{t('calendar.rooms.add')}</Button>
				<Button type="button" variant="secondary" size="sm" onclick={openSchedulingFromEditor}>{t('calendar.scheduling.add')}</Button>
			</div>
			{#if resourceAttendees.length > 0}
				<div class="form-group">
					<span class="field-sublabel">{t('calendar.rooms.title')}</span>
					<ul class="resource-chips">
						{#each resourceAttendees as room (room.email)}
							<li class="resource-chip">
								<Icon name="DoorOpen" size={14} />
								<span>{room.name || room.email}</span>
								<button type="button" class="chip-remove" disabled={!!editingEvent} aria-label={t('calendar.share.revoke')}
									onclick={() => (resourceAttendees = resourceAttendees.filter((r) => r.email !== room.email))}>×</button>
							</li>
						{/each}
					</ul>
				</div>
			{/if}
			{#if !editingEvent && $identities.length > 0}
				<div class="form-group">
					<Select label={t('calendar.send_on_behalf')} bind:value={form.delegatedFrom} options={[
						{ value: '', label: t('calendar.send_on_behalf_default') },
						...$identities.map((ident) => ({ value: ident.email, label: `${ident.name} (${ident.email})` }))
					]} />
				</div>
			{/if}
			</fieldset>
		</form>
	{/if}

	{#snippet footer()}
		{#if savedChange}
			{#if $effectiveCaps.enabledApps.includes('meet') && Number.isSafeInteger(Number(savedChange.id)) && Number(savedChange.id) > 0}
				<Button disabled={writeBusy} onclick={() => savedChange && finishMeeting(savedChange)}>
					{t(meetingUnconfirmed ? 'calendar.meet.verify' : 'calendar.meet.retry')}
				</Button>
			{/if}
			<Button variant="secondary" disabled={writeBusy} onclick={requestClose}>{t('common.close')}</Button>
		{:else}
			<Button type="submit" form={editorId} disabled={writeBusy}>
				{actionStore.saving ? t('calendar.saving') : t(modalMode === 'edit' ? 'calendar.save' : 'calendar.create')}
			</Button>
			{#if modalMode === 'edit'}
				<Button variant="danger" disabled={writeBusy} onclick={handleDelete}>
					{actionStore.deleting ? t('calendar.deleting') : t('calendar.delete')}
				</Button>
			{/if}
			<Button variant="secondary" disabled={writeBusy} onclick={requestClose}>{t('common.cancel')}</Button>
		{/if}
	{/snippet}
</Dialog>

<Dialog open={discardOpen} title={t('common.unsaved_title')} onClose={() => (discardOpen = false)}>
	<p>{t('calendar.editor.discard')}</p>
	{#snippet footer()}
		<Button variant="secondary" onclick={() => (discardOpen = false)}>{t('calendar.editor.keep')}</Button>
		<Button variant="danger" onclick={closeModal}>{t('common.unsaved_leave')}</Button>
	{/snippet}
</Dialog>

<!-- Event detail dialog -->
<Dialog
	open={showModal && modalMode === 'detail'}
	title={editingEvent?.title || t('calendar.untitled')}
	onClose={requestClose}
	wide
>
	{@render saveFeedback()}
	<div class="detail-content">
		<div class="detail-row">
			<span class="detail-label">{t('calendar.when')}</span>
			<span>{#if editingEvent?.isAllDay}{formatDateShort(editingEvent?.start)} ({t('calendar.all_day')}){:else}{formatDateShort(editingEvent?.start)}, {formatTime(editingEvent?.start)} – {#if editingEvent?.start && editingEvent.end && localDayKey(new Date(editingEvent.start)) !== localDayKey(new Date(editingEvent.end))}{formatDateShort(editingEvent.end)}, {/if}{formatTime(editingEvent?.end)}{/if}</span>
		</div>
		{#if editingEvent?.isMeeting && editingEvent?.meetingUrl && $effectiveCaps.enabledApps.includes('meet')}
			<div class="detail-row">
				<Button variant="primary" size="sm" onclick={() => goto(editingEvent!.meetingUrl!)}>
					<Icon name="Video" size={14} />
					{t('meet.calendar.joinMeeting')}
				</Button>
			</div>
		{/if}
		{#if editingEvent?.location}
			<div class="detail-row">
				<span class="detail-label">{t('calendar.where')}</span>
				<span>{editingEvent.location}</span>
			</div>
		{/if}
		{#if editingEvent?.description}
			<div class="detail-row">
				<span class="detail-label">{t('calendar.description')}</span>
				<span class="detail-desc">{editingEvent.description}</span>
			</div>
		{/if}
		{#if editingEvent?.organizer}
			<div class="detail-row">
				<span class="detail-label">{t('calendar.organizer')}</span>
				<span>{editingEvent.organizer.name || editingEvent.organizer.email}</span>
			</div>
		{/if}
		{#if editingEvent?.attendees?.length}
			<div class="detail-row">
				<span class="detail-label">{t('calendar.participants')}</span>
				{#if isOrganizedMeeting}
					<div class="rsvp-roster" data-testid="rsvp-roster">
						<span class="rsvp-count accepted">{t('calendar.roster.accepted')}: {rsvpCounts.accepted}</span>
						<span class="rsvp-count declined">{t('calendar.roster.declined')}: {rsvpCounts.declined}</span>
						<span class="rsvp-count tentative">{t('calendar.roster.tentative')}: {rsvpCounts.tentative}</span>
						<span class="rsvp-count no-response">{t('calendar.roster.no_response')}: {rsvpCounts.noResponse}</span>
					</div>
				{/if}
				<div class="attendee-list">
					{#each sortedAttendees as a, i (`${a.email}-${i}`)}
						<div class="attendee">
							{a.name || a.email}
							<span class="attendee-meta">
								{#if attendeeRoleLabel(a.role)}<span class="attendee-role">{attendeeRoleLabel(a.role)}</span>{/if}
								<span class="rsvp-status {a.participationStatus}">{participationLabel(a.participationStatus)}</span>
							</span>
						</div>
					{/each}
				</div>
			</div>
		{/if}
		{#if editingEvent?.recurrenceRule}
			<div class="detail-row">
				<span class="detail-label">{t('calendar.repeats')}</span>
				<span>{editingEvent.recurrenceRule}</span>
			</div>
		{/if}
	</div>

	{#snippet footer()}
		{#if userIsAttendee}
			<Button variant="secondary" size="sm" disabled={actionStore.responding !== null} onclick={() => handleRsvp('accepted')}>
				{actionStore.responding === 'accepted' ? t('calendar.responding') : t('calendar.rsvp_accept')}
			</Button>
			<Button variant="secondary" size="sm" disabled={actionStore.responding !== null} onclick={() => handleRsvp('tentative')}>
				{actionStore.responding === 'tentative' ? t('calendar.responding') : t('calendar.rsvp_tentative_btn')}
			</Button>
			<Button variant="secondary" size="sm" disabled={actionStore.responding !== null} onclick={() => handleRsvp('declined')}>
				{actionStore.responding === 'declined' ? t('calendar.responding') : t('calendar.rsvp_decline')}
			</Button>
			<Button variant="secondary" size="sm" disabled={actionStore.responding !== null} onclick={openProposeModal}>
				{t('calendar.propose_new_time')}
			</Button>
		{/if}
		{#if delegateForEvent}
			<Button variant="secondary" size="sm" disabled={respondingOnBehalf}
				onclick={() => handleRespondOnBehalf('accepted', delegateForEvent!.email)}>
				{t('calendar.delegate.respond_for', { name: delegateForEvent.name || delegateForEvent.email })}
			</Button>
		{/if}
		{#if isOrganizedMeeting}
			<Button variant="secondary" size="sm" disabled={sendingUpdate} onclick={handleSendUpdate}>
				{sendingUpdate ? '…' : t('calendar.send_update')}
			</Button>
		{/if}
		{#if editingEvent && !isEventReadOnly(editingEvent)}
			<Button variant="secondary" size="sm" disabled={writeBusy} onclick={() => openEditModal(editingEvent!)}>
				{t('common.edit')}
			</Button>
			<Button variant="danger" size="sm" disabled={writeBusy} onclick={handleDelete}>
				{actionStore.deleting ? t('calendar.deleting') : t('calendar.delete')}
			</Button>
		{/if}
	{/snippet}
</Dialog>

<!-- Scheduling assistant dialog -->
<Dialog
	open={showSchedulingModal}
	title={t('calendar.scheduling.title')}
	onClose={closeSchedulingModal}
	wide
>
	<p class="schedule-zone">{t('calendar.scheduling.zone', { zone: localZone })}</p>
	{#if directoryAvailable}
		<div class="roster-picker">
			<div class="roster-search-row">
				<label class="roster-label" for={`${editorId}-directory-search`}>{t('calendar.roster.search')}</label>
				<input
					id={`${editorId}-directory-search`}
					class="roster-search"
					type="search"
					value={directoryQuery}
					placeholder={t('calendar.roster.search_placeholder')}
					autocomplete="off"
					oninput={(event) => {
						const target = event.currentTarget;
						if (target instanceof HTMLInputElement) {
							directoryQuery = target.value;
							onDirectoryQueryChanged();
						}
					}}
				/>
			</div>
			{#if directorySearching}
				<p class="roster-hint" role="status">{t('calendar.roster.searching')}</p>
			{/if}
			{#if directorySearchError}
				<div class="sched-error" role="alert">{directorySearchError}</div>
			{/if}
			{#if selectedContacts.length > 0 || requiredEntries.some((entry) => entry.contactId === null)}
				<ul class="roster-chips" aria-label={t('calendar.roster.required')}>
					{#each requiredEntries as entry, index (`${entry.address}-${index}`)}
						{#if entry.contactId === null}
							<li class="roster-chip unresolved">
								<span>{entry.address}</span>
								<span class="roster-chip-state">{t('calendar.roster.unresolved')}</span>
								<button
									type="button"
									class="roster-chip-remove"
									aria-label={t('calendar.roster.remove', { name: entry.address })}
									onclick={() => removeRequiredEntry(index)}
								>{t('calendar.roster.remove_short')}</button>
							</li>
						{/if}
					{/each}
					{#each selectedContacts as contact (contact.id)}
						<li class="roster-chip">
							<span>{displayNameForCard(contact)}</span>
							<button
								type="button"
								class="roster-chip-remove"
								aria-label={t('calendar.roster.remove', { name: displayNameForCard(contact) })}
								onclick={() => removeSelectedContact(contact.id)}
							>{t('calendar.roster.remove_short')}</button>
						</li>
					{/each}
				</ul>
			{/if}
			{#if directorySuggestions.length > 0}
				<ul class="roster-suggestions" aria-label={t('calendar.roster.suggestions')}>
					{#each directorySuggestions as card (card.id)}
						<li>
							<button type="button" class="roster-suggestion" onclick={() => selectDirectoryCard(card)}>
								<span class="roster-suggestion-name">{displayNameForCard(card)}</span>
								{#if card.email}
									<span class="roster-suggestion-email">{card.email}</span>
								{/if}
							</button>
						</li>
					{/each}
				</ul>
			{/if}
		</div>
	{/if}
	<form oninput={resetScheduleResults} onsubmit={(e) => { e.preventDefault(); handleFindFreeSlots(); }}>
		{#if !directoryAvailable}
			<div class="form-group">
				<Input label={t('calendar.scheduling.attendees')} hint={t('calendar.scheduling.scope')}
					bind:value={schedulingAttendees} placeholder={t('calendar.attendees_placeholder')} />
			</div>
		{/if}
		<div class="form-row">
			<div class="form-group">
				<Input label={t('calendar.scheduling.from')} type="datetime-local" bind:value={schedulingStartDate} />
			</div>
			<div class="form-group">
				<Input label={t('calendar.scheduling.to')} type="datetime-local" bind:value={schedulingEndDate} />
			</div>
		</div>
		<div class="form-row">
			<div class="form-group">
				<Select label={t('calendar.scheduling.duration')} value={String(schedulingDuration)} onchange={(e) => {
					schedulingDuration = parseInt((e.currentTarget as HTMLSelectElement).value);
					resetScheduleResults();
				}} options={['15', '30', '45', '60', '90'].map((n) => ({
					value: n, label: t('calendar.scheduling.minutes', { n })
				}))} />
			</div>
			<div class="form-group">
				<span class="field-sublabel">{t('calendar.scheduling.working_hours')}</span>
				<div class="time-row">
					<Input type="time" aria-label={t('calendar.scheduling.work_start')} bind:value={schedulingWorkStart} />
					<span class="time-sep">&ndash;</span>
					<Input type="time" aria-label={t('calendar.scheduling.work_end')} bind:value={schedulingWorkEnd} />
				</div>
			</div>
		</div>
	</form>

	{#snippet footer()}
		<Button type="button" variant="primary" size="md" disabled={schedulingLoading} onclick={() => handleFindFreeSlots()}>
			{schedulingLoading ? t('calendar.scheduling.searching') : t('calendar.scheduling.find')}
		</Button>
		{#if checkedDates?.next != null}
			<Button variant="secondary" disabled={schedulingLoading} onclick={() => handleFindFreeSlots(true)}>
				{t('calendar.scheduling.next')}
			</Button>
		{/if}
		<Button type="button" variant="secondary" size="md" onclick={closeSchedulingModal}>{t('common.cancel')}</Button>
	{/snippet}

	{#if checkedDates}
		{@const dates = new Intl.DateTimeFormat(dateLocale, { dateStyle: 'medium' })}
		{@const from = dates.format(checkedDates.from)}
		<p role="status" class="schedule-zone">
			{t('calendar.scheduling.checked', { dates: checkedDates.from === checkedDates.through ? from : from + ' – ' + dates.format(checkedDates.through) })}
			{#if freeSlots.length === SLOT_LIMIT || availabilityResult?.slots.length === SLOT_LIMIT}
				{t('calendar.scheduling.limit', { n: String(SLOT_LIMIT) })}
			{/if}
		</p>
	{/if}
	{#if schedulingError}
		<div class="sched-error" role="alert">
			<span>{schedulingError}</span>
			{#if directoryAvailable && !rosterUnsupported && !schedulingLoading}
				<Button type="button" variant="secondary" size="md" onclick={retrySchedulingSearch}>{t('calendar.roster.retry')}</Button>
			{/if}
		</div>
	{/if}
	{#if directoryAvailable}
		{#if availabilityExpired && availabilityCheckedAt != null}
			<p class="roster-hint" role="status">{t('calendar.roster.expired', { time: formatLastChecked(availabilityCheckedAt + ROSTER_RESULT_TTL_MS) })}</p>
		{/if}
		{#if availabilityResult}
			<AvailabilityResults
				result={availabilityResult}
				labels={rosterLabels}
				checkedAt={availabilityCheckedAt}
				zone={localZone}
				loading={schedulingLoading}
				pickingKey={pickingSlotKey}
				onPick={pickRosterSlot}
			/>
		{:else if schedulingLoading}
			<p class="roster-hint" role="status">{t('calendar.roster.checking')}</p>
		{/if}
	{:else if freeSlots.length > 0}
		<div class="slots-list">
			<h3>{t('calendar.scheduling.available', { n: String(freeSlots.length) })}</h3>
			{#each freeSlots as slot, i (`${slot.start}-${slot.end}-${i}`)}
				<button
					type="button"
					class="slot-item"
					disabled={schedulingLoading}
					onclick={() => createFromSlot(slot)}
				>
					<div class="slot-time">
						{new Date(slot.start).toLocaleDateString(dateLocale, { weekday: 'short', month: 'short', day: 'numeric' })}
						<br />
						{formatTime(slot.start)}
						&ndash;
						{formatTime(slot.end)}
					</div>
					<div class="slot-meta">
						<span class="slot-score" class:best={slot.score >= 90}>{t('calendar.scheduling.score')} {slot.score}</span>
						<span class="slot-free-block">{t('calendar.scheduling.free_block', { n: String(slot.contiguousFreeMinutes) })}</span>
						{#if slot.conflictCount > 0}
							<span class="slot-conflict">{t('calendar.scheduling.conflicts', { n: String(slot.conflictCount) })}</span>
						{/if}
					</div>
				</button>
			{/each}
		</div>
	{/if}
</Dialog>

<!-- Propose-new-time dialog (iTIP COUNTER: an invitee proposes new times to the organizer) -->
<Dialog
	open={showProposeModal}
	title={t('calendar.propose.title')}
	onClose={() => (showProposeModal = false)}
>
	<form onsubmit={(e) => { e.preventDefault(); handlePropose(); }}>
		<p class="propose-help">{t('calendar.propose.help')}</p>
		<div class="form-row">
			<div class="form-group">
				<Input label={t('calendar.propose.start')} type="datetime-local" bind:value={proposeStart} required />
			</div>
			<div class="form-group">
				<Input label={t('calendar.propose.end')} type="datetime-local" bind:value={proposeEnd} required />
			</div>
		</div>
		{#if proposeError}
			<div class="sched-error" role="alert">{proposeError}</div>
		{/if}
	</form>

	{#snippet footer()}
		<Button type="button" variant="primary" size="md" disabled={proposing} onclick={handlePropose}>
			{proposing ? '…' : t('calendar.propose.send')}
		</Button>
		<Button type="button" variant="secondary" size="md" onclick={() => (showProposeModal = false)}>{t('common.cancel')}</Button>
	{/snippet}
</Dialog>

<!-- A3: Room finder (invite a room/equipment resource) -->
<RoomFinder open={showRoomFinder} requiredCapacity={0} onPick={onRoomPicked} onClose={() => (showRoomFinder = false)} />

<!-- A3: Share calendar -->
<ShareCalendarDialog open={showShareDialog} calendarId={shareCalendarId} calendarName={shareCalendarName} onClose={() => (showShareDialog = false)} />

<!-- A3: Open shared calendar -->
<Dialog open={showOpenSharedDialog} title={t('calendar.open_shared.title')} onClose={() => (showOpenSharedDialog = false)}>
	<form onsubmit={(e) => { e.preventDefault(); handleOpenShared(); }}>
		<div class="form-group">
			<Input label={t('calendar.open_shared.email')} type="email" bind:value={openSharedEmail} placeholder="alice@example.com" />
		</div>
		{#if openSharedError}
			<div class="cal-error">{openSharedError}</div>
		{/if}
	</form>
	{#snippet footer()}
		<Button type="button" variant="primary" size="md" onclick={handleOpenShared}>{t('calendar.open_shared.open')}</Button>
		<Button type="button" variant="secondary" size="md" onclick={() => (showOpenSharedDialog = false)}>{t('common.close')}</Button>
	{/snippet}
</Dialog>

<!-- Import calendar (.ics file) -->
<Dialog open={showImportDialog} title={t('calendar.import.title')} onClose={() => (showImportDialog = false)}>
	<form onsubmit={(e) => { e.preventDefault(); runImport(); }}>
		<div class="form-group">
			<label class="field-sublabel" for="ics-import-file">{t('calendar.import.file')}</label>
			<input id="ics-import-file" type="file" accept=".ics" disabled={importing} bind:this={importFileEl} />
		</div>
		{#if writableCalendars.length > 0}
			<div class="form-group">
				<Select label={t('calendar.import.into')} disabled={importing} bind:value={importCalendarId}
					options={writableCalendars.map((c) => ({ value: c.id, label: c.name }))} />
			</div>
		{/if}
		<div class="form-group">
			<Select label={t('calendar.import.strategy')} disabled={importing} bind:value={importStrategy} options={[
				{ value: 'skip', label: t('calendar.import.skip') },
				{ value: 'rename', label: t('calendar.import.rename') },
				{ value: 'overwrite', label: t('calendar.import.overwrite') }
			]} />
		</div>
		{#if importError}
			<div class="cal-error">{importError}</div>
		{/if}
		{#if importResult}
			<div class="import-result">{importResult}</div>
		{/if}
	</form>
	{#snippet footer()}
		<Button type="button" variant="primary" size="md" disabled={importing || !importTargetReady} onclick={runImport}>
			{importing ? '…' : t('calendar.import.run')}
		</Button>
		<Button type="button" variant="secondary" size="md" onclick={() => (showImportDialog = false)}>{t('common.close')}</Button>
	{/snippet}
</Dialog>

<!-- Subscribe to a webcal/ICS URL (WAVE-5 #10) — a live external calendar,
     mirrored read-only, synced on a background tick. -->
<Dialog open={showSubscribeDialog} title={t('calendar.subscribe.title')} onClose={() => (showSubscribeDialog = false)}>
	<form onsubmit={(e) => { e.preventDefault(); runSubscribe(); }}>
		<div class="form-group">
			<Input label={t('calendar.subscribe.url_label')} type="url" placeholder="webcal://example.com/feed.ics"
				bind:value={subscribeUrl} autofocus />
		</div>
		<div class="form-group">
			<Input label={t('calendar.subscribe.name_label')} bind:value={subscribeName} placeholder={t('calendar.subscribe.name_placeholder')} />
		</div>
		{#if subscribeError}
			<div class="cal-error">{subscribeError}</div>
		{/if}
	</form>
	{#snippet footer()}
		<Button type="button" variant="primary" size="md" disabled={subscribing} onclick={runSubscribe}>
			{subscribing ? '…' : t('calendar.subscribe.run')}
		</Button>
		<Button type="button" variant="secondary" size="md" onclick={() => (showSubscribeDialog = false)}>{t('common.close')}</Button>
	{/snippet}
</Dialog>

<!-- A3: Occurrence-vs-series prompt for recurring edits AND deletes (Task 11) -->
<Dialog
	open={showScopePrompt}
	title={t(scopeIntent === 'delete' ? 'calendar.scope.deleteTitle' : 'calendar.scope.title')}
	onClose={cancelScope}
>
	<p class="scope-prompt">{t(scopeIntent === 'delete' ? 'calendar.scope.deletePrompt' : 'calendar.scope.prompt')}</p>
	{#snippet footer()}
		<Button
			type="button"
			variant={scopeIntent === 'delete' ? 'danger' : 'primary'}
			size="md"
			disabled={seriesOnly}
			onclick={() => applyScope('this')}
		>{t('calendar.scope.this')}</Button>
		<Button
			type="button"
			variant={scopeIntent === 'delete' ? 'danger' : 'secondary'}
			size="md"
			disabled={disableFollowing}
			onclick={() => applyScope('following')}
		>{t('calendar.scope.following')}</Button>
		<Button
			type="button"
			variant={scopeIntent === 'delete' ? 'danger' : 'secondary'}
			size="md"
			onclick={() => applyScope('series')}
		>{t('calendar.scope.series')}</Button>
	{/snippet}
</Dialog>

<!-- Unsubscribe external webcal/ICS subscription confirmation -->
<Dialog
	open={pendingUnsubscribe !== null}
	title={t('calendar.subscribe.unsubscribe')}
	onClose={() => { if (!unsubscribing) pendingUnsubscribe = null; }}
>
	{#snippet children()}
		<p class="scope-prompt">
			{pendingUnsubscribe ? t('calendar.subscribe.unsubscribe_confirm', { name: pendingUnsubscribe.name }) : ''}
		</p>
	{/snippet}
	{#snippet footer()}
		<Button type="button" variant="ghost" size="md" disabled={unsubscribing} onclick={() => (pendingUnsubscribe = null)}>
			{t('common.cancel')}
		</Button>
		<Button type="button" variant="danger" size="md" disabled={unsubscribing} onclick={confirmUnsubscribe}>
			{t('calendar.subscribe.unsubscribe')}
		</Button>
	{/snippet}
</Dialog>
</div>

<style>
	.calendar-shell {
		height: 100%;
		min-width: 0;
	}
	.calendar-shell :global(.pim-topbar) {
		height: auto;
		min-height: calc(var(--space-12) + var(--space-1));
		padding: var(--space-1) var(--space-3);
		flex-wrap: wrap;
	}
	.calendar-shell :global(.pim-topbar__actions),
	.calendar-shell :global(.sj-dialog__footer) {
		flex-wrap: wrap;
	}
	.calendar-shell :global(.sj-dialog__footer .sj-btn),
	.drawer-actions :global(.sj-btn) {
		white-space: normal;
		height: auto;
		min-height: var(--control-height);
		overflow-wrap: anywhere;
	}
	.calendar-app {
		container-type: inline-size;
		display: flex;
		flex-direction: column;
		min-height: 100%;
		min-width: 0;
		background: var(--surface-card);
	}
	.editor-fields {
		padding: 0;
		border: 0;
		margin: 0;
		min-inline-size: 0;
	}
	.schedule-zone {
		margin: 0 0 var(--space-3);
		color: var(--text-secondary);
	}
	.calendar-shell :global(.sj-dialog__title),
	.calendar-shell :global(.sj-drawer__title),
	.agenda-item,
	.detail-desc {
		overflow-wrap: anywhere;
	}
	.calendar-shell :global(.sj-field),
	.calendar-shell :global(.sj-input),
	.calendar-shell :global(.sj-select-wrap) {
		min-width: 0;
		max-width: 100%;
	}
	.calendar-shell :global(.sj-input::placeholder),
	.calendar-shell :global(.sj-textarea::placeholder) {
		color: var(--text-caption);
	}
	.calendar-shell :global(.sj-dialog__footer) {
		max-height: 40vh;
		overflow-y: auto;
	}

	/* — Sidebar — */
	.sidebar-title {
		font-size: var(--text-sm);
		font-weight: var(--weight-semibold);
		color: var(--text-secondary);
		padding: var(--space-3) var(--space-4) var(--space-2);
		margin: 0;
	}
	.calendar-list {
		list-style: none;
		padding: 0;
		margin: 0;
	}
	.calendar-list li {
		margin-bottom: 0;
	}
	.cal-item {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
		padding: var(--space-1) var(--space-4);
		overflow-wrap: anywhere;
	}
	.cal-dot {
		width: calc(var(--space-2) + var(--space-0-5));
		height: calc(var(--space-2) + var(--space-0-5));
		border-radius: var(--radius-full);
		flex-shrink: 0;
	}
	.cal-sub-icon {
		display: flex;
		align-items: center;
		color: var(--text-secondary);
		flex-shrink: 0;
	}
	.cal-sub-dot {
		display: inline-block;
		width: var(--space-2);
		height: var(--space-2);
		flex-shrink: 0;
	}
	.cal-sub-dot--error {
		background: var(--danger-solid);
	}
	.cal-sub-dot--partial {
		background: var(--warning-solid);
	}
	.cal-sub-synced {
		margin-left: auto;
		font-size: var(--text-xs);
		color: var(--text-caption);
		white-space: nowrap;
	}

	/* — Sidebar view options (working hours + second time zone) — */
	.view-opts {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
		padding: 0 var(--space-4) var(--space-3);
	}
	.opt-group {
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}
	.tz2-select {
		height: var(--control-height);
		padding: 0 var(--space-2);
		font-family: var(--font-sans);
		font-size: var(--text-sm);
		color: var(--text-primary);
		background: var(--surface-card);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		width: 100%;
	}

	.sync-issue {
		color: var(--text-secondary);
		font-size: var(--text-sm);
		margin: 0 var(--space-4) var(--space-2);
		overflow-wrap: anywhere;
	}
	.wide-tools, .drawer-actions, .toolbar, .nav, .view-toggle {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-1);
	}
	.drawer-actions {
		align-items: stretch;
		flex-direction: column;
		gap: var(--space-2);
	}
	.toolbar {
		justify-content: space-between;
		padding: var(--space-2) var(--space-3);
		gap: var(--space-2);
		border-bottom: 1px solid var(--border-default);
	}
	.nav-title {
		font-weight: var(--weight-semibold);
		margin-inline-start: var(--space-2);
		font-size: var(--text-md);
		color: var(--text-primary);
	}
	.compact-view, .compact-tools {
		display: none;
	}

	@container (max-width: 1050px) {
		.wide-tools { display: none; }
		.compact-tools { display: flex; }
	}

	@container (max-width: 640px) {
		.view-toggle { display: none; }
		.compact-view { display: block; }
		.toolbar { padding-inline: var(--space-2); }
	}

	@container (max-width: 460px) {
		.nav { display: contents; }
		.toolbar {
			display: grid;
			grid-template-columns: auto 1fr auto;
			gap: var(--space-1);
		}
		.nav-title { grid-area: 1 / 1 / 2 / 4; max-width: 50%; margin-inline-start: 0; overflow-wrap: anywhere; }
		.compact-view { grid-area: 1 / 1 / 2 / 4; justify-self: end; max-width: 50%; }
	}

	/* — Error / Loading — */
	.cal-error {
		color: var(--danger-fg);
		font-size: var(--text-sm);
		padding: var(--space-2) var(--space-4);
		background: var(--danger-bg);
		margin: 0;
	}
	.cal-loading {
		display: flex;
		align-items: center;
		justify-content: center;
		padding: var(--space-8);
	}

	.month-grid {
		display: grid;
		grid-template-columns: repeat(7, minmax(0, 1fr));
		grid-template-rows: max-content repeat(6, minmax(min-content, auto));
		flex: 1;
		min-width: 0;
	}
	.day-header {
		padding: var(--space-2) 0;
		text-align: center;
		font-size: var(--text-xs);
		font-weight: var(--weight-semibold);
		color: var(--text-caption);
		border-bottom: 1px solid var(--border-default);
	}
	.month-day {
		position: relative;
		min-width: 0;
		min-height: calc(var(--space-10) * 2);
		padding: var(--space-1);
		border-inline-end: 1px solid var(--border-default);
		border-bottom: 1px solid var(--border-default);
	}
	.month-day.other-month {
		background: var(--surface-sunken);
		color: var(--text-secondary);
	}
	.month-cell {
		display: flex;
		align-items: center;
		min-height: var(--control-height-sm);
		cursor: pointer;
	}
	/* Let a blank area open the day. Event and task buttons are siblings,
	   so keyboard activation can never bubble into the create action. */
	.month-cell::before {
		content: '';
		position: absolute;
		inset: 0;
	}
	.month-day:has(.month-cell:hover) {
		background: var(--surface-hover);
	}
	.day-num {
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		line-height: var(--space-6);
		min-width: var(--space-6);
		text-align: center;
		font-variant-numeric: tabular-nums;
	}
	.other-month .day-num { font-style: italic; }
	.today .day-num {
		background: var(--accent);
		color: var(--text-inverse);
		border-radius: var(--radius-full);
		font-weight: var(--weight-semibold);
	}
	.month-day.selected { background: var(--surface-selected); }
	.selected .day-num { text-decoration: underline; text-underline-offset: var(--space-0-5); }
	.event-pill, .more-events {
		display: block;
		position: relative;
		width: 100%;
		padding: var(--space-0-5) var(--space-1);
		margin-top: var(--space-0-5);
		border-radius: var(--radius-xs);
		font-size: var(--text-xs);
		border: none;
		cursor: pointer;
		text-align: start;
	}
	.event-pill, .task-pill span {
		white-space: nowrap;
		overflow: hidden;
		text-overflow: ellipsis;
	}
	.more-events {
		color: var(--accent-fg-on-subtle);
		background: var(--accent-subtle);
		overflow-wrap: anywhere;
	}
	.event-pill:hover, .more-events:hover { text-decoration: underline; }
	.task-pill {
		background: var(--surface-sunken);
		display: flex;
		align-items: center;
		gap: var(--space-1);
	}
	.month-cell:focus-visible, .calendar-app button:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	@container (max-width: 640px) {
		.month-day { padding: 0; }
		.month-cell { justify-content: center; }
		.more-events { text-align: center; }
	}

	@media (max-width: 767px), (pointer: coarse) {
		/* Include the visible checkbox label and the file picker's native button. */
		.month-cell,
		.calendar-shell :global(button),
		.calendar-shell :global(.sj-dialog__footer .sj-btn),
		.drawer-actions :global(.sj-btn),
		.calendar-shell :global(.sj-check),
		.calendar-shell :global(select),
		.calendar-shell :global(textarea),
		.calendar-shell :global(input:not([type="checkbox"])),
		.calendar-shell :global(input[type="file"]::file-selector-button) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
		.calendar-shell :global(input[type="file"]) {
			max-width: 100%;
		}
		/* Give adjacent half-hour events independent targets. Keep a separate
		   corner for resizing so the event body still moves on touch. */
		.calendar-shell .hour-slot, .time-label {
			min-height: calc(2 * var(--touch-target-min));
		}
		.calendar-shell .resize-handle {
			left: auto;
			width: var(--touch-target-min);
			height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		.month-day, .day-header, .toolbar { border-color: ButtonBorder; }
		.today .day-num { border: 2px solid CanvasText; }
		.other-month .day-num { border-inline-start: 1px dashed CanvasText; }
		.selected .day-num {
			color: HighlightText;
			background: Highlight;
			text-decoration: underline double;
		}
		.event-pill, .more-events { border: 1px solid ButtonBorder; }
		.month-cell:focus-visible, .calendar-app button:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: -2px;
		}
	}

	/* — Week / Day time grid — */
	.time-grid {
		display: flex;
		flex: 1;
		overflow: auto;
	}
	.time-gutter {
		width: calc(var(--space-12) + var(--space-0-5));
		flex-shrink: 0;
		border-right: 1px solid var(--border-default);
		padding-top: var(--space-10);
	}
	.day-grid .time-gutter { padding-top: 0; }
	.time-label {
		height: var(--space-10);
		font-size: var(--text-2xs);
		color: var(--text-caption);
		text-align: right;
		padding-right: var(--space-1);
		border-bottom: 1px solid var(--border-subtle);
	}
	.day-column {
		flex: 1;
		position: relative;
		height: calc(24 * var(--space-10));
		border-right: 1px solid var(--border-default);
		min-width: calc(var(--space-12) * 2 + var(--space-1));
	}
	.day-column.today {
		background: var(--surface-selected);
	}
	.week-grid .day-column {
		margin-top: var(--space-10);
	}
	.day-column-header {
		position: absolute;
		bottom: 100%;
		width: 100%;
		height: var(--space-10);
		display: flex;
		flex-direction: column;
		align-items: center;
		justify-content: center;
		border-bottom: 1px solid var(--border-default);
		font-size: var(--text-xs);
	}
	.day-name {
		font-size: var(--text-2xs);
		color: var(--text-caption);
	}
	.day-number {
		font-weight: var(--weight-semibold);
	}
	.day-number.highlight {
		background: var(--accent);
		color: var(--text-inverse);
		width: var(--space-6);
		height: var(--space-6);
		border-radius: var(--radius-full);
		display: flex;
		align-items: center;
		justify-content: center;
	}
	.hour-slot {
		display: block;
		width: 100%;
		height: var(--space-10);
		border: none;
		border-bottom: 1px solid var(--border-subtle);
		background: none;
		cursor: pointer;
		padding: 0;
	}
	.hour-slot.off-hours {
		/* Subtle non-working-hours tint. Declared before :hover so hover feedback still wins. */
		background: var(--surface-sunken);
	}
	.hour-slot:disabled {
		cursor: not-allowed;
		border-bottom-style: dashed;
	}
	.hour-slot:enabled:hover {
		background: var(--surface-hover);
	}
	.timed-event {
		position: absolute;
		left: var(--space-0-5);
		right: var(--space-0-5);
		padding: var(--space-0-5) calc(var(--space-1) + var(--space-0-5));
		border-radius: var(--radius-xs);
		font-size: var(--text-2xs);
		overflow: hidden;
		border: none;
		cursor: pointer;
		text-align: left;
	}
	.timed-event:hover {
		opacity: 0.85;
	}
	.timed-event.draggable {
		cursor: grab;
		touch-action: none;   /* pointer drag owns the gesture, not scroll, on touch */
	}
	.timed-event.dragging {
		cursor: grabbing;
		opacity: 0.85;
	}
	.resize-handle {
		position: absolute;
		bottom: 0;
		left: 0;
		right: 0;
		height: calc(var(--space-1) + var(--space-0-5));
		cursor: ns-resize;
		touch-action: none;
	}
	.allday-event {
		position: absolute;
		left: var(--space-0-5);
		right: var(--space-0-5);
		top: calc(var(--space-10) + var(--space-0-5));
		padding: var(--space-0-5) calc(var(--space-1) + var(--space-0-5));
		border-radius: var(--radius-xs);
		font-size: var(--text-2xs);
		border: none;
		cursor: pointer;
		text-align: left;
	}
	.allday-event:hover {
		opacity: 0.85;
	}
	.ev-time {
		font-size: var(--text-2xs);
		opacity: 0.9;
	}
	.ev-title {
		font-weight: var(--weight-semibold);
	}
	.ev-loc {
		font-size: var(--text-2xs);
		opacity: 0.8;
	}

	/* — Agenda — */
	.agenda-view {
		flex: 1;
		overflow: auto;
		padding: var(--space-4);
	}
	.agenda-item {
		display: flex;
		gap: var(--space-3);
		padding: var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		margin-bottom: var(--space-2);
		background: var(--surface-card);
		cursor: pointer;
		width: 100%;
		text-align: left;
	}
	.agenda-item:hover {
		background: var(--surface-hover);
	}
	.color-bar {
		width: var(--space-1);
		border-radius: var(--radius-xs);
		flex-shrink: 0;
	}
	.agenda-info {
		flex: 1;
	}
	.agenda-title {
		font-weight: var(--weight-medium);
		font-size: var(--text-md);
	}
	.agenda-time {
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.agenda-loc {
		font-size: var(--text-xs);
		color: var(--text-caption);
	}

	/* — Dialog form inputs — */
	.detail-row {
		margin-bottom: var(--space-2);
		font-size: var(--text-sm);
	}
	.detail-label {
		font-weight: var(--weight-medium);
		color: var(--text-primary);
		margin-right: var(--space-2);
	}
	.detail-desc {
		white-space: pre-wrap;
	}
	.rsvp-roster {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
		margin-top: var(--space-1);
	}
	.rsvp-count {
		font-size: var(--text-xs);
		padding: var(--space-0-5) calc(var(--space-1) + var(--space-0-5));
		border-radius: var(--radius-sm);
		background: var(--surface-sunken);
		color: var(--text-caption);
	}
	.rsvp-count.accepted { background: var(--success-bg); color: var(--success-fg); }
	.rsvp-count.tentative { background: var(--warning-bg); color: var(--warning-fg); }
	.rsvp-count.declined { background: var(--danger-bg); color: var(--danger-fg); }
	.attendee-list {
		margin-top: var(--space-1);
	}
	.attendee {
		display: flex;
		flex-wrap: wrap;
		justify-content: space-between;
		padding: var(--space-1) 0;
		border-bottom: 1px solid var(--border-subtle);
	}
	.attendee-meta {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}
	.attendee-role {
		font-size: var(--text-xs);
		color: var(--text-caption);
		text-transform: capitalize;
	}
	.rsvp-status {
		font-size: var(--text-xs);
		padding: var(--space-0-5) calc(var(--space-1) + var(--space-0-5));
		border-radius: var(--radius-sm);
		text-transform: capitalize;
	}
	.rsvp-status.accepted { background: var(--success-bg); color: var(--success-fg); }
	.rsvp-status.tentative { background: var(--warning-bg); color: var(--warning-fg); }
	.rsvp-status.declined { background: var(--danger-bg); color: var(--danger-fg); }

	.form-group {
		margin-bottom: var(--space-3);
	}
	.field-sublabel {
		display: block;
		font-size: var(--text-sm);
		font-weight: var(--weight-medium);
		color: var(--text-primary);
		margin-bottom: var(--space-1);
	}
	.event-color-controls {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}
	.event-color-input {
		width: var(--space-10);
		height: var(--control-height);
		padding: 0;
		border: 1px solid var(--border-default);
		border-radius: var(--radius-xs);
		background: none;
		cursor: pointer;
	}
	.form-row {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	.form-row .form-group {
		min-width: 0;
		flex: 1 1 13rem;
	}

	/* — A3: badges, editor actions, resource chips, scope prompt — */
	.cal-badge {
		margin-left: auto;
		font-size: var(--text-xs);
		color: var(--text-secondary);
		background: var(--surface-sunken, var(--surface-card));
		border: 1px solid var(--border-subtle);
		border-radius: var(--radius-sm);
		padding: 0 var(--space-1);
	}
	.editor-actions {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	.resource-chips {
		list-style: none;
		margin: 0;
		padding: 0;
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-1);
	}
	.resource-chip {
		display: inline-flex;
		align-items: center;
		gap: var(--space-1);
		padding: var(--space-0-5) var(--space-2);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-pill, var(--radius-sm));
		font-size: var(--text-sm);
		color: var(--text-primary);
	}
	.chip-remove {
		border: none;
		background: none;
		cursor: pointer;
		color: var(--text-secondary);
		font-size: var(--text-md);
		line-height: 1;
	}
	.scope-prompt {
		margin: 0;
		color: var(--text-primary);
	}
	.import-result {
		color: var(--success-fg);
		font-size: var(--text-sm);
		margin-top: var(--space-2);
	}

	/* — Scheduling assistant — */
	.time-row {
		display: flex;
		align-items: center;
		gap: var(--space-1);
		min-width: 0;
	}
	.time-row :global(.sj-field) {
		flex: 1;
		min-width: 0;
	}
	.time-sep {
		color: var(--text-tertiary);
		font-size: var(--text-sm);
	}
	.sched-error {
		color: var(--danger-fg);
		font-size: var(--text-sm);
		margin: var(--space-2) 0;
		padding: var(--space-2);
		background: var(--danger-bg);
		border-radius: var(--radius-sm);
	}
	.propose-help {
		color: var(--text-caption);
		font-size: var(--text-sm);
		margin: 0 0 var(--space-3);
	}
	.slots-list {
		margin-top: var(--space-3);
		border-top: 1px solid var(--border-default);
		padding-top: var(--space-3);
		max-height: min(50vh, var(--drawer-width-compact));
		overflow-y: auto;
	}
	.slots-list h3 {
		font-size: var(--text-xs);
		color: var(--text-caption);
		margin: 0 0 var(--space-2) 0;
		font-weight: var(--weight-medium);
	}
	.slot-item {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-3);
		width: 100%;
		padding: var(--space-2) var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		cursor: pointer;
		margin-bottom: calc(var(--space-1) + var(--space-0-5));
		text-align: left;
		font-size: var(--text-xs);
		transition: border-color var(--duration-fast);
	}
	.slot-item:hover {
		border-color: var(--success-solid);
		background: var(--success-bg);
	}
	.slot-time {
		font-weight: var(--weight-medium);
		line-height: var(--leading-snug);
		min-width: 0;
	}
	.slot-meta {
		display: flex;
		flex-direction: column;
		align-items: flex-end;
		gap: var(--space-0-5);
		flex-shrink: 0;
	}
	.slot-score {
		font-size: var(--text-xs);
		color: var(--text-caption);
	}
	.slot-score.best {
		color: var(--success-fg);
		font-weight: var(--weight-semibold);
	}
	.slot-free-block {
		font-size: var(--text-2xs);
		color: var(--text-caption);
	}
	.slot-conflict {
		font-size: var(--text-2xs);
		color: var(--warning-fg);
		background: var(--warning-bg);
		border-radius: var(--radius-xs);
		padding: 0 var(--space-1);
	}
	/* — Directory roster picker — */
	.roster-picker {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
		margin-bottom: var(--space-3);
		min-width: 0;
	}
	.roster-search-row {
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
		min-width: 0;
	}
	.roster-label {
		font-size: var(--text-xs);
		color: var(--text-caption);
		font-weight: var(--weight-medium);
	}
	.roster-search {
		width: 100%;
		min-width: 0;
		min-height: var(--touch-target-min);
		padding: var(--space-2) var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		font-size: var(--text-sm);
	}
	.roster-search:hover {
		border-color: var(--border-strong);
		background: var(--surface-hover);
	}
	.roster-search:active {
		background: var(--surface-selected);
	}
	.roster-hint {
		color: var(--text-caption);
		font-size: var(--text-xs);
		margin: 0;
		overflow-wrap: anywhere;
	}
	.roster-chips {
		list-style: none;
		margin: 0;
		padding: 0;
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	.roster-chip {
		display: inline-flex;
		overflow-wrap: anywhere;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-1) var(--space-2);
		max-width: 100%;
		padding: var(--space-1) var(--space-2);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		font-size: var(--text-xs);
	}
	.roster-chip.unresolved {
		border-color: var(--warning-fg);
		background: var(--warning-bg);
		color: var(--warning-fg);
	}
	.roster-chip-state {
		color: var(--warning-fg);
	}
	.roster-chip-remove {
		min-width: var(--touch-target-min);
		min-height: var(--touch-target-min);
		padding: var(--space-1) var(--space-2);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		background: var(--surface-card);
		color: var(--text-primary);
		cursor: pointer;
		font-size: var(--text-xs);
	}
	.roster-chip-remove:hover {
		background: var(--surface-hover);
	}
	.roster-chip-remove:active {
		background: var(--surface-selected);
	}
	.roster-suggestions {
		list-style: none;
		margin: 0;
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
		max-height: min(40vh, var(--drawer-width-compact));
		overflow-y: auto;
	}
	.roster-suggestion {
		display: flex;
		flex-direction: column;
		align-items: flex-start;
		gap: var(--space-0-5);
		width: 100%;
		min-height: var(--touch-target-min);
		padding: var(--space-2) var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-md);
		background: var(--surface-card);
		color: var(--text-primary);
		cursor: pointer;
		text-align: left;
		overflow-wrap: anywhere;
	}
	.roster-suggestion:hover {
		border-color: var(--success-solid);
		background: var(--success-bg);
	}
	.roster-suggestion:active {
		background: var(--surface-selected);
	}
	.roster-search:focus-visible,
	.roster-chip-remove:focus-visible,
	.roster-suggestion:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}
	.roster-suggestion-name {
		font-weight: var(--weight-medium);
		font-size: var(--text-sm);
	}
	.roster-suggestion-email {
		font-size: var(--text-xs);
		color: var(--text-caption);
		overflow-wrap: anywhere;
	}

	@media (pointer: coarse) {
		.roster-search,
		.roster-chip-remove,
		.roster-suggestion {
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		.roster-search:focus-visible,
		.roster-chip-remove:focus-visible,
		.roster-suggestion:focus-visible {
			outline: 2px solid Highlight;
			outline-offset: 2px;
		}
	}
</style>
