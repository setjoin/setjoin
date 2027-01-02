<svelte:options runes={true} />

<script module lang="ts">
	export type FormulaAuditWarning = 'circular' | 'unresolved' | 'volatile';

	export type OfficeReviewAction =
		| { type: 'accept' | 'reject'; revisionId: number }
		/** Navigation carries the destination revision in document order. */
		| { type: 'previous' | 'next'; revisionId: number }
		| { type: 'comments' | 'audit' };

	type Command = OfficeReviewAction['type'];
	const shortcuts = { previous: 'P', next: 'N', accept: 'A', reject: 'R', comments: 'C', audit: 'W' };
	const wordCommands = ['previous', 'next', 'accept', 'reject', 'comments'] as const;
	const sheetCommands = ['audit', 'comments'] as const;
	const warningKinds = ['circular', 'unresolved', 'volatile'] as const;

	const copy = {
		en: {
			word: 'Word review', sheet: 'Excel review', previous: 'Previous change', next: 'Next change',
			accept: 'Accept change', reject: 'Reject change', comments: 'Comments', audit: 'Formula audit',
			changes: 'Tracked changes', empty: 'No tracked changes', select: 'Select a change',
			warnings: 'Formula warnings', clean: 'No formula warnings', unknown: 'No audit results',
			circular: 'Circular references', unresolved: 'Unresolved dependencies', volatile: 'Volatile functions',
			busy: 'Review in progress…', disabled: 'Review unavailable', readOnly: 'Read-only',
			accepted: 'Change accepted.', rejected: 'Change rejected.',
			error: 'Could not load the review. Refresh the document.',
			failed: 'Could not complete the action. Check the document and try again.'
		},
		zh: {
			word: 'Word 审阅', sheet: 'Excel 审阅', previous: '上一处修订', next: '下一处修订',
			accept: '接受修订', reject: '拒绝修订', comments: '批注', audit: '公式审核',
			changes: '修订', empty: '没有修订', select: '请选择一处修订',
			warnings: '公式警告', clean: '没有公式警告', unknown: '暂无审核结果',
			circular: '循环引用', unresolved: '未解析的依赖项', volatile: '易失性函数',
			busy: '正在审阅…', disabled: '审阅不可用', readOnly: '只读',
			accepted: '已接受修订。', rejected: '已拒绝修订。',
			error: '无法加载审阅内容。请刷新文档。',
			failed: '无法完成操作。请检查文档后重试。'
		},
		de: {
			word: 'Word-Überprüfung', sheet: 'Excel-Überprüfung', previous: 'Vorherige Änderung', next: 'Nächste Änderung',
			accept: 'Änderung annehmen', reject: 'Änderung ablehnen', comments: 'Kommentare', audit: 'Formelüberwachung',
			changes: 'Nachverfolgte Änderungen', empty: 'Keine Änderungen', select: 'Änderung auswählen',
			warnings: 'Formelwarnungen', clean: 'Keine Formelwarnungen', unknown: 'Keine Prüfergebnisse',
			circular: 'Zirkelbezüge', unresolved: 'Ungeklärte Abhängigkeiten', volatile: 'Volatile Funktionen',
			busy: 'Überprüfung läuft…', disabled: 'Überprüfung nicht verfügbar', readOnly: 'Schreibgeschützt',
			accepted: 'Änderung angenommen.', rejected: 'Änderung abgelehnt.',
			error: 'Überprüfung konnte nicht geladen werden. Laden Sie das Dokument neu.',
			failed: 'Aktion fehlgeschlagen. Prüfen Sie das Dokument und versuchen Sie es erneut.'
		}
	};
</script>

<script lang="ts">
	import { tick } from 'svelte';
	import { locale } from '$lib/i18n';
	import { Badge, Button, Spinner, nextToolbarIndex } from '$lib/components/ui';
	import { uniqueRevisionIds } from './uniqueBindings';

	interface Props {
		family: 'word' | 'sheet';
		/** The editor owns document order, selection and refreshed review data. */
		revisionIds?: readonly number[];
		currentRevisionId?: number | null;
		commentCount: number;
		/** One entry per finding. An omitted audit has not reported a result. */
		auditWarnings?: readonly FormulaAuditWarning[];
		readOnly?: boolean;
		disabled?: boolean;
		busy?: boolean;
		error?: boolean;
		onReview?: (action: OfficeReviewAction) => void | Promise<void>;
	}

	let {
		family, revisionIds = [], currentRevisionId = null, commentCount, auditWarnings,
		readOnly = false, disabled = false, busy = false, error = false, onReview
	}: Props = $props();

	const uid = $props.id();
	const labels = $derived(copy[$locale]);
	const revisions = $derived(uniqueRevisionIds(revisionIds));
	const position = $derived(currentRevisionId !== null && revisions.has(currentRevisionId)
		? revisionIds.indexOf(currentRevisionId) : -1);
	const comments = $derived(Number.isSafeInteger(commentCount) && commentCount >= 0 ? commentCount : 0);
	const findings = $derived.by(() => {
		const counts = { circular: 0, unresolved: 0, volatile: 0 };
		for (const kind of auditWarnings ?? []) counts[kind]++;
		return warningKinds.filter(kind => counts[kind]).map(kind => `${labels[kind]} ${counts[kind]}`).join(' · ');
	});

	let toolbar = $state<HTMLDivElement>();
	let focused = $state<Command | null>(null);
	type Operation = {
		family: Props['family'];
		readOnly: boolean;
		result: 'pending' | 'accepted' | 'rejected' | 'failed';
	};
	let operation = $state.raw<Operation | null>(null);
	const feedback = $derived(operation?.result);
	const working = $derived(busy || feedback === 'pending');
	const supported = $derived(family === 'word' || family === 'sheet');
	const unavailable = $derived(!supported || disabled || !onReview);
	const blocked = $derived(working || unavailable || error);
	const failure = $derived(error ? labels.error : feedback === 'failed' ? labels.failed : '');

	// Retire pending requests and their feedback when the review fails or access changes.
	$effect.pre(() => {
		if (operation && (error || unavailable || operation.family !== family || operation.readOnly !== readOnly)) {
			operation = null;
		}
	});

	function actionFor(type: Command): OfficeReviewAction | null {
		if (blocked) return null;
		if (type === 'comments') return { type };
		if (type === 'audit') return auditWarnings ? { type } : null;
		if (readOnly && (type === 'accept' || type === 'reject')) return null;
		const target = position + (type === 'previous' ? -1 : type === 'next' ? 1 : 0);
		const revisionId = revisionIds[target];
		return revisions.has(revisionId) ? { type, revisionId } : null;
	}

	const commands = $derived((family === 'word' ? wordCommands : sheetCommands).map(type => ({
		type, disabled: !actionFor(type), shortcut: `Alt+${shortcuts[type]}`
	})));
	const tabStop = $derived.by(() => {
		const index = commands.findIndex(item => !item.disabled && item.type === focused);
		return index < 0 ? nextToolbarIndex(-1, 'Home', commands) : index;
	});

	async function run(type: Command) {
		const action = actionFor(type);
		if (!action || !onReview) return;
		const hadFocus = toolbar?.contains(document.activeElement);
		const request: Operation = { family, readOnly, result: 'pending' };
		operation = request;
		let result: Operation['result'] | null = null;
		try {
			await onReview(action);
			if (type === 'accept') result = 'accepted';
			if (type === 'reject') result = 'rejected';
		} catch {
			result = 'failed';
		}
		if (operation !== request) return;
		operation = result ? { ...request, result } : null;
		await tick();
		if (hadFocus && toolbar?.isConnected && (document.activeElement === document.body ||
			toolbar.querySelector('button:disabled:focus'))) {
			toolbar.querySelector<HTMLButtonElement>('button[tabindex="0"]')?.focus();
		}
	}

	function keydown(event: KeyboardEvent, index: number) {
		if (event.defaultPrevented || event.isComposing || event.ctrlKey || event.metaKey || event.shiftKey) return;
		if (event.altKey) {
			// macOS Option can produce a symbol or a dead key instead of the letter.
			const letter = /^[a-z]$/i.test(event.key) ? event.key.toUpperCase() : /^Key([A-Z])$/.exec(event.code)?.[1];
			const match = commands.find(item => !item.disabled && shortcuts[item.type] === letter);
			if (!match) return;
			event.preventDefault();
			event.stopPropagation();
			if (!event.repeat) void run(match.type);
		} else if (['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) {
			event.preventDefault();
			event.stopPropagation();
			const next = nextToolbarIndex(index, event.key, commands);
			toolbar?.querySelectorAll('button')[next]?.focus();
		}
	}
</script>

{#if !supported}
	<p role="alert">{labels.disabled}</p>
{:else}
<div class="review">
	<div
		bind:this={toolbar}
		role="toolbar"
		aria-label={labels[family]}
		aria-busy={working}
		aria-disabled={blocked}
		aria-describedby={failure ? `${uid}-error` : `${uid}-status`}
	>
		{#each commands as item, index (item.type)}
			{@const type = item.type}
			<Button
				variant={type === 'accept' || type === 'reject' ? 'secondary' : 'ghost'}
				disabled={item.disabled}
				tabindex={index === tabStop ? 0 : -1}
				aria-label={type === 'comments' ? `${labels.comments} ${comments}` : labels[type]}
				aria-keyshortcuts={item.disabled ? undefined : item.shortcut}
				onfocus={() => focused = type}
				onkeydown={event => keydown(event, index)}
				onclick={() => void run(type)}
			>
				{labels[type]}
				{#if type === 'comments'}<Badge count={comments} />{/if}
				<kbd aria-hidden="true" class:inactive={item.disabled}>{item.shortcut}</kbd>
			</Button>
		{/each}
	</div>
	<div id="{uid}-status" role="status" aria-live="polite" aria-atomic="true">
		{#if working}
			<span aria-hidden="true"><Spinner size={16} label={labels.busy} /></span>
			{labels.busy}
		{:else if !error}
			{#if unavailable}{labels.disabled}
			{:else if readOnly}{labels.readOnly}
			{:else if feedback === 'accepted' || feedback === 'rejected'}{labels[feedback]}{/if}
			{#if family === 'word'}
				<span>
					{#if !revisionIds.length}{labels.empty}
					{:else if position < 0}{labels.select} · {labels.changes} {revisionIds.length}
					{:else}{labels.changes} {position + 1} / {revisionIds.length}{/if}
				</span>
			{:else if auditWarnings?.length}
				<span class="warnings">{labels.warnings} {auditWarnings.length} · {findings}</span>
			{:else}
				<span>{auditWarnings ? labels.clean : labels.unknown}</span>
			{/if}
		{/if}
	</div>
	{#if failure}<p id="{uid}-error" role="alert">{failure}</p>{/if}
</div>
{/if}

<style>
	.review, [role="toolbar"], [role="status"] {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
	}
	.review {
		padding: var(--space-2) var(--space-3);
		border-bottom: 1px solid var(--border-default);
		background: var(--surface-card);
		color: var(--text-secondary);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
	}
	[role="toolbar"] :global(button) {
		height: auto;
		min-height: var(--control-height);
		max-width: 100%;
		flex-wrap: wrap;
		white-space: normal;
	}
	kbd { font: inherit; color: var(--text-secondary); }
	.inactive { visibility: hidden; }
	[role="status"] { margin-inline-start: auto; }
	.warnings::before {
		content: "";
		display: inline-block;
		width: var(--badge-dot-size);
		height: var(--badge-dot-size);
		margin-inline-end: var(--space-2);
		border-radius: var(--radius-full);
		background: var(--warning-solid);
	}
	[role="alert"] { margin: 0; color: var(--danger-fg); }

	@media (pointer: coarse), (max-width: 767px) {
		[role="toolbar"] :global(button) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		.review { border-color: ButtonBorder; }
		.warnings::before { background: CanvasText; forced-color-adjust: none; }
	}
</style>
