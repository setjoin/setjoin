<svelte:options runes={true} />

<script module lang="ts">
	import { SvelteSet } from 'svelte/reactivity';
	import { parseCellReference } from '$lib/office/xlsxGridStore.svelte';

	const kinds = ['Whole', 'Decimal', 'List', 'Date', 'Time', 'TextLength', 'Custom'] as const;
	const operators = [
		'Between', 'NotBetween', 'Equal', 'NotEqual',
		'GreaterThan', 'LessThan', 'GreaterThanOrEqual', 'LessThanOrEqual'
	] as const;
	const styles = ['Stop', 'Warning', 'Information'] as const;
	const maxRules = 2048;
	const limits = { range: 25, bound: 64, list: 255, formula: 8193, message: 225 };

	/** One worksheet rectangle. List and Custom omit the operator. Only ranges use formula2. */
	export interface XlsxDataValidationRule {
		key: string;
		range: string;
		kind: (typeof kinds)[number];
		operator?: (typeof operators)[number];
		/** Literal bound, comma-separated list, =range list source or =formula. */
		formula1: string;
		formula2?: string;
		errorStyle: (typeof styles)[number];
		allowBlank: boolean;
		errorMessage?: string;
	}

	/** The workbook engine supplies actual cell violations, including permitted writes. */
	export interface XlsxValidationDiagnostic {
		address: string;
		errorStyle: XlsxDataValidationRule['errorStyle'];
		message: string;
	}

	const copy = {
		title: ['Data validation', '数据验证', 'Datenüberprüfung'],
		empty: ['No validation rules yet.', '暂无验证规则。', 'Noch keine Prüfregeln.'],
		unavailable: ['Validation rules are unavailable.', '验证规则不可用。', 'Prüfregeln sind nicht verfügbar.'],
		duplicate: ['Duplicate rule keys. Reload the worksheet.', '规则标识重复，请重新加载工作表。', 'Doppelte Regelschlüssel. Laden Sie das Blatt erneut.'],
		invalid: ['Check the source rules before editing.', '请先检查源规则。', 'Prüfen Sie zuerst die Quellregeln.'],
		limit: ['A worksheet supports up to 2,048 rules.', '每张工作表最多支持 2,048 条规则。', 'Pro Blatt sind bis zu 2.048 Regeln möglich.'],
		readOnly: ['Read only', '只读', 'Schreibgeschützt'],
		add: ['Add rule', '添加规则', 'Regel hinzufügen'],
		edit: ['Edit rule', '编辑规则', 'Regel bearbeiten'],
		remove: ['Delete rule', '删除规则', 'Regel löschen'],
		confirm: ['Delete the rule for', '确认删除此区域的规则', 'Regel löschen für'],
		save: ['Save', '保存', 'Speichern'],
		cancel: ['Cancel', '取消', 'Abbrechen'],
		pending: ['Saving…', '正在保存…', 'Wird gespeichert…'],
		failure: ['Could not save the change. Try again.', '无法保存更改，请重试。', 'Speichern fehlgeschlagen. Versuchen Sie es erneut.'],
		range: ['Applies to', '应用区域', 'Gilt für'],
		badRange: ['Enter a cell or range such as A2:A20.', '请输入单元格或区域，如 A2:A20。', 'Geben Sie eine Zelle oder einen Bereich wie A2:A20 ein.'],
		kind: ['Rule type', '规则类型', 'Regeltyp'],
		Whole: ['Whole number', '整数', 'Ganze Zahl'],
		Decimal: ['Decimal', '小数', 'Dezimalzahl'],
		List: ['List', '列表', 'Liste'],
		Date: ['Date', '日期', 'Datum'],
		Time: ['Time', '时间', 'Uhrzeit'],
		TextLength: ['Text length', '文本长度', 'Textlänge'],
		Custom: ['Custom', '自定义', 'Benutzerdefiniert'],
		operator: ['Operator', '运算符', 'Operator'],
		Between: ['Between', '介于', 'Zwischen'],
		NotBetween: ['Not between', '不介于', 'Nicht zwischen'],
		Equal: ['Equal to', '等于', 'Gleich'],
		NotEqual: ['Not equal to', '不等于', 'Ungleich'],
		GreaterThan: ['Greater than', '大于', 'Größer als'],
		LessThan: ['Less than', '小于', 'Kleiner als'],
		GreaterThanOrEqual: ['Greater than or equal to', '大于或等于', 'Größer oder gleich'],
		LessThanOrEqual: ['Less than or equal to', '小于或等于', 'Kleiner oder gleich'],
		min: ['Minimum', '最小值', 'Minimum'],
		max: ['Maximum', '最大值', 'Maximum'],
		value: ['Value', '值', 'Wert'],
		source: ['List source', '列表来源', 'Listenquelle'],
		formula: ['Formula', '公式', 'Formel'],
		whole: ['Enter a whole number.', '请输入整数。', 'Geben Sie eine ganze Zahl ein.'],
		decimal: ['Enter a finite number such as 1.5.', '请输入有限数值，如 1.5。', 'Geben Sie eine endliche Zahl wie 1.5 ein.'],
		length: ['Enter a whole number from 0 to 32767.', '请输入 0 到 32767 之间的整数。', 'Geben Sie eine ganze Zahl von 0 bis 32767 ein.'],
		date: ['Use a valid date from 1900 onward (YYYY-MM-DD).', '请输入 1900 年起的有效日期 (YYYY-MM-DD)。', 'Geben Sie ein gültiges Datum ab 1900 ein (JJJJ-MM-TT).'],
		time: ['Use 24-hour time (HH:MM or HH:MM:SS).', '请使用 24 小时制 (HH:MM 或 HH:MM:SS)。', 'Verwenden Sie das 24-Stunden-Format (HH:MM oder HH:MM:SS).'],
		order: ['Maximum must be at least the minimum.', '最大值不能小于最小值。', 'Das Maximum muss mindestens dem Minimum entsprechen.'],
		list: ['Separate nonempty items with commas (up to 255 characters) or use a row or column such as =B2:B8.', '用逗号分隔非空项（最多 255 个字符），或引用一行或一列，如 =B2:B8。', 'Trennen Sie nicht leere Einträge durch Kommas (max. 255 Zeichen) oder verwenden Sie eine Zeile oder Spalte wie =B2:B8.'],
		custom: ['Enter a condition such as =A2>0. The workbook evaluates it.', '请输入条件，如 =A2>0。工作簿会计算此公式。', 'Geben Sie eine Bedingung wie =A2>0 ein. Die Arbeitsmappe wertet sie aus.'],
		style: ['Error style', '错误样式', 'Fehlertyp'],
		Stop: ['Stop', '停止', 'Stopp'],
		Warning: ['Warning', '警告', 'Warnung'],
		Information: ['Information', '信息', 'Information'],
		blocked: ['Invalid entries are blocked.', '拒绝无效输入。', 'Ungültige Eingaben werden blockiert.'],
		allowed: ['Invalid entries are reported but allowed.', '提示错误并允许无效输入。', 'Ungültige Eingaben werden gemeldet und zugelassen.'],
		blanks: ['Allow blank cells', '允许空白单元格', 'Leere Zellen zulassen'],
		optional: ['Blanks allowed', '允许空白', 'Leere Zellen erlaubt'],
		required: ['Blanks rejected', '不允许空白', 'Leere Zellen gesperrt'],
		message: ['Error message', '错误消息', 'Fehlermeldung'],
		longMessage: ['Use up to 225 characters.', '最多输入 225 个字符。', 'Verwenden Sie höchstens 225 Zeichen.'],
		diagnostics: ['Cell diagnostics', '单元格诊断', 'Zelldiagnose'],
		noData: ['Cell diagnostics are unavailable.', '单元格诊断不可用。', 'Zelldiagnose nicht verfügbar.'],
		clear: ['No violations reported.', '未报告违规项。', 'Keine Verstöße gemeldet.']
	} as const;

	type Rule = XlsxDataValidationRule;
	type Message = keyof typeof copy;
	type Issue = { field: 'range' | 'formula1' | 'formula2' | 'errorMessage'; message: Message };

	function textWithin(value: unknown, limit: number): value is string {
		return typeof value === 'string' && value.length <= limit && !/\p{Cc}/u.test(value);
	}

	function rectangle(value: string, linear = false) {
		if (!textWithin(value, limits.range)) return false;
		const parts = value.split(':');
		if (parts.length > 2 || !parts.every(part => /^\$?[A-Za-z]{1,3}\$?\d+$/.test(part))) return false;
		const [start, end = start] = parts.map(part => parseCellReference(part.replaceAll('$', '').toUpperCase()));
		return !!start && !!end && start.row <= end.row && start.column <= end.column
			&& (!linear || start.row === end.row || start.column === end.column);
	}

	function paired(operator: Rule['operator']) {
		return operator === 'Between' || operator === 'NotBetween';
	}

	function comparison(kind: Rule['kind']) {
		return kind !== 'List' && kind !== 'Custom';
	}

	const guidance = {
		Whole: 'whole', Decimal: 'decimal', TextLength: 'length', Date: 'date',
		Time: 'time', List: 'list', Custom: 'custom'
	} as const;

	function bound(kind: Rule['kind'], value: string): number | null {
		if (!textWithin(value, limits.bound)) return null;
		if (kind === 'Date') {
			if (!/^\d{4}-\d{2}-\d{2}$/.test(value) || value < '1900-01-01') return null;
			const [year, month, day] = value.split('-').map(Number);
			const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
			const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
			return day > 0 && day <= days[month - 1] ? year * 10000 + month * 100 + day : null;
		}
		if (kind === 'Time') {
			if (!/^(?:[01]\d|2[0-3]):[0-5]\d(?::[0-5]\d)?$/.test(value)) return null;
			const [hours, minutes, seconds = 0] = value.split(':').map(Number);
			return hours * 3600 + minutes * 60 + seconds;
		}
		const number = Number(value);
		if (kind === 'Decimal') {
			return /^[+-]?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?$/i.test(value) && Number.isFinite(number) ? number : null;
		}
		if (!/^[+-]?\d+$/.test(value) || !Number.isSafeInteger(number)) return null;
		return kind === 'TextLength' && (number < 0 || number > 32767) ? null : number;
	}

	// Check expression shape only. Never execute a formula in the panel.
	function condition(value: string) {
		if (!textWithin(value, limits.formula) || !value.startsWith('=')) return false;
		const expression = value.slice(1).trim().replace(/'(?:[^']|'')*'|"(?:[^"]|"")*"/g,
			token => token.startsWith('"') ? 'x' : token);
		if (/[[\]]|#REF!/i.test(expression)) return false;
		const body = expression.replace(/'(?:[^']|'')*'(?=!)/g, 'x');
		if (!body || /["']|==|^[*/^&=<>:,!]|[+\-*/^&=<>:,!]\s*(?:\)|$)/.test(body)) return false;
		let depth = 0;
		for (const token of body) {
			if (token === '(') depth++;
			if (token === ')' && --depth < 0) return false;
		}
		return depth === 0;
	}

	function validate(rule: Rule): Issue | undefined {
		const { kind, formula1, formula2, operator } = rule;
		if (!rectangle(rule.range)) return { field: 'range', message: 'badRange' };
		if (!kinds.includes(kind) || !styles.includes(rule.errorStyle) || typeof rule.allowBlank !== 'boolean'
			|| (comparison(kind) ? !operator || !operators.includes(operator) : operator !== undefined)
			|| (!paired(operator) && formula2 !== undefined)) {
			return { field: 'formula1', message: 'invalid' };
		}
		if (kind === 'List') {
			if (!textWithin(formula1, limits.list) || (formula1.startsWith('=')
				? !rectangle(formula1.slice(1), true) : formula1.split(',').some(item => !item.trim()))) {
				return { field: 'formula1', message: 'list' };
			}
		} else if (kind === 'Custom') {
			if (!condition(formula1)) return { field: 'formula1', message: 'custom' };
		} else {
			const first = bound(kind, formula1);
			if (first === null) return { field: 'formula1', message: guidance[kind] };
			if (paired(operator)) {
				const second = bound(kind, formula2 ?? '');
				if (second === null) return { field: 'formula2', message: guidance[kind] };
				if (second < first) return { field: 'formula2', message: 'order' };
			}
		}
		if (rule.errorMessage !== undefined && !textWithin(rule.errorMessage, limits.message)) {
			return { field: 'errorMessage', message: 'longMessage' };
		}
	}

	function inspect(rules: readonly Rule[] | null): Message | undefined {
		if (!Array.isArray(rules)) return 'unavailable';
		if (rules.length > maxRules) return 'limit';
		const keys = new SvelteSet<string>();
		for (const rule of rules) {
			if (!rule || !textWithin(rule.key, 128) || !rule.key.trim() || rule.key !== rule.key.trim()) return 'invalid';
			if (keys.has(rule.key)) return 'duplicate';
			keys.add(rule.key);
			if (validate(rule)) return 'invalid';
		}
	}

	function validDiagnostics(rows: readonly XlsxValidationDiagnostic[] | null) {
		if (!Array.isArray(rows) || rows.length > maxRules) return false;
		for (const row of rows) {
			if (!row || !textWithin(row.address, 10) || !parseCellReference(row.address)
				|| !styles.includes(row.errorStyle) || !textWithin(row.message, 1024) || !row.message.trim()) return false;
		}
		return true;
	}
</script>

<script lang="ts">
	import { tick } from 'svelte';
	import { Button, Checkbox, Dialog, Input, Select } from '$lib/components/ui';
	import { locale as appLocale, type Locale } from '$lib/i18n';

	interface Props {
		/** Replace the snapshot when the worksheet changes. Null means unavailable. */
		rules: readonly Rule[] | null;
		diagnostics?: readonly XlsxValidationDiagnostic[] | null;
		locale?: Locale;
		readOnly?: boolean;
		revoked?: boolean;
		/** Publish the accepted snapshot through rules. Reject to keep the draft open. */
		onChange?: (next: Rule[]) => void | Promise<void>;
	}

	let { rules, diagnostics, locale, readOnly = false, revoked = false, onChange }: Props = $props();
	const uid = $props.id();
	const language = $derived(locale ?? $appLocale);
	const column = $derived(({ en: 0, zh: 1, de: 2 } as const)[language] ?? 0);
	function label(key: Message) {
		return copy[key][column];
	}
	function options(values: readonly Message[]) {
		return values.map(value => ({ value, label: label(value) }));
	}

	const problem = $derived(revoked ? 'unavailable' : inspect(rules));
	const locked = $derived(!!problem || readOnly || typeof onChange !== 'function');
	type Editor = { source: readonly Rule[]; index: number; deleting: boolean };
	let editor = $state.raw<Editor | null>(null);
	let request = $state.raw<{ source: readonly Rule[]; submitted: Rule[] } | null>(null);
	const pending = $derived(request !== null);
	let failed = $state(false);
	let attempted = $state(false);

	function draftFor(rule?: Rule) {
		return {
			range: rule?.range ?? '',
			kind: rule?.kind ?? 'Whole' as const,
			operator: rule?.operator ?? 'Between' as const,
			formula1: rule?.formula1 ?? '',
			formula2: rule?.formula2 ?? '',
			errorStyle: rule?.errorStyle ?? 'Stop' as const,
			allowBlank: rule?.allowBlank ?? false,
			errorMessage: rule?.errorMessage ?? ''
		};
	}
	let draft = $state(draftFor());
	const hasOperator = $derived(comparison(draft.kind));
	const hasPair = $derived(hasOperator && paired(draft.operator));
	const firstLimit = $derived(hasOperator ? limits.bound : draft.kind === 'List' ? limits.list : limits.formula);
	const candidate = $derived<Rule>({
		key: editor?.source[editor.index]?.key ?? '',
		range: draft.range.trim().replace(/[a-z]/g, letter => letter.toUpperCase()),
		kind: draft.kind,
		...(hasOperator && { operator: draft.operator }),
		formula1: draft.kind === 'List' ? draft.formula1 : draft.formula1.trim(),
		...(hasPair && { formula2: draft.formula2.trim() }),
		errorStyle: draft.errorStyle,
		allowBlank: draft.allowBlank,
		...(draft.errorMessage && { errorMessage: draft.errorMessage })
	});
	const issue = $derived(attempted ? validate(candidate) : undefined);

	function error(field: Issue['field']) {
		return issue?.field === field ? label(issue.message) : undefined;
	}

	function close() {
		editor = null;
		draft = draftFor();
		attempted = failed = false;
	}

	$effect(() => {
		if (locked || (request && request.source !== rules && request.submitted !== rules)) request = null;
		if (editor && (locked || editor.source !== rules)) close();
	});

	function open(index = -1, deleting = false) {
		if (!rules || locked || pending || editor || (index < 0 && rules.length >= maxRules)) return;
		editor = { source: rules, index, deleting };
		draft = draftFor(rules[index]);
	}

	async function submit() {
		const session = editor;
		if (!session || !rules || session.source !== rules || locked || pending || !onChange) return;
		const { deleting, index } = session;
		failed = false;
		const next = rules.map(rule => ({ ...rule }));
		if (deleting) {
			next.splice(index, 1);
		} else {
			attempted = true;
			if (issue) {
				await tick();
				if (editor === session && issue) document.getElementById(uid + '-' + issue.field)?.focus();
				return;
			}
			if (index < 0) {
				const keys = new SvelteSet(next.map(rule => rule.key));
				let id = next.length + 1;
				while (keys.has('rule-' + id)) id++;
				next.push({ ...candidate, key: 'rule-' + id });
			} else {
				next[index] = { ...candidate };
			}
		}
		if (inspect(next)) {
			failed = true;
			return;
		}
		const submitted = $state(next);
		const change = { source: rules, submitted };
		request = change;
		try {
			await onChange(submitted);
			if (request !== change || locked || (rules !== session.source && rules !== submitted)) return;
		} catch {
			if (editor === session) failed = true;
			return;
		} finally {
			if (request === change) request = null;
		}
		// Publishing the new rules can close the dialog before onChange resolves.
		if (editor === session) close();
		if (deleting) {
			await tick();
			document.getElementById(uid + '-add')?.focus();
		}
	}
</script>

{#snippet workbookText(value: string)}
	<bdi dir="auto">{value.replace(/\p{Bidi_Control}/gu, '')}</bdi>
{/snippet}

<section class="dv-panel" lang={language} aria-labelledby="{uid}-title">
	<header>
		<h2 id="{uid}-title">{label('title')}</h2>
		{#if !locked}
			<Button id="{uid}-add" aria-haspopup="dialog" disabled={pending || rules?.length === maxRules} onclick={() => open()}>
				{label('add')}
			</Button>
		{/if}
	</header>
	{#if problem || !rules}
		<p role="alert">{label(problem ?? 'unavailable')}</p>
	{:else}
		{#if locked}<p role="status">{label('readOnly')}</p>{/if}
		{#if rules.length === maxRules}<p role="status">{label('limit')}</p>{/if}
		{#if !rules.length}
			<p>{label('empty')}</p>
		{:else}
			<ul aria-label={label('title')}>
				{#each rules as rule, index (rule.key)}
					<li>
						<div class="summary">
							<strong><code>{rule.range}</code> · {label(rule.kind)}</strong>
							<p>
								{#if rule.operator}{label(rule.operator)}{/if}
								<code>{@render workbookText(rule.formula1)}{#if rule.formula2}&nbsp;– {@render workbookText(rule.formula2)}{/if}</code>
							</p>
							<p>{label(rule.errorStyle)} · {label(rule.allowBlank ? 'optional' : 'required')}</p>
							{#if rule.errorMessage}<p>{@render workbookText(rule.errorMessage)}</p>{/if}
						</div>
						{#if !locked}
							<div class="actions">
								<Button variant="secondary" aria-haspopup="dialog" disabled={pending} onclick={() => open(index)}
									aria-label={label('edit') + ' ' + rule.range}>{label('edit')}</Button>
								<Button variant="ghost" aria-haspopup="dialog" disabled={pending} onclick={() => open(index, true)}
									aria-label={label('remove') + ' ' + rule.range}>{label('remove')}</Button>
							</div>
						{/if}
					</li>
				{/each}
			</ul>
		{/if}
		{#if diagnostics !== undefined}
			<div aria-live="polite">
				<h3>{label('diagnostics')}</h3>
				{#if !diagnostics || !validDiagnostics(diagnostics)}
					<p>{label('noData')}</p>
				{:else if !diagnostics.length}
					<p>{label('clear')}</p>
				{:else}
					<ul aria-label={label('diagnostics')}>
						{#each diagnostics as diagnostic, index (index)}
							<li>
								<div>
									<strong>{diagnostic.address} · {label(diagnostic.errorStyle)}</strong>
									<p>{@render workbookText(diagnostic.message)}</p>
									<p>{label(diagnostic.errorStyle === 'Stop' ? 'blocked' : 'allowed')}</p>
								</div>
							</li>
						{/each}
					</ul>
				{/if}
			</div>
		{/if}
	{/if}

	{#if editor && editor.source === rules && !locked}
		{@const deleting = editor.deleting}
		<Dialog open title={label(deleting ? 'remove' : editor.index < 0 ? 'add' : 'edit')}
			onClose={pending ? undefined : close}>
			<form id="{uid}-form" novalidate aria-busy={pending}
				onsubmit={(event) => { event.preventDefault(); void submit(); }}>
				{#if deleting}
					<p>{label('confirm')} <strong>{draft.range}</strong>{language === 'zh' ? '？' : '?'}</p>
				{:else}
					<!-- Allow one extra character so oversized pasted values trigger validation. -->
					<Input id="{uid}-range" label={label('range')} mono placeholder="A2:A20" maxlength={limits.range + 1}
						bind:value={draft.range} error={error('range')} disabled={pending} />
					<Select label={label('kind')} options={options(kinds)} bind:value={draft.kind} disabled={pending}
						onchange={() => {
							draft.formula1 = draft.formula2 = '';
							draft.operator = 'Between';
							attempted = false;
						}} />
					{#if hasOperator}
						<Select label={label('operator')} options={options(operators)} bind:value={draft.operator}
							disabled={pending} onchange={() => { attempted = false; }} />
					{/if}
					<Input id="{uid}-formula1" mono disabled={pending} maxlength={firstLimit + 1}
						label={label(draft.kind === 'List' ? 'source' : draft.kind === 'Custom' ? 'formula' : hasPair ? 'min' : 'value')}
						hint={label(guidance[draft.kind])} bind:value={draft.formula1} error={error('formula1')} />
					{#if hasPair}
						<Input id="{uid}-formula2" mono label={label('max')} maxlength={limits.bound + 1} disabled={pending}
							bind:value={draft.formula2} error={error('formula2')} />
					{/if}
					<Checkbox label={label('blanks')} bind:checked={draft.allowBlank} disabled={pending} />
					<Select label={label('style')} options={options(styles)} bind:value={draft.errorStyle}
						aria-describedby="{uid}-effect" disabled={pending} />
					<p id="{uid}-effect">{label(draft.errorStyle === 'Stop' ? 'blocked' : 'allowed')}</p>
					<Input id="{uid}-errorMessage" label={label('message')} maxlength={limits.message + 1} disabled={pending}
						bind:value={draft.errorMessage} error={error('errorMessage')} />
				{/if}
				{#if failed}<p role="alert">{label('failure')}</p>{/if}
			</form>
			{#snippet footer()}
				<Button variant="ghost" disabled={pending} onclick={close}>{label('cancel')}</Button>
				<Button type="submit" form="{uid}-form" variant={deleting ? 'danger' : 'primary'} disabled={pending}>
					{label(pending ? 'pending' : deleting ? 'remove' : 'save')}
				</Button>
			{/snippet}
		</Dialog>
	{/if}
</section>

<style>
	section, form {
		display: grid;
		gap: var(--space-3);
		min-width: 0;
		font: var(--text-sm) / var(--leading-normal) var(--font-sans);
		color: var(--text-primary);
		overflow-wrap: anywhere;
	}
	section {
		background: var(--surface-card);
		padding: var(--space-4);
		border-radius: var(--radius-md);
		border: thin solid var(--border-default);
	}
	header, li, .actions {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
	}
	h2, h3, ul, p { margin: 0; }
	h2 { font-size: var(--text-lg); }
	h3 { font-size: var(--text-md); }
	ul { list-style: none; padding: 0; }
	li {
		border-top: thin solid var(--border-default);
		padding-block: var(--space-3);
	}
	.summary { flex: 1 1 var(--datetime-picker-min-width); min-width: 0; }
	code { font-family: var(--font-mono); white-space: pre-wrap; }
	p { color: var(--text-secondary); }
	[role='alert'] { color: var(--danger-fg); }
	.dv-panel :global(:is(button, input, select):focus-visible) {
		box-shadow: var(--focus-ring);
		outline: solid var(--space-0-5) var(--accent);
		outline-offset: var(--space-0-5);
	}

	@media (pointer: coarse), (max-width: 767px) {
		.dv-panel :global(:is(button, select, input:not([type='checkbox']), .sj-check)) {
			min-height: var(--touch-target-min);
			min-width: var(--touch-target-min);
		}
	}

	@media (forced-colors: active) {
		section, li { border-color: CanvasText; }
		.dv-panel :global(:is(button, input, select):focus-visible) {
			box-shadow: none;
			outline: solid var(--space-0-5) Highlight;
			outline-offset: var(--space-0-5);
		}
		.dv-panel :global(:is(button, input, select):disabled) { color: GrayText; border-color: GrayText; }
	}
</style>
