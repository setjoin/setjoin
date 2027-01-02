<svelte:options runes={true} />

<script module lang="ts">
	import { SvelteMap, SvelteSet } from 'svelte/reactivity';
	import {
		displayCell, parseCellReference, type CalculationMode, type XlsxCell, type XlsxSheet
	} from '$lib/office/xlsxGridStore.svelte';
	import type { XlsxEntry } from '$lib/components/office/XlsxStructuredTablePanel.svelte';
	import { compatibility, isDriveRevocation, overwriteBlock, readProtection, uniqueRelationshipIds, validPart, validPartHeader } from '../compatibility';

	function positiveId(values: string[]) {
		if (values.length !== 1 || !/^[1-9]\d{0,15}$/.test(values[0])) return null;
		const id = Number(values[0]);
		return Number.isSafeInteger(id) ? id : null;
	}

	function requireValid(condition: unknown): asserts condition {
		if (!condition) throw new Error('invalid-xlsx');
	}

	export function parseActiveTab(saved: string | null | undefined, count: number) {
		// Match Rust str::trim and u32 decimal parsing, including an optional plus.
		if (saved == null) return 0;
		const digits = /^\p{White_Space}*\+?(\d+)\p{White_Space}*$/u.exec(saved)?.[1];
		const index = Number(digits);
		requireValid(index < count);
		return index;
	}

	// Native open returns a ZIP, not a grid model. Read only the XML needed for
	// inspection, within the native XLSX handoff limits. Never re-encode a preview.
	function workbookParts(content: string) {
		const limit = 4 * 1024 * 1024;
		requireValid(content.length <= Math.ceil(limit / 3) * 4);
		const bytes = Uint8Array.from(atob(content), c => c.charCodeAt(0));
		const view = new DataView(bytes.buffer);
		const u16 = (at: number) => view.getUint16(at, true);
		const u32 = (at: number) => view.getUint32(at, true);
		const end = bytes.length - 22;
		requireValid(bytes.length <= limit && end >= 0 && u32(0) === 0x04034b50 &&
			u32(end) === 0x06054b50 && !u32(end + 4) && !u16(end + 20));
		const count = u16(end + 10);
		const directory = u32(end + 16);
		requireValid(count <= 128 && count === u16(end + 8) && directory + u32(end + 12) === end);
		const decoder = new TextDecoder('utf-8', { fatal: true });
		const parts = new SvelteMap<string, { start: number; size: number; length: number; method: number; crc: number }>();
		let offset = directory;
		let remaining = 3 * limit;
		for (let i = 0; i < count; i++) {
			const local = u32(offset + 42);
			const method = u16(offset + 10);
			const size = u32(offset + 20);
			const length = u32(offset + 24);
			const nameEnd = offset + 46 + u16(offset + 28);
			const name = decoder.decode(bytes.subarray(offset + 46, nameEnd));
			const start = local + 30 + u16(local + 26) + u16(local + 28);
			requireValid(u32(offset) === 0x02014b50 && validPartHeader(view, offset, local, start + size, directory) &&
				(method === 0 || method === 8) && length <= limit && length <= remaining && !parts.has(name) &&
				name === decoder.decode(bytes.subarray(local + 30, local + 30 + u16(local + 26))));
			parts.set(name, { start, size, length, method, crc: u32(offset + 16) });
			remaining -= length;
			offset = nameEnd + u16(offset + 30) + u16(offset + 32);
		}
		requireValid(offset === end);

		async function xml(path: string, root: string) {
			const part = parts.get(path);
			requireValid(part);
			parts.delete(path);
			const { start, size, length, method } = part;
			let data = bytes.subarray(start, start + size);
			if (method === 8) {
				const stream = new Response(data).body;
				requireValid(stream);
				const reader = stream.pipeThrough(new DecompressionStream('deflate-raw')).getReader();
				data = new Uint8Array(length);
				let written = 0;
				try {
					for (;;) {
						const { value, done } = await reader.read();
						if (done) break;
						data.set(value, written);
						written += value.length;
					}
				} finally {
					await reader.cancel();
				}
				requireValid(written === length);
			}
			requireValid(data.length === length && validPart(data, part.crc));
			const text = decoder.decode(data);
			requireValid(!/<!DOCTYPE|<!ENTITY/i.test(text));
			const doc = new DOMParser().parseFromString(text, 'application/xml');
			requireValid(doc.documentElement.localName === root && !doc.querySelector('parsererror'));
			return doc;
		}
		return { xml, parts };
	}

	// Anything outside the plain grid profile stays preview-only, even when the
	// native engine can return recalculated bytes for it.
	const spreadsheet = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main';
	const relationshipNamespace = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships';
	const relationships = relationshipNamespace + '/';
	const packageRelationships = 'http://schemas.openxmlformats.org/package/2006/relationships';
	const packageTypes = 'http://schemas.openxmlformats.org/package/2006/content-types';
	const workbookTags = ['fileVersion', 'workbookPr', 'bookViews', 'sheets', 'definedNames', 'calcPr'];
	const sheetTags = ['sheetPr', 'dimension', 'sheetViews', 'sheetFormatPr', 'cols', 'sheetData',
		'mergeCells', 'printOptions', 'pageMargins', 'pageSetup', 'headerFooter'];

	function unsupportedObjects(doc: Document, tags: string[]) {
		for (const child of doc.documentElement.children) {
			// Some writers emit an empty marker even without workbook restrictions.
			if (doc.documentElement.localName === 'workbook' && child.localName === 'workbookProtection' &&
				!child.hasAttributes() && !child.hasChildNodes()) continue;
			if (!tags.includes(child.localName)) return true;
		}
		for (const node of doc.getElementsByTagName('*')) {
			if (node.namespaceURI !== spreadsheet ||
				['extLst', 'oleObject', 'drawing', 'control', 'picture'].includes(node.localName)) return true;
		}
		return false;
	}

	class UnreadableWorkbook extends Error {}

	async function previewWorkbook(content: string, signal: AbortSignal) {
		try {
			return await readWorkbook(content, signal);
		} catch {
			signal.throwIfAborted();
			throw new UnreadableWorkbook();
		}
	}

	function packageEntries(doc: Document, namespace: string, tags: string[]) {
		const entries = Array.from(doc.documentElement.children);
		requireValid(doc.documentElement.namespaceURI === namespace &&
			entries.every(entry => entry.namespaceURI === namespace && tags.includes(entry.localName)));
		return entries;
	}

	function singleChild(parent: Element, name: string) {
		const matches = parent.getElementsByTagNameNS(spreadsheet, name);
		if (!matches.length) return null;
		requireValid(matches.length === 1 && matches[0].parentElement === parent);
		return matches[0];
	}

	function cellString(item: Element) {
		requireValid(item.namespaceURI === spreadsheet);
		let value = '';
		let plain = false;
		for (const child of item.children) {
			requireValid(child.namespaceURI === spreadsheet);
			if (child.localName === 't') {
				requireValid(!plain && !child.childElementCount);
				plain = true;
				value += child.textContent;
			} else if (child.localName === 'r') {
				const text = child.getElementsByTagNameNS(spreadsheet, 't');
				requireValid(text.length === 1 && text[0].parentElement === child && !text[0].childElementCount);
				value += text[0].textContent;
			} else requireValid(child.localName === 'rPh' || child.localName === 'phoneticPr');
		}
		return value;
	}

	async function readWorkbook(content: string, signal: AbortSignal) {
		const { xml, parts } = workbookParts(content);
		const workbook = await xml('xl/workbook.xml', 'workbook');
		const links = await xml('xl/_rels/workbook.xml.rels', 'Relationships');
		const types = await xml('[Content_Types].xml', 'Types');
		const rootLinks = await xml('_rels/.rels', 'Relationships');
		const ids = new SvelteMap<string, Element>();
		const contentTypes = packageEntries(types, packageTypes, ['Default', 'Override']);
		const mainType = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml';
		const main = contentTypes.filter(item => item.localName === 'Override' && item.getAttribute('PartName') === '/xl/workbook.xml');
		const roots = packageEntries(rootLinks, packageRelationships, ['Relationship']);
		requireValid(uniqueRelationshipIds(roots));
		const documents = roots.filter(link => link.getAttribute('Type') === relationships + 'officeDocument');
		requireValid(documents.length === 1 && documents[0].getAttribute('Target')?.replace(/^\//, '') === 'xl/workbook.xml' &&
			(documents[0].getAttribute('TargetMode') ?? 'Internal') === 'Internal' &&
			main.length === 1 && main[0].getAttribute('ContentType'));
		let unsupported = unsupportedObjects(workbook, workbookTags) ||
			main[0].getAttribute('ContentType') !== mainType ||
			contentTypes.some(item => /macroEnabled|vbaProject|oleObject|activeX/i.test(item.getAttribute('ContentType') ?? '')) ||
			roots.some(item => (item.getAttribute('TargetMode') ?? 'Internal') !== 'Internal');
		let hasSharedStrings = false;
		for (const link of packageEntries(links, packageRelationships, ['Relationship'])) {
			const id = link.getAttribute('Id');
			const target = link.getAttribute('Target')?.replace(/^\/xl\//, '');
			requireValid(id && !/\s/.test(id) && !ids.has(id) && target);
			ids.set(id, link);
			const kind = link.getAttribute('Type');
			if (kind === relationships + 'sharedStrings') {
				requireValid(!hasSharedStrings && target === 'sharedStrings.xml' &&
					(link.getAttribute('TargetMode') ?? 'Internal') === 'Internal');
				hasSharedStrings = true;
			}
			if (!['worksheet', 'styles', 'theme', 'sharedStrings'].some(type => kind === relationships + type) ||
				(link.getAttribute('TargetMode') ?? 'Internal') !== 'Internal' || !parts.has('xl/' + target)) unsupported = true;
		}
		const strings = hasSharedStrings
			? packageEntries(await xml('xl/sharedStrings.xml', 'sst'), spreadsheet, ['si', 'extLst'])
				.filter(item => item.localName === 'si').map(cellString)
			: [];
		const sheets: XlsxSheet[] = [];
		const errors: string[] = [];
		const names: XlsxEntry[] = [];
		let printArea = false;
		const calc = singleChild(workbook.documentElement, 'calcPr');
		function calcFlag(node: Element | null, key: string, fallback = false) {
			const raw = node?.getAttribute(key);
			if (raw == null) return fallback;
			const value = /^[ \t\r\n]*(true|false|1|0)[ \t\r\n]*$/.exec(raw)?.[1];
			requireValid(value);
			return value === '1' || value === 'true';
		}
		const mode = calc?.getAttribute('calcMode') ?? 'auto';
		requireValid(['manual', 'auto', 'autoNoTable'].includes(mode));
		const iterate = calcFlag(calc, 'iterate');
		const fullCalcOnLoad = calcFlag(calc, 'fullCalcOnLoad');
		const forceFullCalc = calcFlag(calc, 'forceFullCalc');
		const completed = calcFlag(calc, 'calcCompleted', true);
		const calculationMode: CalculationMode = mode === 'manual' ? 'manual' : iterate ? 'iterative' : 'auto';
		let needsRecalc = mode !== 'auto' || fullCalcOnLoad || forceFullCalc || !completed;
		const definitions = singleChild(workbook.documentElement, 'definedNames');
		for (const item of definitions?.children ?? []) {
			requireValid(item.namespaceURI === spreadsheet && item.localName === 'definedName' && !item.childElementCount);
			const name = item.getAttribute('name');
			if (name?.toLowerCase() === '_xlnm.print_area') printArea = true;
			const hidden = item.getAttribute('hidden')?.trim() ?? '0';
			if (name && !item.hasAttribute('localSheetId') && (hidden === '0' || hidden === 'false')) {
				names.push({ kind: 'name', name, range: item.textContent, scope: 'workbook' });
			}
		}
		let remaining = 8192;
		const sheetLists = Array.from(workbook.documentElement.children).filter(node =>
			node.namespaceURI === spreadsheet && node.localName === 'sheets');
		requireValid(sheetLists.length === 1);
		const tabs = sheetLists[0].children;
		requireValid(tabs.length && tabs.length <= 32);
		const views = singleChild(workbook.documentElement, 'bookViews');
		for (const view of views?.children ?? []) {
			requireValid(view.namespaceURI === spreadsheet && view.localName === 'workbookView');
		}
		const saved = views?.firstElementChild?.getAttribute('activeTab');
		const activeIndex = parseActiveTab(saved, tabs.length);
		const sheetIds = new SvelteSet<number>();
		const sheetNames = new SvelteSet<string>();
		for (const tab of tabs) {
			signal.throwIfAborted();
			requireValid(tab.namespaceURI === spreadsheet && tab.localName === 'sheet');
			const rawId = tab.getAttribute('sheetId')?.trim() ?? '';
			const sheetId = Number(rawId);
			requireValid(/^\+?\d+$/.test(rawId) && sheetId > 0 && sheetId <= 0xffff_ffff && !sheetIds.has(sheetId));
			sheetIds.add(sheetId);
			const id = tab.getAttributeNS(relationshipNamespace, 'id');
			const name = tab.getAttribute('name');
			requireValid(name && /^[^\\/:?*[\]]{1,31}$/u.test(name) && !name.startsWith("'") && !name.endsWith("'"));
			const link = ids.get(id ?? '');
			const target = link?.getAttribute('Target')?.replace(/^\/xl\//, '');
			requireValid(id && !sheetNames.has(name.toLowerCase()) && target && /^worksheets\/[^/]+\.xml$/.test(target) &&
				link?.getAttribute('Type') === relationships + 'worksheet' &&
				(link.getAttribute('TargetMode') ?? 'Internal') === 'Internal');
			sheetNames.add(name.toLowerCase());
			const sheet = await xml('xl/' + target, 'worksheet');
			const data = singleChild(sheet.documentElement, 'sheetData');
			requireValid(data);
			if (calcFlag(singleChild(sheet.documentElement, 'sheetCalcPr'), 'fullCalcOnLoad')) needsRecalc = true;
			if (unsupportedObjects(sheet, sheetTags)) unsupported = true;
			const cells: XlsxSheet['cells'] = {};
			let rowIndex = 0;
			let inferRow = false;
			for (const node of sheet.getElementsByTagNameNS(spreadsheet, '*')) {
				if (node.localName === 'row') {
					requireValid(node.parentElement === data);
					const rowId = node.getAttribute('r')?.trim();
					requireValid(rowId === undefined || /^\+?\d+$/.test(rowId));
					const next = rowId === undefined ? rowIndex + 1 : Number(rowId);
					requireValid(next > rowIndex && next <= 1_048_576);
					rowIndex = next;
					inferRow = rowId === undefined;
					continue;
				}
				if (node.localName !== 'c') continue;
				const row = node.parentElement;
				requireValid(row?.namespaceURI === spreadsheet && row.localName === 'row' && row.parentElement === data);
				const address = node.getAttribute('r');
				requireValid(remaining-- > 0 && address && parseCellReference(address) && !cells[address]);
				const index = Number(/\d+$/.exec(address)?.[0]);
				requireValid(inferRow ? index >= rowIndex : index === rowIndex);
				rowIndex = index;
				inferRow = false;
				const type = node.getAttribute('t');
				const value = singleChild(node, 'v');
				const formula = singleChild(node, 'f');
				const inline = singleChild(node, 'is');
				requireValid(!value?.childElementCount && !formula?.childElementCount &&
					(type === 'inlineStr' ? !value && !formula : !inline));
				const raw = value?.textContent ?? '';
				const expression = formula?.textContent;
				if (formula && (calcFlag(formula, 'ca') || !raw)) needsRecalc = true;
				const cell: XlsxCell = expression ? { formula: '=' + expression } : {};
				switch (type) {
					case 's':
						requireValid(/^\d+$/.test(raw) && Number(raw) < strings.length);
						cell.value = strings[Number(raw)];
						break;
					case 'inlineStr':
						if (inline) cell.value = cellString(inline);
						break;
					case 'b':
						requireValid(['0', '1', 'false', 'true'].includes(raw));
						cell.value = raw === '1' || raw === 'true';
						break;
					case 'e':
						errors.push(raw);
						if (raw === '#SPILL!' || raw === '#REF!' || raw === '#DIV/0!' || raw === '#VALUE!') cell.error = raw;
						else cell.value = raw;
						break;
					case 'n': case null:
						if (raw) {
							const numeric = Number(raw);
							requireValid(/^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/.test(raw.trim()) &&
								Number.isFinite(numeric) && (numeric !== 0 || !/[1-9]/.test(raw.split(/e/i)[0])));
							cell.value = numeric;
						}
						break;
					case 'str': case 'd': cell.value = raw; break;
					default: unsupported = true; cell.value = raw;
				}
				cells[address] = cell;
			}
			requireValid(!tab.hasAttribute('state') || tab.getAttribute('state') === 'visible');
			sheets.push({ id, name, cells, active: sheets.length === activeIndex });
		}
		// Unconsumed parts include embedded binaries, charts and orphan worksheets.
		for (const [path, root] of Object.entries({
			'xl/styles.xml': 'styleSheet', 'xl/theme/theme1.xml': 'theme',
			'docProps/core.xml': 'coreProperties', 'docProps/app.xml': 'Properties'
		})) {
			if (parts.has(path)) await xml(path, root);
		}
		return {
			sheets, errors, names, activeIndex, printArea, needsRecalc, calculationMode,
			unsupported: unsupported || parts.size > 0
		};
	}
</script>

<script lang="ts">
	import { tick } from 'svelte';
	import { page } from '$app/state';
	import Icon from '$lib/components/Icon.svelte';
	import { Badge, Button, Drawer, ListSkeleton } from '$lib/components/ui';
	import DocEditEntryA11y from '$lib/components/office/edit-entry-a11y/DocEditEntryA11y.svelte';
	import type { DocEditAction } from '$lib/components/office/edit-entry-a11y/docEditA11yModel';
	import OfficeWorkspaceShell from '$lib/components/office/OfficeWorkspaceShell.svelte';
	import XlsxGridWorkspace from '$lib/components/office/XlsxGridWorkspace.svelte';
	import XlsxFormulaBar from '$lib/components/office/XlsxFormulaBar.svelte';
	import XlsxPivotBuilderPanel from '$lib/components/office/XlsxPivotBuilderPanel.svelte';
	import XlsxChartInspector from '$lib/components/office/XlsxChartInspector.svelte';
	import XlsxStructuredTablePanel from '$lib/components/office/XlsxStructuredTablePanel.svelte';
	import XlsxPrintExportDialog, { type XlsxPrintOptions } from '$lib/components/office/XlsxPrintExportDialog.svelte';
	import { getNodesMeta } from '$lib/drive/api';
	import { locale, t } from '$lib/i18n';
	import { mailLoginSignal } from '$lib/offline/mailLogin';
	import {
		OfficeApiError, openOfficeDocument, recalculateWorkbook, saveOfficeVersion, exportOfficePdf
	} from '$lib/office/nativeOfficeApi';
	import { authGeneration, authIdentity, user } from '$lib/stores/auth';
	import { effectiveCaps, isGuestSession, sessionResolved } from '$lib/stores/session';
	import { downloadBlob } from '$lib/utils/downloadBlob';

	let { editEntryA11yEnabled = false, onEditEntryAction }: {
		editEntryA11yEnabled?: boolean;
		onEditEntryAction?: (action: DocEditAction, baseVersionId: number) => void;
	} = $props();

	const fileId = $derived(positiveId(page.url.searchParams.getAll('fileId')));
	const owner = $derived($sessionResolved && $user?.accountType === 'member' && !$isGuestSession &&
		$effectiveCaps.enabledApps.includes('drive') ? authIdentity($user) : null);
	let retry = $state(0);
	let failure = $state('');
	let unreadable = $state(false);
	let busy = $state(false);
	let panel = $state<'pivot' | 'chart' | 'structure' | 'print' | null>(null);
	let current = $state.raw<Awaited<ReturnType<typeof openWorkbook>> | null>(null);
	let grid = $state<HTMLDivElement>();
	let sheetIndex = $state(0);
	let address = $state('A1');
	const active = $derived(current?.preview.sheets[sheetIndex]);
	const cell = $derived(active?.cells[address]);
	const labels = $derived(compatibility[$locale]);
	const block = $derived(current && overwriteBlock($locale, current.protection,
		current.preview.unsupported ? 'unsupported' : null));
	const writable = $derived(!!owner && current?.pin.nodeId === fileId && current?.writable === true &&
		!current.signal.aborted && block === null);
	const canRequestEdit = $derived(writable && !busy && typeof onEditEntryAction === 'function');

	function handleEditEntryAction(action: DocEditAction, baseVersionId: number) {
		if (editEntryA11yEnabled !== true || !owner || !current || current.signal.aborted ||
			current.pin.nodeId !== fileId || current.pin.versionId !== baseVersionId) return;
		if (action !== 'view' && !canRequestEdit) return;
		if (typeof onEditEntryAction === 'function') {
			onEditEntryAction(action, baseVersionId);
		} else {
			grid?.querySelector<HTMLElement>('[role="gridcell"][aria-selected="true"]')?.focus();
		}
	}

	async function driveHead(nodeId: number, signal: AbortSignal) {
		const rows = await getNodesMeta([nodeId]);
		signal.throwIfAborted();
		const [meta] = rows;
		if (rows.length !== 1 || meta?.nodeId !== nodeId || meta.kind !== 'file' || meta.deletedAt !== null ||
			meta.traverseOnly !== false || !Array.isArray(meta.capabilities) || !meta.capabilities.includes('download')) {
			throw new OfficeApiError('revoked');
		}
		const versionId = meta.headVersionId;
		if (!versionId || versionId < 1 || !Number.isSafeInteger(versionId) ||
			!Number.isSafeInteger(meta.spaceId) || meta.spaceId < 1 ||
			typeof meta.name !== 'string' || !/\.xlsx$/i.test(meta.name)) {
			throw new OfficeApiError('invalid-input');
		}
		return { versionId, title: meta.name, spaceId: meta.spaceId, writable: meta.capabilities.includes('modify_content') };
	}

	async function openWorkbook(nodeId: number, signal: AbortSignal) {
		const { versionId, title, spaceId, writable } = await driveHead(nodeId, signal);
		signal.throwIfAborted();
		const target = { nodeId, versionId, family: 'xlsx' as const };
		const opened = await openOfficeDocument(target, signal);
		signal.throwIfAborted();
		const preview = await previewWorkbook(opened.contentBase64, signal);
		const protection = await readProtection(target, signal);
		return {
			pin: { ...target, versionToken: opened.versionToken }, title, spaceId, signal, preview, protection,
			recalculated: false, writable, content: opened.contentBase64, changed: false
		};
	}

	function fail(error: unknown) {
		current = null;
		panel = null;
		unreadable = error instanceof UnreadableWorkbook;
		failure = isDriveRevocation(error) ? 'drive.errors.BZ323'
			: error instanceof OfficeApiError && error.code === 'conflict' ? 'drive.office.conflict'
			: error instanceof OfficeApiError && error.code === 'invalid-input' ? 'drive.errors.BZ322'
			: 'drive.viewer.loadFailed';
	}

	$effect.pre(() => {
		void $authGeneration;
		void retry;
		current = null;
		panel = null;
		busy = false;
		failure = '';
		unreadable = false;
		sheetIndex = 0;
		address = 'A1';
		if (!fileId || !owner) return;
		const controller = new AbortController();
		const { signal } = controller;
		const login = mailLoginSignal();
		function revoke() {
			controller.abort();
			fail(new OfficeApiError('revoked'));
		}
		if (login.aborted) return revoke();
		login.addEventListener('abort', revoke, { once: true });
		void openWorkbook(fileId, signal).then(book => {
			if (!signal.aborted) {
				sheetIndex = book.preview.activeIndex;
				current = book;
			}
		}).catch(error => {
			if (!signal.aborted) fail(error);
		});
		return () => {
			login.removeEventListener('abort', revoke);
			controller.abort();
		};
	});

	$effect(() => {
		if (!current?.changed) return;
		function warn(event: BeforeUnloadEvent) {
			event.preventDefault();
			event.returnValue = true;
		}
		window.addEventListener('beforeunload', warn);
		return () => window.removeEventListener('beforeunload', warn);
	});

	async function recalculate() {
		const book = current;
		if (!book || !writable || book.changed || busy || book.signal.aborted) return;
		busy = true;
		try {
			const result = await recalculateWorkbook(book.pin, book.signal);
			book.signal.throwIfAborted();
			const preview = await previewWorkbook(result.contentBase64, book.signal);
			if (!book.signal.aborted) {
				sheetIndex = preview.activeIndex;
				address = 'A1';
				current = { ...book, preview, content: result.contentBase64, recalculated: true,
					changed: result.contentBase64 !== book.content };
			}
		} catch (error) {
			if (!book.signal.aborted) fail(error);
		} finally {
			if (!book.signal.aborted) busy = false;
		}
	}

	// Only the format engine can produce bytes suitable for a new Drive version.
	async function save(baseVersionId: number) {
		const book = current;
		if (!book || !writable || !book.changed || busy || book.signal.aborted || book.pin.versionId !== baseVersionId) {
			throw new OfficeApiError('invalid-input');
		}
		busy = true;
		try {
			const { nodeId, family, versionToken } = book.pin;
			const [head, protection] = await Promise.all([
				driveHead(nodeId, book.signal), readProtection(book.pin, book.signal)
			]);
			book.signal.throwIfAborted();
			if (current !== book || !writable || !head.writable || head.spaceId !== book.spaceId) {
				throw new OfficeApiError('revoked');
			}
			if (head.versionId !== baseVersionId) throw new OfficeApiError('conflict');
			if (protection !== 'clear') {
				current = { ...book, protection };
				throw new OfficeApiError('invalid-input');
			}
			const receipt = await saveOfficeVersion({
				nodeId, family, baseVersionId, versionToken, contentBase64: book.content
			}, book.signal);
			const nextProtection = await readProtection(receipt, book.signal);
			if (!book.signal.aborted) {
				current = { ...book, changed: false, protection: nextProtection, pin: { nodeId, family,
					versionId: receipt.versionId, versionToken: receipt.versionToken } };
				sheetIndex = book.preview.activeIndex;
				address = 'A1';
			}
		} catch (error) {
			if (!book.signal.aborted && current === book) fail(error);
			throw error;
		} finally {
			if (!book.signal.aborted) busy = false;
		}
	}

	let printing: AbortController | undefined;
	function closePanel() {
		printing?.abort();
		panel = null;
	}

	async function exportPdf(options: XlsxPrintOptions) {
		const book = current;
		// Native export accepts only the entire pinned version with default settings.
		if (!book || busy || book.changed || book.signal.aborted || (options.scope !== 'workbook' &&
			(options.scope !== 'active-sheet' || book.preview.sheets.length !== 1)) ||
			options.repeatHeaderRows || options.scaling !== 'actual' || options.orientation !== 'portrait' ||
			options.gridlines || options.headings) throw new OfficeApiError('invalid-input');
		const request = new AbortController();
		printing = request;
		const { signal } = request;
		const cancel = () => request.abort();
		book.signal.addEventListener('abort', cancel, { once: true });
		try {
			const result = await exportOfficePdf(book.pin, signal);
			signal.throwIfAborted();
			const bytes = Uint8Array.from(atob(result.pdfBase64), c => c.charCodeAt(0));
			downloadBlob(new Blob([bytes], { type: 'application/pdf' }), book.title.replace(/\.xlsx$/i, '.pdf'));
			panel = null;
		} catch (error) {
			if (!signal.aborted && error instanceof OfficeApiError && error.code === 'revoked') fail(error);
			throw error;
		} finally {
			book.signal.removeEventListener('abort', cancel);
			if (printing === request) printing = undefined;
		}
	}

	// Mouse focus can precede selection. Read the grid after its click handler
	// updates the reference and tab, even if focus stays on the same element.
	async function followSelection(event: FocusEvent | MouseEvent) {
		const target = event.target;
		if (!(target instanceof Element) || !target.closest('[role="gridcell"], [role="tab"]')) return;
		if (event.type === 'click') await tick();
		if (!grid?.contains(target)) return;
		const tabs = Array.from(grid.querySelectorAll('[role="tab"]'));
		const index = tabs.findIndex(tab => tab.getAttribute('aria-selected') === 'true');
		const value = grid.querySelector<HTMLInputElement>('form input')?.value;
		if (index >= 0 && value && parseCellReference(value)) {
			sheetIndex = index;
			address = value;
		}
	}

	function jump(value: string) {
		const input = grid?.querySelector<HTMLInputElement>('form input');
		if (!input) return;
		input.value = value;
		input.dispatchEvent(new Event('input', { bubbles: true }));
		input.form?.requestSubmit();
	}

	function readOnly() {
		throw new OfficeApiError('invalid-input');
	}
</script>

<h1 class="sr-only">{t('drive.office.xlsx')}</h1>

{#if !fileId || ($sessionResolved && !owner) || failure}
	<div class="message">
		<p role="alert">
			{t(!fileId ? 'drive.errors.BZ322' : !owner ? 'drive.errors.BZ323' : failure)}
			{#if unreadable}{labels.unreadable} {labels.blocked}{/if}
		</p>
		{#if fileId && owner && failure !== 'drive.errors.BZ323'}
			<Button onclick={() => retry++}>{t('common.retry')}</Button>
		{/if}
	</div>
{:else if !current || !active}
	<ListSkeleton variant="table" label={t('loading.drive')} />
{:else}
	{@const book = current}
	{@const sheet = active}
	{#snippet workspace()}
		{#if editEntryA11yEnabled === true}
			<DocEditEntryA11y
				featureEnabled={true}
				entry={{
					app: 'GridSet', title: book.title, baseVersionId: book.pin.versionId,
					admission: canRequestEdit ? 'SafeEditable' : 'ReadOnly'
				}}
				locale={$locale}
				onAction={handleEditEntryAction}
			/>
		{/if}
		<div role="status" class="compatibility">
			<Badge dot variant="warning" label="MS Compatibility" />
			{#if block}<strong>{block}</strong>{/if}
			<span>{book.preview.printArea ? labels.savedArea : labels.print}</span>
			<span>{book.recalculated && !book.preview.needsRecalc ? labels.recalculated : labels.stale}</span>
		</div>
		<div class="tools">
			{#if book.changed}
				<span role="status">{t('common.unsaved_title')}</span>
				<Button variant="secondary" onclick={() => retry++} disabled={busy}>{t('common.unsaved_leave')}</Button>
			{:else if writable}
				<Button variant="secondary" onclick={() => void recalculate()} disabled={busy}>
					<Icon name="RefreshCw" size={16} aria-hidden="true" /> {t('inbox.shared.refresh')}
				</Button>
			{/if}
			<Button variant="secondary" aria-haspopup="dialog" onclick={() => panel = 'print'} disabled={busy || book.changed}>
				{t('triage.print')}
			</Button>
			<Button variant="ghost" onclick={() => panel = 'pivot'} disabled={busy} aria-haspopup="dialog">
				<Icon name="Columns3" size={16} aria-hidden="true" /> {t('mail.summarize_title')}
			</Button>
			<Button variant="ghost" onclick={() => panel = 'chart'} disabled={busy} aria-haspopup="dialog">
				<Icon name="BarChart3" size={16} aria-hidden="true" /> {t('drive.access.capability.preview')}
			</Button>
			<Button variant="ghost" onclick={() => panel = 'structure'} disabled={busy} aria-haspopup="dialog">
				<Icon name="Table" size={16} aria-hidden="true" /> {t('drive.history.tab.details')}
			</Button>
			{#if busy}<span role="status">{t('drive.history.loadingMore')}</span>{/if}
		</div>
		<XlsxFormulaBar activeCell={address} formula={displayCell(cell, true)} formulaError={cell?.error}
			readOnly onJump={jump} onCommit={readOnly} />
		<div role="presentation" bind:this={grid} onfocusin={followSelection} onclick={followSelection}>
			{#key book.preview}
				<XlsxGridWorkspace workbookId={String(book.pin.nodeId)} initialSheets={book.preview.sheets}
					calculationMode={book.preview.calculationMode} readOnly />
			{/key}
		</div>
	{/snippet}

	<OfficeWorkspaceShell family="sheet" title={book.title} baseVersionId={book.pin.versionId}
		revoked={false} readOnly={!writable} preview={workspace} children={workspace}
		onSave={writable && book.changed && !busy ? save : undefined} />

	{#if panel === 'pivot'}
		{@const headers = Object.keys(sheet.cells).filter(key => /^[A-Z]+1$/.test(key))}
		<XlsxPivotBuilderPanel mode="overlay" readOnly source={{
			name: sheet.name, fields: headers.map(key => displayCell(sheet.cells[key], false))
		}} onSave={readOnly} onRefresh={readOnly} onCancel={closePanel} />
	{:else if panel === 'chart'}
		{@const column = address.replace(/\d+$/, '')}
		{@const start = Number(address.slice(column.length))}
		{@const length = Math.min(24, 1048577 - start)}
		{@const range = "'" + sheet.name.replaceAll("'", "''") + "'!" + address + ':' + column + (start + length - 1)}
		<XlsxChartInspector readOnly chart={{
			title: sheet.name, subtitle: range, type: 'column', axis: null, legend: 'hidden',
			series: [{ label: column, range, visible: true }]
		}} readRange={() => Array.from({ length }, (_, index) => {
			const value = sheet.cells[column + (start + index)]?.value;
			return typeof value === 'number' ? value : null;
		})} onSave={readOnly} onCancel={closePanel} />
	{:else if panel === 'structure'}
		<Drawer open mode="overlay" title={t('drive.history.tab.details')} onClose={closePanel}>
			<XlsxStructuredTablePanel readOnly entries={book.preview.names}
				sheetNames={book.preview.sheets.map(item => item.name)} onSave={readOnly} />
		</Drawer>
	{:else if panel === 'print'}
		<XlsxPrintExportDialog activeSheet={sheet.name} selection={address} formulaErrors={book.preview.errors}
			onExport={exportPdf} onCancel={closePanel} />
	{/if}
{/if}

<style>
	.message, .tools, .compatibility {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
		padding: var(--space-3);
		color: var(--text-primary);
		background: var(--surface-card);
		border-bottom: 1px solid var(--border-default);
	}

	.compatibility {
		background: var(--warning-bg);
		color: var(--warning-fg);
		overflow-wrap: anywhere;
	}

	.message {
		flex-direction: column;
		color: var(--danger-fg);
		background: var(--danger-bg);
	}
</style>
