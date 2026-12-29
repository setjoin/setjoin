import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import DocxMacroRefusalPanel, { type DocxMacroScan } from './DocxMacroRefusalPanel.svelte';
import source from './DocxMacroRefusalPanel.svelte?raw';

const scan = {
	documentName: 'Quarterly report.docm',
	findings: ['Vba', 'ActiveX', 'EmbeddedObject', 'ExternalTemplate'],
	safePreviewAvailable: true
} satisfies DocxMacroScan;

function setup(report: DocxMacroScan | null = scan) {
	const onPreview = vi.fn<() => void | Promise<void>>();
	return { ...render(DocxMacroRefusalPanel, { scan: report, onPreview }), onPreview };
}

const button = () => screen.getByRole('button');

afterEach(() => setLocale('en'));

describe('DocxMacroRefusalPanel', () => {
	it('announces all four refusals and offers only the read-only preview', async () => {
		const { onPreview } = setup();
		const panel = screen.getByRole('region', { name: 'Word document security' });
		const alert = within(panel).getByRole('alert');
		expect(alert).toHaveTextContent(scan.documentName);
		const list = within(alert).getByRole('list', { name: 'Blocked content' });
		expect(within(list).getAllByRole('listitem').map(item => item.textContent)).toEqual([
			'VBA macro', 'ActiveX control', 'OLE package', 'External attached template'
		]);
		expect(screen.queryByRole('link')).toBeNull();
		expect(button()).toHaveAccessibleName('Open read-only preview');
		expect(button()).toHaveAccessibleDescription(/Blocked content stays inactive/);
		expect(button()).toHaveAttribute('type', 'button');
		expect(onPreview).not.toHaveBeenCalled();
		button().focus();
		await fireEvent.click(button());
		expect(onPreview).toHaveBeenCalledExactlyOnceWith();
		expect(button()).toHaveFocus();
		expect(screen.getByRole('status')).toHaveTextContent('Read-only preview opened.');
	});

	it('isolates the display name as text and strips control and direction overrides', () => {
		const controls = '\u0000\t\n\u0085\u061c\u200e\u200f\u2028\u2029\u202a\u202e\u2066\u2069\ufeff';
		const { container } = setup({
			...scan, documentName: 'تقرير' + controls + '<img src=x>.docx', findings: ['Vba']
		});
		const name = screen.getByText('تقرير<img src=x>.docx');
		expect(name.tagName).toBe('BDI');
		expect(name).toHaveAttribute('dir', 'auto');
		expect(container.querySelector('img')).toBeNull();
		expect(container.textContent).not.toMatch(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u);
		expect(screen.getAllByRole('listitem')).toHaveLength(1);
		expect(screen.getByRole('listitem')).toHaveTextContent('VBA macro');
	});

	it.each([
		['missing scan', null],
		['empty findings', { ...scan, findings: [] }],
		['invalid collection', { ...scan, findings: 'Vba' }],
		['unknown finding', { ...scan, findings: ['Vba', 'constructor'] }],
		['duplicate finding', { ...scan, findings: ['ActiveX', 'ActiveX'] }],
		['oversized collection', { ...scan, findings: [...scan.findings, 'Vba'] }],
		['invalid permission', { ...scan, safePreviewAvailable: 'true' }],
		['inherited preview permission', Object.setPrototypeOf({
			documentName: scan.documentName, findings: scan.findings
		}, { safePreviewAvailable: true })],
		['inherited finding', { ...scan, findings: Object.setPrototypeOf(new Array<string>(1), ['Vba']) }],
		['blank label', { ...scan, documentName: '\u202e \u0000' }],
		['oversized label', { ...scan, documentName: 'a'.repeat(513) }],
		['path instead of name', { ...scan, documentName: 'folder\\private.docm' }]
	] as const)('fails closed for %s without showing partial details', async (_, input) => {
		// Exercise malformed runtime data outside the compile-time prop contract.
		const { onPreview } = setup(input as unknown as DocxMacroScan | null);
		expect(screen.getByRole('alert')).toHaveTextContent('Security scan unavailable');
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByText(scan.documentName)).toBeNull();
		expect(screen.queryByText(/private\.docm/)).toBeNull();
		expect(button()).toBeDisabled();
		await fireEvent.click(button());
		expect(onPreview).not.toHaveBeenCalled();
	});

	it('requires both a safe rendition and its handler without hiding blocked content', async () => {
		const { rerender, onPreview } = setup({ ...scan, safePreviewAvailable: false });
		expect(button()).toBeDisabled();
		expect(button()).toHaveAccessibleDescription(/safe preview is unavailable/);
		await fireEvent.click(button());
		expect(onPreview).not.toHaveBeenCalled();
		await rerender({ scan, onPreview: undefined });
		expect(button()).toBeDisabled();
		expect(screen.getAllByRole('listitem')).toHaveLength(4);
	});

	it('retains keyboard focus, prevents repeat requests and allows retry after a private failure', async () => {
		const { onPreview, container } = setup();
		let fail!: () => void;
		onPreview.mockReturnValueOnce(new Promise<void>((_, reject) => {
			fail = () => reject(new Error('private diagnostic'));
		}));
		const action = button();
		action.focus();
		await fireEvent.click(action);
		expect(action).toHaveFocus();
		expect(action).toHaveAttribute('aria-disabled', 'true');
		expect(action).toHaveAttribute('aria-busy', 'true');
		expect(screen.getByRole('status')).toHaveTextContent('Opening preview');
		await fireEvent.click(action);
		expect(onPreview).toHaveBeenCalledTimes(1);
		fail();
		expect(await screen.findByText(/Could not open the preview/)).toHaveAttribute('role', 'alert');
		expect(container).not.toHaveTextContent('private diagnostic');
		expect(action).toHaveFocus();
		await fireEvent.click(action);
		expect(onPreview).toHaveBeenCalledTimes(2);
		expect(screen.queryByText(/Could not open the preview/)).toBeNull();
	});

	it('isolates pending previews when the handler changes for the same scan', async () => {
		const { onPreview, rerender } = setup();
		const first = Promise.withResolvers<void>();
		const next = Promise.withResolvers<void>();
		onPreview.mockReturnValueOnce(first.promise);
		const replacement = vi.fn(() => next.promise);
		const action = button();
		const status = screen.getByRole('status');
		action.focus();
		await fireEvent.click(action);
		expect(status).toHaveTextContent('Opening preview');
		await rerender({ onPreview: replacement });
		expect(action).toHaveFocus();
		expect(action).toHaveAttribute('aria-busy', 'false');
		expect(status).toBeEmptyDOMElement();
		await fireEvent.click(action);
		expect(replacement).toHaveBeenCalledExactlyOnceWith();
		first.reject(new Error('retired preview'));
		await expect(first.promise).rejects.toThrow('retired preview');
		await tick();
		expect(action).toHaveAttribute('aria-busy', 'true');
		expect(status).toHaveTextContent('Opening preview');
		expect(screen.queryByText(/Could not open the preview/)).toBeNull();
		next.resolve();
		await next.promise;
		await tick();
		expect(status).toHaveTextContent('Read-only preview opened.');
		await rerender({ onPreview });
		expect(status).toBeEmptyDOMElement();
	});

	it('removes stale findings, transfers focus and ignores a late completion after losing the scan', async () => {
		const { onPreview, rerender } = setup();
		let finish!: () => void;
		const request = new Promise<void>(resolve => { finish = resolve; });
		onPreview.mockReturnValueOnce(request);
		button().focus();
		await fireEvent.click(button());
		await rerender({ scan: null });
		expect(screen.getByRole('heading')).toHaveFocus();
		expect(screen.queryByText(scan.documentName)).toBeNull();
		expect(button()).toBeDisabled();
		await rerender({ scan: { ...scan, documentName: 'Next.docx', findings: ['ActiveX'] } });
		finish();
		await request;
		await tick();
		expect(screen.getByRole('status')).toBeEmptyDOMElement();
		expect(screen.getByRole('listitem')).toHaveTextContent('ActiveX control');
		expect(button()).toBeEnabled();
	});

	it('switches formal Chinese and German copy in place', async () => {
		const { rerender } = setup();
		const action = button();
		action.focus();
		setLocale('zh');
		await tick();
		expect(action).toHaveAccessibleName('打开只读预览');
		expect(action).toHaveAccessibleDescription(/您可以/);
		expect(screen.getByRole('list', { name: '已阻止的内容' })).toHaveTextContent('外部附加模板');
		setLocale('de');
		await tick();
		expect(action).toHaveFocus();
		expect(action).toHaveAccessibleName('Schreibgeschützte Vorschau öffnen');
		expect(action).toHaveAccessibleDescription(/Sie können/);
		expect(screen.getByRole('list', { name: 'Blockierte Inhalte' })).toHaveTextContent('OLE-Paket');
		await rerender({ scan: null });
		expect(screen.getByRole('alert')).toHaveTextContent('Sicherheitsprüfung ist nicht verfügbar');
	});

	it('keeps a wrapping touch target and separate normal and forced-color focus indicators', () => {
		const sheet = new CSSStyleSheet();
		sheet.replaceSync(source.split('<style>')[1].split('</style>')[0]);
		const rules = Array.from(sheet.cssRules);
		function style(selector: string, condition?: string) {
			const media = rules.find((rule): rule is CSSMediaRule =>
				rule instanceof CSSMediaRule && rule.conditionText === condition);
			return Array.from(condition ? media?.cssRules ?? [] : sheet.cssRules)
				.filter(rule => rule instanceof CSSStyleRule)
				.find(rule => rule.selectorText.split(', ').includes(selector))?.style;
		}
		const target = '.security :global(button.sj-btn)';
		const focus = '.security :global(button.sj-btn:focus-visible)';
		expect(style(target)).toMatchObject({ height: 'auto', whiteSpace: 'normal' });
		expect(style(target, '(pointer: coarse), (max-width: 767px)')).toMatchObject({
			minWidth: 'var(--touch-target-min)', minHeight: 'var(--touch-target-min)'
		});
		expect(style(focus)).toBeUndefined();
		expect(style(focus, '(forced-colors: none)')?.boxShadow).toBe('var(--focus-ring)');
		expect(style(focus, '(forced-colors: active)')).toMatchObject({
			outline: '2px solid Highlight', outlineOffset: '2px', boxShadow: 'none'
		});
		const disabled = style('.security :global(button.sj-btn[aria-disabled="true"])', '(forced-colors: active)');
		expect(disabled?.getPropertyValue('forced-color-adjust')).toBe('auto');
		expect(disabled?.color).toMatch(/^GrayText$/i);
		expect(disabled?.borderColor).toMatch(/^GrayText$/i);
	});
});
