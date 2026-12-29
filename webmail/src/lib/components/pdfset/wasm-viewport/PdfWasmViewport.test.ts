import { cleanup, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import PdfWasmViewport from './PdfWasmViewport.svelte';
import { viewportModel, type ViewportProps } from './viewportModel';

const integrity = 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=';
const run = { x: 10.5, y: 20, width: 189.5, height: 80, text: 'Page text' };
const audit = { true_burn: true, faux_redaction_count: 0, recoverable_text_count: 0 };
const ready = {
	enabled: true,
	wasmPath: '/assets/pdf/renderer-1.0.wasm',
	integrity,
	tile: { width: 200, height: 100 },
	textLayer: [run]
} satisfies ViewportProps;

describe('viewport admission', () => {
	it('defaults to disabled and ignores configuration until explicitly enabled', () => {
		expect(viewportModel()).toEqual({ status: 'disabled' });
		expect(viewportModel({ get tile(): never { throw new Error('unexpected tile read'); } }))
			.toEqual({ status: 'disabled' });
	});

	it.each([
		undefined, '', 'renderer.wasm', '//other.test/a.wasm', 'https://other.test/a.wasm',
		'/\\other.test/a.wasm', '/a//b.wasm', '/./b.wasm', '/a/../b.wasm', '/%2e%2e/b.wasm',
		'/a%2fb.wasm', '/a.js', '/a.wasm.js', '/.wasm', '/a.wasm?x', '/a.wasm#x', '/a.wasm\n'
	])('rejects invalid or missing asset path %j', (wasmPath) => {
		expect(viewportModel({ ...ready, wasmPath }).status).toBe('invalid');
	});

	it.each([
		undefined, '', 'sha256-abc=', integrity.slice(0, -1), integrity + '=',
		integrity.replace('sha256', 'sha384'), integrity.replace('+', '-'),
		integrity.replace('U=', 'V='), integrity + ' ' + integrity, ' ' + integrity, integrity + '\n'
	])('requires one canonical SHA-256 digest, rejecting %j', (value) => {
		expect(viewportModel({ ...ready, integrity: value }).status).toBe('invalid');
	});

	it('accepts both dimension limits and an omitted text layer', () => {
		const tile = { width: 1, height: 4096 };
		expect(viewportModel({ ...ready, tile, textLayer: undefined }))
			.toMatchObject({ status: 'ready', tile, textLayer: [] });
		expect(viewportModel({ ...ready, tile: undefined }).status).toBe('invalid');
	});

	it.each([0, -1, 0.5, 4097, NaN, Infinity, '100', null])('rejects %j on either tile axis', (value) => {
		for (const axis of ['width', 'height']) {
			const tile = { ...ready.tile, [axis]: value };
			expect(viewportModel({ ...ready, tile }).status).toBe('invalid');
		}
	});

	it.each([
		{ x: -1 }, { y: -1 }, { x: NaN }, { y: Infinity }, { width: 0 }, { height: -1 },
		{ width: 190 }, { height: 81 }, { x: '0' }, { text: 1 }
	])('rejects the entire text layer for an invalid run %j', (change) => {
		const textLayer = [run, { ...run, ...change }] as ViewportProps['textLayer'];
		expect(viewportModel({ ...ready, textLayer }).status).toBe('invalid');
	});

	it('bounds both the DOM node count and aggregate text length', () => {
		const textLayer = Array.from({ length: 2048 }, () => ({ ...run, text: 'x'.repeat(32) }));
		expect(viewportModel({ ...ready, textLayer }).status).toBe('ready');
		expect(viewportModel({ ...ready, textLayer: [...textLayer, { ...run, text: '' }] }).status)
			.toBe('invalid');
		textLayer[0].text += 'x';
		expect(viewportModel({ ...ready, textLayer }).status).toBe('invalid');
	});

	it('rejects a text layer that grows past the run limit during validation', () => {
		const textLayer = Array.from({ length: 2048 }, () => run);
		textLayer[0] = {
			...run,
			get text() {
				textLayer.push(run);
				return run.text;
			}
		};
		expect(viewportModel({ ...ready, textLayer }).status).toBe('invalid');
	});

	it.each([
		{ true_burn: false }, { true_burn: 1 }, { true_burn: 'true' },
		{ faux_redaction_count: 1 }, { faux_redaction_count: -1 }, { faux_redaction_count: '0' },
		{ recoverable_text_count: 1 }, { recoverable_text_count: null },
		{ recoverable_text_count: undefined }, { faux_redaction_count: NaN }
	])('blocks both actions for failed or malformed evidence %j', (change) => {
		const redaction = { ...audit, ...change } as typeof audit;
		expect(viewportModel({ ...ready, redaction })).toMatchObject({
			banner: { status: 'rejected', canDownloadOrExport: false }
		});
	});

	it('rejects inherited or computed verification without invoking the receipt getter', () => {
		const inherited = { ...audit };
		Reflect.deleteProperty(inherited, 'true_burn');
		Object.setPrototypeOf(inherited, { true_burn: true });
		const read = vi.fn(() => 0);
		const computed = Object.defineProperty({ ...audit }, 'recoverable_text_count', { get: read });
		for (const redaction of [inherited, computed]) {
			expect(viewportModel({ ...ready, redaction })).toMatchObject({
				banner: { status: 'rejected', canDownloadOrExport: false }
			});
		}
		expect(read).not.toHaveBeenCalled();
	});

	it('requires a true burn with both zero counts to pass the redaction gate', () => {
		expect(viewportModel(ready)).toMatchObject({
			banner: { status: 'unverified', canDownloadOrExport: false }
		});
		expect(viewportModel({ ...ready, redaction: audit })).toMatchObject({
			banner: { status: 'verified', canDownloadOrExport: true }
		});
	});
});

describe('PdfWasmViewport', () => {
	const network = vi.fn();

	beforeEach(() => {
		network.mockClear();
		vi.stubGlobal('fetch', network);
	});

	afterEach(() => {
		cleanup();
		vi.restoreAllMocks();
		setLocale('en');
		vi.unstubAllGlobals();
		expect(network).not.toHaveBeenCalled();
	});

	it.each([undefined, false, null, 1, 'true'])('renders nothing for enabled=%j', (enabled) => {
		const props = { ...ready, enabled } as ViewportProps;
		const { container } = render(PdfWasmViewport, { props });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});

	it('clears the tile, text and banner when switched off', async () => {
		const props = { ...ready, redaction: audit };
		const { container, rerender } = render(PdfWasmViewport, { props });
		expect(screen.getByRole('status')).toHaveTextContent('Redactions verified');
		expect(screen.getByText(run.text)).toBeVisible();
		await rerender({ enabled: false });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});

	it('clears painted pixels when the host withdraws them or supplies an incomplete replacement', async () => {
		const { width, height } = ready.tile;
		const pixels = new Uint8ClampedArray(width * height * 4).fill(255);
		const context = {
			createImageData: () => ({ data: new Uint8ClampedArray(pixels.length) }),
			putImageData: vi.fn(),
			clearRect: vi.fn()
		};
		vi.spyOn(HTMLCanvasElement.prototype, 'getContext')
			.mockReturnValue(context as unknown as CanvasRenderingContext2D);
		const onPaintError = vi.fn();
		const { rerender } = render(PdfWasmViewport, { props: { ...ready, pixels, onPaintError } });
		expect(context.putImageData).toHaveBeenCalledOnce();
		expect(context.clearRect).not.toHaveBeenCalled();

		await rerender({ pixels: undefined });
		expect(context.clearRect).toHaveBeenCalledExactlyOnceWith(0, 0, width, height);
		expect(onPaintError).not.toHaveBeenCalled();

		await rerender({ pixels });
		expect(context.putImageData).toHaveBeenCalledTimes(2);
		await rerender({ pixels: pixels.subarray(1) });
		expect(context.clearRect).toHaveBeenCalledTimes(2);
		expect(context.clearRect).toHaveBeenLastCalledWith(0, 0, width, height);
		expect(context.putImageData).toHaveBeenCalledTimes(2);
		expect(onPaintError).toHaveBeenCalledOnce();
	});

	it('revalidates and repaints unchanged pixels when only the tile dimensions change', async () => {
		const pixels = new Uint8ClampedArray(8);
		const context = {
			createImageData: vi.fn((width: number, height: number) => ({
				data: new Uint8ClampedArray(width * height * 4)
			})),
			putImageData: vi.fn(),
			clearRect: vi.fn()
		};
		vi.spyOn(HTMLCanvasElement.prototype, 'getContext')
			.mockReturnValue(context as unknown as CanvasRenderingContext2D);
		const onPaintError = vi.fn();
		const props = { ...ready, textLayer: [], tile: { width: 2, height: 1 }, pixels, onPaintError };
		const { rerender } = render(PdfWasmViewport, { props });
		expect(context.createImageData).toHaveBeenCalledWith(2, 1);
		await rerender({ tile: { width: 1, height: 2 } });
		expect(context.createImageData).toHaveBeenLastCalledWith(1, 2);
		expect(context.putImageData).toHaveBeenCalledTimes(2);
		expect(onPaintError).not.toHaveBeenCalled();

		await rerender({ tile: { width: 2, height: 2 } });
		expect(onPaintError).toHaveBeenCalledOnce();
		expect(context.putImageData).toHaveBeenCalledTimes(2);
	});

	it('mirrors bounded text in reading order and treats markup as plain text', () => {
		const first = { x: 0, y: 0, width: 200, height: 20, text: '<img src="/x">' };
		const props = { ...ready, textLayer: [first, run] };
		const { container } = render(PdfWasmViewport, { props });
		const page = screen.getByRole('region', { name: 'PDF page text' });
		const canvas = page.querySelector('canvas');
		expect(canvas).toHaveAttribute('width', '200');
		expect(canvas).toHaveAttribute('height', '100');
		expect(canvas).toHaveAttribute('aria-hidden', 'true');
		expect(container.querySelector('img, iframe, object, embed, a, button')).toBeNull();
		expect(Array.from(page.querySelectorAll('span'), span => span.textContent))
			.toEqual([first.text, run.text]);
		expect(within(page).getByText(run.text)).toHaveStyle({
			left: '10.5px', top: '20px', width: '189.5px', height: '80px'
		});
	});

	it('keeps preview reading order across locale changes and clears the mirror for a blank page', async () => {
		// The right column comes first. Two identical labels occupy separate boxes.
		const textLayer = [
			{ x: 110, y: 35, width: 90, height: 20, text: 'الخطة' },
			{ x: 0, y: 0, width: 100, height: 20, text: '方案 \u{20000}' },
			{ x: 0, y: 35, width: 100, height: 20, text: 'الخطة' }
		];
		const expected = textLayer.map(({ text, x }) => [text, `${x}px`]);
		const { rerender } = render(PdfWasmViewport, { props: { ...ready, textLayer } });
		const page = () => screen.getByRole('region');
		expect(page()).toHaveAccessibleName('PDF page text');
		const mirrored = () => Array.from(page().querySelectorAll('span'), span => {
			expect(span.closest('[aria-hidden="true"]')).toBeNull();
			expect(span).toHaveAttribute('dir', 'auto');
			return [span.textContent, span.style.left];
		});
		expect(mirrored()).toEqual(expected);

		setLocale('zh');
		await tick();
		expect(page()).toHaveAccessibleName('PDF 页面文本');
		expect(mirrored()).toEqual(expected);

		await rerender({ textLayer: [] });
		expect(page().querySelector('canvas')).toHaveAttribute('aria-hidden', 'true');
		expect(mirrored()).toEqual([]);
		await rerender({ textLayer: [textLayer[1]] });
		expect(mirrored()).toEqual([expected[1]]);
	});

	it('updates the live banner when evidence arrives, fails or is withdrawn', async () => {
		const props = ready;
		const { rerender } = render(PdfWasmViewport, { props });
		const banner = screen.getByRole('status');
		expect(banner).toHaveTextContent('Download and export are blocked');
		await rerender({ redaction: audit });
		expect(banner).toHaveAttribute('data-redaction-status', 'verified');
		await rerender({ redaction: { ...audit, recoverable_text_count: 1 } });
		expect(banner).toHaveTextContent('Redaction check failed');
		expect(banner).toHaveTextContent('Download and export are blocked');
		await rerender({ redaction: null });
		expect(banner).toHaveAttribute('data-redaction-status', 'unverified');
	});

	it.each([
		{ integrity: '' }, { wasmPath: '//remote.test/a.wasm' },
		{ tile: { width: 4097, height: 1 } }, { textLayer: [{ ...run, x: -1 }] }
	])('removes stale output when configuration becomes invalid %j', async (change) => {
		const props = { ...ready, redaction: audit };
		const { container, rerender } = render(PdfWasmViewport, { props });
		await rerender(change);
		expect(container.querySelector('canvas')).toBeNull();
		expect(screen.queryByText(run.text)).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('PDF preview unavailable');
	});
});
