import { describe, it, expect, vi } from 'vitest';
import { escapeHtml, openPrintWindow } from './printWindow';

it('prints once even when closing the document fires load synchronously', () => {
	const events = new EventTarget();
	const popup = Object.assign(events, {
		document: { write: vi.fn(), close: () => events.dispatchEvent(new Event('load')) },
		focus: vi.fn(),
		print: vi.fn()
	});
	const open = vi.spyOn(window, 'open').mockReturnValue(popup as unknown as Window);
	try {
		openPrintWindow('<p>Report</p>');
		expect(popup.document.write).toHaveBeenCalledWith('<p>Report</p>');
		expect(popup.focus).toHaveBeenCalledTimes(1);
		expect(popup.print).toHaveBeenCalledTimes(1);
		events.dispatchEvent(new Event('load'));
		expect(popup.print).toHaveBeenCalledTimes(1);
	} finally {
		open.mockRestore();
	}
});

// Guards the XSS-escaping primitive shared by the mail + calendar print paths did
// not regress when it moved out of printMessage.ts / printAgenda.ts.
describe('escapeHtml', () => {
	it('escapes &, <, >, and " so injected markup cannot execute', () => {
		expect(escapeHtml('<img src=x onerror=alert(1)>&"quote"')).toBe(
			'&lt;img src=x onerror=alert(1)&gt;&amp;&quot;quote&quot;',
		);
	});

	it('escapes single quotes so single-quoted attribute contexts stay inert', () => {
		expect(escapeHtml("'; DROP TABLE x; '")).toBe(
			'&#39;; DROP TABLE x; &#39;',
		);
		expect(escapeHtml("'<img src=x onerror=alert(1)>'")).toBe(
			'&#39;&lt;img src=x onerror=alert(1)&gt;&#39;',
		);
	});
});
