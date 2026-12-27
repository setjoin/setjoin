import { describe, expect, it } from 'vitest';
import { getSchema } from '@tiptap/core';
import StarterKit from '@tiptap/starter-kit';
import { FontFamily, TextStyle } from '@tiptap/extension-text-style';
import { TableKit } from '@tiptap/extension-table';
import { sanitizeOutboundHTML } from '$lib/sanitize';
import { prepareOrganizationTemplate } from './organizationTemplates';

const schema = getSchema([StarterKit, TextStyle, FontFamily, TableKit]);
function prepare(html: string, fontFamily = 'Georgia, serif', signature = 'Regards,\nThe team') {
	return prepareOrganizationTemplate({ id: 'fixture', name: 'Fixture', html, signature, fontFamily }, schema);
}

describe('organization template profile', () => {
	it.each([
		'<table background="https://remote.test/bg"><tr><td>Body</td></tr></table>',
		'<p background="//remote.test/bg" style="background-image:url(http://remote.test/bg)">Body</p>',
		'<p style="background:image-set(\'//remote.test/bg\' 1x);color:transparent">Body</p>',
		'<div style="background:u\\72l(//remote.test/bg)" onclick="bad()">Body</div>',
		'<style>@font-face{font-family:x;src:url(//remote.test/font)}</style><p>Body</p>',
		'<script>bad()</script><p onmouseover="bad()">Body</p>',
		'<img src="//remote.test/p" width="1" height="1" onerror="bad()"><p>Body</p>',
		'<img src="data:image/svg+xml,%3Csvg%20onload=bad()%3E"><p>Body</p>',
		'<svg><image href="//remote.test/p"></image></svg><a href="//remote.test">Body</a>',
		'<iframe src="//remote.test"></iframe><link rel="stylesheet" href="//remote.test"><p>Body</p>',
	])('discards resource-bearing markup before rendering %s', (html) => {
		const template = prepare(html);
		expect(template.plainText).toBe('Body\nRegards,\nThe team');
		for (const output of [template.html, sanitizeOutboundHTML(template.html)]) {
			expect(output).not.toMatch(/remote\.test|url\(|@font-face|onerror|onclick|onmouseover|bad\(|data:|background|transparent/i);
			expect(output).not.toMatch(/<(?:img|a|script|style|iframe|svg|link)\b/i);
		}
	});

	it('retains descriptions, escaped text, paragraphs, lists, breaks and multiline signature in reading order', () => {
		const template = prepare(
			'<h2>R&amp;D</h2><p>Hello <b>all</b><br>第二行</p><ul><li>Ä</li><li>B</li></ul>' +
			'<p><img src="https://remote.test/chart" alt="Growth &lt;5%"></p><blockquote>End</blockquote>',
			'Arial, sans-serif', 'Thanks,\r\n<People & Culture>',
		);
		expect(template.plainText).toBe('R&D\nHello all\n第二行\nÄ\nB\nGrowth <5%\nEnd\nThanks,\n<People & Culture>');
		expect(template.html).toContain('&lt;People &amp; Culture&gt;');
		expect(template.html).not.toContain('remote.test');
		expect(template.accessibility).toEqual({ heading: 'R&D', alt: 'textOnly', contrast: 'inherited' });
	});

	it('preserves intentional empty lines and does not invent a signature', () => {
		const template = prepare('<p>One<br><br>Two</p><p></p><p>Three</p>', 'Georgia, serif', '');
		expect(template.plainText).toBe('One\n\nTwo\n\nThree');
		expect(template.accessibility.heading).toBe('');
	});

	it.each(['Unapproved', 'Arial, sans-serif; background:url(//remote.test)', 'url(//remote.test)'])(
		'falls back for %s without copying input CSS', (font) => {
			const template = prepare('<p style="font-family:Unapproved">Text</p>', font);
			expect(template.fontFamily).toBe('Arial, sans-serif');
			expect(template.html).toContain('font-family: Arial, sans-serif');
			expect(template.html).not.toMatch(/Unapproved|remote\.test/);
		},
	);
});
