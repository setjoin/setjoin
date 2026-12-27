import { render } from '@testing-library/svelte/svelte5';
import { describe, expect, it } from 'vitest';
import Icon from '$lib/components/Icon.svelte';
import de from '$lib/i18n/de';
import en from '$lib/i18n/en';
import zh from '$lib/i18n/zh';
import { RAIL_APPS } from './navConfig';
import { SUITE_TEN_APPS, visibleSuiteApps } from './suiteApps';

describe('ARCH-048 Scheme B', () => {
	it('keeps the ten products in suite order with their exact labels and capabilities', () => {
		expect(SUITE_TEN_APPS.map((app) => app.icon)).toEqual([
			'Inbox', 'FileText', 'Table2', 'Presentation', 'FileSearch',
			'StickyNote', 'HardDrive', 'Video', 'ArrowRightLeft', 'Workflow',
		]);
		expect(SUITE_TEN_APPS.map(({ id, name, formalZh, shortZh, appId }) =>
			[id, name, formalZh, shortZh, appId]
		)).toEqual([
			['mail', 'MailSet', '合集邮件', '邮件', 'mail'],
			['word', 'WordSet', '合集文档', '文档', null],
			['grid', 'GridSet', '合集表格', '表格', null],
			['slide', 'SlideSet', '合集演示', '演示', null],
			['pdf', 'PdfSet', '合集 PDF', 'PDF', 'pdf'],
			['note', 'NoteSet', '合集笔记', '笔记', 'notes'],
			['drive', 'DriveSet', '合集云盘', '云盘', 'drive'],
			['meet', 'MeetSet', '合集会议', '会议', 'meet'],
			['migrate', 'MigrateSet', '合集迁移', '迁移', null],
			['flow', 'FlowSet', '合集流程', '流程', 'approvals'],
		]);
	});

	it.each(SUITE_TEN_APPS)('$name pairs two Hanzi or PDF with a registered SVG', ({ shortZh, icon }) => {
		expect(shortZh).toMatch(/^(?:\p{Script=Han}{2}|PDF)$/u);
		expect(icon).toMatch(/^[A-Z][A-Za-z0-9]+$/);
		const { container } = render(Icon, { name: icon, 'data-suite-icon': icon });
		expect(container.querySelector('svg[data-suite-icon]')).toHaveAttribute('data-suite-icon', icon);
	});

	it('shares icons and Chinese labels with the existing shell destinations', () => {
		for (const { appId, icon, shortZh } of SUITE_TEN_APPS) {
			if (appId === null || appId === 'pdf') continue;
			expect(RAIL_APPS.find((app) => app.id === appId)?.icon).toBe(icon);
			expect(zh[`app.${appId}`]).toBe(shortZh);
		}
	});

	it('requires an explicit true PDF grant even when Drive and Office are visible', () => {
		expect(visibleSuiteApps(undefined, { word: true })).toEqual([]);
		expect(visibleSuiteApps({})).toEqual([]);
		expect(visibleSuiteApps({ drive: true }, { word: true }).map((app) => app.id))
			.toEqual(['word', 'drive']);
		expect(visibleSuiteApps({ pdf: false })).toEqual([]);
		expect(visibleSuiteApps({ pdf: undefined })).toEqual([]);
		expect(visibleSuiteApps(Object.create({ pdf: true }))).toEqual([]);
		expect(visibleSuiteApps({ pdf: 'true' } as unknown as { pdf: boolean })).toEqual([]);
		expect(visibleSuiteApps({ pdf: true }).map((app) => app.name)).toEqual(['PdfSet']);
	});

	it('applies effective slice flags separately from app grants in suite order', () => {
		expect(visibleSuiteApps(
			{ approvals: true, notes: true, mail: false, meet: true, chat: true },
			{ grid: true, slide: false, migrate: true },
		).map((app) => app.id)).toEqual(['grid', 'note', 'meet', 'migrate', 'flow']);
	});

	it.each([
		{ locale: 'en', bundle: en, tagline: '合集集 · Self-hosted workspace' },
		{ locale: 'zh', bundle: zh, tagline: '合集集 · 自托管工作空间' },
		{ locale: 'de', bundle: de, tagline: '合集集 · Selbstgehosteter Arbeitsbereich' },
	])('publishes the brand and all twenty Chinese naming keys in $locale', ({ bundle, tagline }) => {
		expect(bundle['brand.tagline']).toBe(tagline);
		expect(bundle['settings.about.tagline']).toBe(tagline);
		expect(bundle['suite.brand.zh']).toBe('合集集');
		expect(Object.keys(bundle).filter((key) => key.startsWith('suite.app.'))).toHaveLength(20);
		for (const { id, formalZh, shortZh } of SUITE_TEN_APPS) {
			expect(bundle[`suite.app.${id}.formal`]).toBe(formalZh);
			expect(bundle[`suite.app.${id}.short`]).toBe(shortZh);
		}
	});
});
