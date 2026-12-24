import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor, cleanup } from '@testing-library/svelte/svelte5';
import type { EmailTemplate } from '$lib/types/jmap';

const emailTemplateList = vi.fn();
const emailTemplateSet = vi.fn();
const emailTemplateDelete = vi.fn();

vi.mock('$lib/jmap/emailTemplates', () => ({
	emailTemplateList: (...a: unknown[]) => emailTemplateList(...a),
	emailTemplateSet: (...a: unknown[]) => emailTemplateSet(...a),
	emailTemplateDelete: (...a: unknown[]) => emailTemplateDelete(...a),
}));

import TemplatesPage from './+page.svelte';

const TEMPLATES: EmailTemplate[] = [
	{ id: 't1', name: 'Receipt', subject: 'Thanks', bodyHtml: '<p>Thanks</p>' },
];

describe('Templates settings page', () => {
	beforeEach(() => {
		emailTemplateList.mockResolvedValue(TEMPLATES.map((tpl) => ({ ...tpl })));
		emailTemplateSet.mockResolvedValue('t2');
		emailTemplateDelete.mockResolvedValue(undefined);
	});
	afterEach(() => cleanup());

	it('owns the page with a single level-1 heading while loading and populated', async () => {
		render(TemplatesPage);
		expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
		expect(screen.getByRole('heading', { level: 1, name: 'Templates' })).toBeInTheDocument();
		await waitFor(() => expect(screen.getByText('Receipt')).toBeInTheDocument());
		expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
	});

	it('keeps the level-1 heading in the empty state', async () => {
		emailTemplateList.mockResolvedValueOnce([]);
		render(TemplatesPage);
		await waitFor(() => expect(screen.getByText(/No templates yet/)).toBeInTheDocument());
		expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
		expect(screen.getByRole('heading', { level: 1, name: 'Templates' })).toBeInTheDocument();
	});
});
