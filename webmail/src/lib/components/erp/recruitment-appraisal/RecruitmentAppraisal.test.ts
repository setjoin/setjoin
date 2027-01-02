import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import guide from './DOX.md?raw';
import RecruitmentAppraisal from './RecruitmentAppraisal.svelte';
import { appraisal, candidate, scope } from './review.fixtures';
import type { ReviewIntent, ReviewScope } from './review';

const network = vi.fn();
const props = { enabled: true, scope, records: [candidate, appraisal] };

beforeEach(() => {
	network.mockClear();
	vi.stubGlobal('fetch', network);
	setLocale('en');
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

async function openCandidate() {
	await fireEvent.click(screen.getByRole('button', { name: 'Review Alex Taylor' }));
}

async function enterDraft() {
	await openCandidate();
	await fireEvent.change(screen.getByLabelText('Next stage'), { target: { value: 'interview' } });
	await fireEvent.change(screen.getByLabelText('Who can read your feedback'), {
		target: { value: 'hiringTeam' }
	});
	await fireEvent.input(screen.getByRole('textbox'), { target: { value: 'Unsent draft' } });
}

async function expectFreshDraft() {
	expect(screen.queryByRole('textbox')).toBeNull();
	await openCandidate();
	expect(screen.getByRole('textbox')).toHaveValue('');
	expect(screen.getByLabelText('Next stage')).toHaveValue('');
	expect(screen.getByLabelText('Who can read your feedback')).toHaveValue('private');
}

describe('RecruitmentAppraisal preview', () => {
	it('uses the preview’s accessible name as the component guide heading', () => {
		render(RecruitmentAppraisal, props);
		const title = 'Recruitment and performance reviews';
		expect(screen.getByRole('region')).toHaveAccessibleName(title);
		expect(guide.split(/\r?\n/, 1)[0]).toBe(`# ${title}`);
	});

	it('renders nothing by default even with an authorized snapshot', () => {
		const { container } = render(RecruitmentAppraisal, { scope, records: [candidate] });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});

	it('announces empty and inaccessible views without disclosing record details', async () => {
		const { rerender } = render(RecruitmentAppraisal, { ...props, records: [] });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveTextContent('No reviews are available.');
		await rerender({ ...props, scope: null });
		expect(status).toHaveTextContent('Record unavailable.');
		expect(screen.queryByText(candidate.name)).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('validates the selected candidate before clearing the draft and announcing the result', async () => {
		const onPreview = vi.fn<(intent: ReviewIntent) => void>();
		render(RecruitmentAppraisal, { ...props, onPreview });
		const status = screen.getByRole('status');
		expect(screen.getByRole('heading', { name: 'Recruitment pipeline' })).toBeInTheDocument();
		expect(screen.getByRole('heading', { name: 'Performance appraisals' })).toBeInTheDocument();
		await openCandidate();
		expect(screen.getByText('Check availability.')).toBeInTheDocument();
		expect(screen.getByText('My interview outline.')).toBeInTheDocument();
		expect(screen.queryByText('Another reviewer’s outline.')).toBeNull();
		expect(screen.getByLabelText('Who can read your feedback')).toHaveValue('private');
		const check = screen.getByRole('button', { name: 'Check review' });
		await fireEvent.click(check);
		expect(onPreview).not.toHaveBeenCalled();
		expect(status).toHaveTextContent('Please choose a new stage or enter feedback.');
		await fireEvent.change(screen.getByLabelText('Next stage'), { target: { value: 'interview' } });
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: '  Ask for examples. ' } });
		await fireEvent.click(check);
		expect(onPreview).toHaveBeenCalledTimes(1);
		expect(onPreview).toHaveBeenCalledWith({
			kind: 'candidate', id: candidate.id, revision: 4, nextStage: 'interview',
			feedback: { audience: 'private', text: 'Ask for examples.' }
		});
		expect(status).toHaveTextContent('Review checked. No changes were saved.');
		expect(screen.getByRole('button', { name: 'Review Alex Taylor' })).toHaveFocus();
		await expectFreshDraft();
	});

	it('consumes a checked draft once even if focus restoration triggers a second check', async () => {
		const onPreview = vi.fn<(intent: ReviewIntent) => void>();
		render(RecruitmentAppraisal, { ...props, onPreview });
		await enterDraft();
		const check = screen.getByRole('button', { name: 'Check review' });
		const trigger = screen.getByRole('button', { name: 'Close Alex Taylor' });
		const recheck = vi.fn(() => check.click());
		check.focus();
		trigger.addEventListener('focus', recheck, { once: true });
		await fireEvent.click(check);
		expect(trigger).toHaveFocus();
		expect(recheck).toHaveBeenCalledTimes(1);
		expect(onPreview).toHaveBeenCalledTimes(1);
		await expectFreshDraft();
	});

	it('clears manager feedback and completion when the appraisal changes employee', async () => {
		const { rerender } = render(RecruitmentAppraisal, { ...props });
		await fireEvent.click(screen.getByRole('button', { name: 'Review Robin Chen' }));
		await fireEvent.change(screen.getByLabelText('Next stage'), { target: { value: 'completed' } });
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: 'Unsent review' } });
		await rerender({ ...props, records: [{ ...appraisal, employeeId: 'employee-c', name: 'Sam Lee' }] });
		expect(screen.queryByRole('textbox')).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Review Sam Lee' }));
		expect(screen.getByRole('textbox')).toHaveValue('');
		expect(screen.getByLabelText('Next stage')).toHaveValue('');
	});

	it('keeps manager feedback separate from the employee view and proposal', async () => {
		const onPreview = vi.fn<(intent: ReviewIntent) => void>();
		const { rerender, container } = render(RecruitmentAppraisal, { ...props, onPreview });
		await fireEvent.click(screen.getByRole('button', { name: 'Review Robin Chen' }));
		expect(screen.getByText('Discuss next year’s budget.')).toBeInTheDocument();
		expect(screen.queryByText('Private reflection.')).toBeNull();
		await fireEvent.change(screen.getByLabelText('Next stage'), { target: { value: 'completed' } });
		await fireEvent.change(screen.getByLabelText('Who can read your feedback'), {
			target: { value: 'shared' }
		});
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: 'Plan approved.' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Check review' }));
		expect(onPreview).toHaveBeenCalledWith({
			kind: 'appraisal', id: appraisal.id, revision: 7, nextStage: 'completed',
			feedback: { audience: 'shared', text: 'Plan approved.' }
		});
		const viewerId = appraisal.employeeId;
		await rerender({
			...props, scope: { ...scope, viewerId }, onPreview,
			records: [{ ...appraisal, viewerId, role: 'employee' }]
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Review Robin Chen' }));
		expect(screen.getByText('Delivered the accessibility plan.')).toBeInTheDocument();
		expect(container.innerHTML).not.toContain('budget');
		expect(screen.queryByRole('option', { name: 'Managers only' })).toBeNull();
		expect(screen.queryByLabelText('Next stage')).toBeNull();
	});

	it('omits other companies and hides changes from a read-only interviewer', async () => {
		const readOnly: ReviewScope = { ...scope, capabilities: ['interviewer'] };
		render(RecruitmentAppraisal, {
			enabled: true, scope: readOnly, records: [
				{ ...candidate, role: 'interviewer' },
				{ ...candidate, role: 'interviewer', companyId: 'company-b', name: 'Foreign record' }
			]
		});
		expect(screen.queryByText('Foreign record')).toBeNull();
		await openCandidate();
		expect(screen.getByText('Discuss the portfolio.')).toBeInTheDocument();
		expect(screen.queryByText('Check availability.')).toBeNull();
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Check review' })).toBeNull();
	});

	it('replaces revoked rows with an opaque tombstone and forgets drafts on restoration', async () => {
		const { rerender, container } = render(RecruitmentAppraisal, { ...props });
		await enterDraft();
		const revoked = { ...candidate, access: 'revoked' as const };
		await rerender({ ...props, records: [revoked] });
		expect(screen.getByRole('status')).toHaveTextContent('Record unavailable.');
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.querySelector('time')).toBeNull();
		for (const value of [candidate.id, candidate.name, candidate.position, candidate.dueDate,
			'Screening', 'Discuss the portfolio.', 'Unsent draft']) {
			expect(container.innerHTML).not.toContain(value);
		}
		await rerender(props);
		await expectFreshDraft();
	});

	it('closes a stale editor on feedback revocation even when the record remains visible', async () => {
		const { rerender, container } = render(RecruitmentAppraisal, { ...props });
		await enterDraft();
		const revoked = { access: 'revoked' as const, text: 'Discuss the portfolio.' };
		await rerender({ ...props, records: [{ ...candidate, feedback: [revoked] }] });
		await expectFreshDraft();
		expect(screen.getByText('Record unavailable.')).toBeInTheDocument();
		expect(container.innerHTML).not.toContain(revoked.text);
	});

	it.each(['tenantId', 'companyId', 'viewerId'] as const)(
		'clears the draft when %s changes even with identical record IDs',
		async (field) => {
			const { rerender } = render(RecruitmentAppraisal, { ...props });
			await enterDraft();
			await rerender({
				enabled: true, scope: { ...scope, [field]: 'other' },
				records: [{ ...candidate, [field]: 'other' }]
			});
			await expectFreshDraft();
		}
	);

	it('resets on a capability change, scope revocation, or disabling the preview', async () => {
		const { rerender } = render(RecruitmentAppraisal, { ...props });
		await enterDraft();
		await rerender({ ...props, scope: { ...scope, capabilities: ['recruiter', 'giveFeedback'] } });
		expect(screen.queryByRole('textbox')).toBeNull();
		await rerender(props);
		await enterDraft();
		await rerender({ ...props, scope: { access: 'revoked' } });
		expect(screen.getByRole('status')).toHaveTextContent('Record unavailable.');
		expect(screen.queryByText(candidate.name)).toBeNull();
		await rerender(props);
		await expectFreshDraft();
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: 'Second draft' } });
		await rerender({ ...props, enabled: false });
		expect(screen.queryByRole('region')).toBeNull();
		await rerender(props);
		await expectFreshDraft();
	});

	it('updates section language, UTC dates and formal copy without losing a draft', async () => {
		const { container } = render(RecruitmentAppraisal, props);
		await enterDraft();
		const section = screen.getByRole('region', { name: 'Recruitment and performance reviews' });
		expect(section).toHaveAttribute('lang', 'en');
		expect(section).toContainElement(screen.getByRole('heading', { level: 2 }));
		for (const [language, title, prompt, label] of [
			['zh', '招聘与绩效评估', '您可以', '您的反馈'],
			['de', 'Bewerbungen und Leistungsbeurteilungen', 'können Sie', 'Ihr Feedback']
		] as const) {
			setLocale(language);
			await tick();
			expect(section).toHaveAttribute('lang', language);
			expect(section).toHaveAccessibleName(title);
			expect(screen.getByRole('heading', { level: 2 })).toHaveTextContent(title);
			expect(screen.getByRole('status')).toHaveTextContent(prompt);
			expect(screen.getByLabelText(label)).toHaveValue('Unsent draft');
			const date = new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' });
			expect(container.querySelector('time')).toHaveTextContent(date.format(Date.UTC(2028, 1, 29)));
		}
	});
});
