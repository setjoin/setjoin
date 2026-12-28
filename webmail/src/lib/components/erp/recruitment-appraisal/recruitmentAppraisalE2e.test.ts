import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { afterEach, describe, expect, it } from 'vitest';
import RecruitmentAppraisal from './RecruitmentAppraisal.svelte';
import { copy } from './copy';
import {
	feedbackLimit, projectReviews, validateReview,
	type ReviewIntent, type ReviewRecord, type Stage
} from './review';
import { appraisal, candidate, scope } from './review.fixtures';

const pipeline = [
	{ stage: 'applied', advance: 'screening' },
	{ stage: 'screening', advance: 'interview' },
	{ stage: 'interview', advance: 'offer' },
	{ stage: 'offer', advance: 'hired' }
] as const;

const selfReview = {
	...appraisal, viewerId: appraisal.employeeId, role: 'employee', stage: 'selfReview'
} satisfies ReviewRecord;

afterEach(() => cleanup());

function renderReview(initial: ReviewRecord) {
	const previews: ReviewIntent[] = [];
	const props = (record: ReviewRecord) => ({
		enabled: true,
		scope: { ...scope, viewerId: record.viewerId },
		records: [record],
		onPreview(intent: ReviewIntent) {
			previews.push(intent);
		}
	});
	const { rerender } = render(RecruitmentAppraisal, props(initial));
	return { previews, refresh: (record: ReviewRecord) => rerender(props(record)) };
}

async function openReview(record: ReviewRecord) {
	expect(screen.getByText(copy.en.stages[record.stage])).toBeInTheDocument();
	await fireEvent.click(screen.getByRole('button', { name: `Review ${record.name}` }));
	expect(screen.getByRole('heading', { name: 'Feedback' })).toBeInTheDocument();
}

async function proposeStage(nextStage: Stage, choices: readonly Stage[]) {
	const select = screen.getByLabelText('Next stage');
	expect(select).toHaveValue('');
	expect(Array.from(select.querySelectorAll('option'), (option) => option.value))
		.toEqual(['', ...choices]);
	await fireEvent.change(select, { target: { value: nextStage } });
	await fireEvent.click(screen.getByRole('button', { name: 'Check review' }));
	expect(screen.getByRole('status')).toHaveTextContent('Review checked. No changes were saved.');
}

async function expectReadOnly(record: ReviewRecord) {
	await openReview(record);
	expect(screen.queryByRole('combobox')).toBeNull();
	expect(screen.queryByRole('textbox')).toBeNull();
	expect(screen.queryByRole('button', { name: 'Check review' })).toBeNull();
}

describe('Recruitment pipeline preview (#1983)', () => {
	it('advances one stage per host revision until the hire is read-only', async () => {
		let record: Extract<ReviewRecord, { kind: 'candidate' }> = { ...candidate, stage: 'applied' };
		const { previews, refresh } = renderReview(record);

		for (const [index, { stage, advance }] of pipeline.entries()) {
			await openReview(record);
			await proposeStage(advance, [advance, 'declined']);
			expect(previews).toHaveLength(index + 1);
			expect(previews[index]).toStrictEqual({
				kind: 'candidate', id: candidate.id, revision: candidate.revision + index, nextStage: advance
			});
			expect(screen.getByText(copy.en.stages[stage])).toBeInTheDocument();

			record = { ...record, stage: advance, revision: record.revision + 1 };
			await refresh(record);
		}
		await expectReadOnly(record);
	});

	it.each(pipeline)('allows decline from $stage and locks the application', async ({ stage, advance }) => {
		const record = { ...candidate, stage };
		const { previews, refresh } = renderReview(record);
		await openReview(record);
		await proposeStage('declined', [advance, 'declined']);
		expect(previews).toStrictEqual([{
			kind: 'candidate', id: candidate.id, revision: candidate.revision, nextStage: 'declined'
		}]);
		const declined = { ...record, stage: 'declined', revision: record.revision + 1 } satisfies ReviewRecord;
		await refresh(declined);
		await expectReadOnly(declined);
	});
});

describe('Appraisal preview (#1983)', () => {
	it('hands the same appraisal from employee to manager and closes it for both', async () => {
		const { previews, refresh } = renderReview(selfReview);
		await openReview(selfReview);
		expect(screen.queryByRole('option', { name: 'Managers only' })).toBeNull();
		await fireEvent.change(screen.getByLabelText('Who can read your feedback'), {
			target: { value: 'shared' }
		});
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: '  Goals met.  ' } });
		await proposeStage('managerReview', ['managerReview']);
		expect(previews).toStrictEqual([{
			kind: 'appraisal', id: appraisal.id, revision: selfReview.revision, nextStage: 'managerReview',
			feedback: { audience: 'shared', text: 'Goals met.' }
		}]);

		const managerReview = {
			...appraisal, revision: selfReview.revision + 1,
			feedback: [...appraisal.feedback, {
				access: 'granted', authorId: selfReview.viewerId, audience: 'shared', text: 'Goals met.'
			}]
		} satisfies ReviewRecord;
		await refresh(managerReview);
		await openReview(managerReview);
		expect(screen.getByText('Goals met.')).toBeInTheDocument();
		expect(screen.getByText('Discuss next year’s budget.')).toBeInTheDocument();
		expect(screen.getByRole('textbox')).toHaveValue('');
		await proposeStage('completed', ['completed']);
		expect(previews).toHaveLength(2);
		expect(previews[1]).toStrictEqual({
			kind: 'appraisal', id: appraisal.id, revision: managerReview.revision, nextStage: 'completed'
		});

		const completed = {
			...managerReview, stage: 'completed', revision: managerReview.revision + 1
		} satisfies ReviewRecord;
		await refresh(completed);
		await expectReadOnly(completed);
		const employeeCopy = {
			...completed, role: 'employee', viewerId: selfReview.viewerId
		} satisfies ReviewRecord;
		await refresh(employeeCopy);
		await expectReadOnly(employeeCopy);
		expect(screen.getByText('Goals met.')).toBeInTheDocument();
		expect(screen.queryByText('Discuss next year’s budget.')).toBeNull();
	});
});

describe('Review draft bounds outside the stage selector', () => {
	function checkBounds(record: ReviewRecord, allowed: readonly Stage[]) {
		const input = { enabled: true, scope: { ...scope, viewerId: record.viewerId }, records: [record] };
		const { rows } = projectReviews(input);
		expect(rows).toHaveLength(1);
		expect(rows[0].nextStages).toEqual(allowed);
		for (const nextStage of Object.keys(copy.en.stages)) {
			if (allowed.some((stage) => stage === nextStage)) continue;
			const draft = { key: rows[0].key, nextStage, audience: 'private', text: 'Valid note' };
			expect(validateReview(input, draft), `${record.role}: ${record.stage} → ${nextStage}`)
				.toEqual({ ok: false, error: 'invalidStage' });
		}
	}

	it.each(pipeline)('rejects skips, reversals and interviewer changes at $stage', ({ stage, advance }) => {
		checkBounds({ ...candidate, stage }, [advance, 'declined']);
		checkBounds({ ...candidate, stage, role: 'interviewer' }, []);
	});

	it('rejects reopening terminal records and advancing out of turn', () => {
		checkBounds({ ...candidate, stage: 'hired' }, []);
		checkBounds({ ...candidate, stage: 'declined' }, []);
		checkBounds(selfReview, ['managerReview']);
		checkBounds({ ...appraisal, stage: 'selfReview' }, []);
		checkBounds({ ...selfReview, stage: 'managerReview' }, []);
		checkBounds(appraisal, ['completed']);
		checkBounds({ ...appraisal, stage: 'completed' }, []);
	});

	it('allows feedback at the limit without stage permission and rejects one extra character', () => {
		const record = { ...candidate, role: 'interviewer' } satisfies ReviewRecord;
		const input = { enabled: true, scope, records: [record] };
		const [row] = projectReviews(input).rows;
		const draft = { key: row.key, nextStage: '', audience: 'hiringTeam', text: 'x'.repeat(feedbackLimit) };
		expect(validateReview(input, draft)).toStrictEqual({
			ok: true,
			intent: {
				kind: 'candidate', id: candidate.id, revision: candidate.revision,
				feedback: { audience: 'hiringTeam', text: draft.text }
			}
		});
		expect(validateReview(input, { ...draft, text: draft.text + 'x' }))
			.toEqual({ ok: false, error: 'tooLong' });
	});
});
