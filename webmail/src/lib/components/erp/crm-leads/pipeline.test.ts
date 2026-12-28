import { describe, expect, it } from 'vitest';
import {
	stages, validatePipeline, validateStageChange,
	type CalendarFollowUp, type PipelineInput, type PipelineRecord
} from './pipeline';

const scope = { tenantId: 'tenant-a', companyId: 'company-a' };
const record: PipelineRecord = {
	...scope, access: 'active', id: 'lead-a', title: 'Renewal', kind: 'lead', stage: 'new'
};
const followUp: CalendarFollowUp = {
	...scope, access: 'active', recordId: record.id, calendarId: 'sales', eventId: 'call-a',
	title: 'Discovery call', startsAt: '2032-02-29T00:15:00Z'
};
const input = { enabled: true, scope, record, followUp };

describe('pipeline stage changes', () => {
	it.each([
		['new', 'qualified'],
		['qualified', 'proposal'],
		['proposal', 'won']
	] as const)('allows only the next stage and loss from %s', (from, next) => {
		for (const target of [...stages, 'unknown', 'constructor', '']) {
			const result = validateStageChange(from, target);
			if (target === from) expect(result).toEqual({ state: 'unchanged' });
			else if (target === next || target === 'lost') expect(result).toEqual({ state: 'valid', target });
			else expect(result).toEqual({ state: 'invalid', expected: next });
		}
	});

	it.each(['won', 'lost'])('cannot reopen or move a %s record', from => {
		for (const target of stages) {
			expect(validateStageChange(from, target)).toEqual({ state: 'closed' });
		}
	});

	it('rejects an unknown source even for a loss', () => {
		expect(validateStageChange('unknown', 'lost')).toEqual({ state: 'unavailable' });
	});
});

describe('CRM preview isolation', () => {
	it('requires explicit enablement before inspecting the record', () => {
		const off = {
			get record(): PipelineRecord { throw new Error('Disabled preview read a record'); }
		};
		expect(validatePipeline(off)).toEqual({ state: 'disabled' });
		expect(validatePipeline({ ...input, enabled: false })).toEqual({ state: 'disabled' });
		expect(validatePipeline({ ...input, enabled: 'true' } as unknown as PipelineInput))
			.toEqual({ state: 'disabled' });
	});

	it('projects only display fields without modifying the inputs', () => {
		const frozen = Object.freeze({
			enabled: true, scope: Object.freeze(scope),
			record: Object.freeze(record), followUp: Object.freeze(followUp)
		});
		expect(validatePipeline(frozen)).toEqual({
			state: 'ready', kind: 'lead', stage: 'new', title: record.title,
			followUp: { state: 'linked', title: followUp.title, startsAt: followUp.startsAt }
		});
	});

	it('requires a valid session scope even when all supplied identifiers agree', () => {
		expect(validatePipeline({ enabled: true, record })).toEqual({ state: 'unavailable' });
		for (const invalid of [{ tenantId: '' }, { companyId: ' ' }, { tenantId: ' tenant-a' }]) {
			const invalidScope = { ...scope, ...invalid };
			expect(validatePipeline({
				enabled: true, scope: invalidScope, record: { ...record, ...invalidScope }
			})).toEqual({ state: 'unavailable' });
		}
	});

	it('withholds both records for missing, mismatched, revoked or malformed CRM data', () => {
		const invalid: Array<PipelineRecord | null> = [
			null, { ...record, tenantId: 'tenant-b' }, { ...record, companyId: 'company-b' },
			{ ...record, access: 'revoked' }, { ...record, id: '' }, { ...record, title: ' ' },
			{ ...record, kind: 'opportunity' }, { ...record, stage: 'qualified' },
			{ ...record, stage: 'won' }, { ...record, stage: 'unknown' } as unknown as PipelineRecord
		];
		for (const item of invalid) {
			expect(validatePipeline({ ...input, record: item })).toEqual({ state: 'unavailable' });
		}
	});

	it('retains the original kind of a lost record and distinguishes an absent binding', () => {
		for (const kind of ['lead', 'opportunity'] as const) {
			expect(validatePipeline({
				enabled: true, scope, record: { ...record, kind, stage: 'lost' }
			})).toEqual({
				state: 'ready', title: record.title, kind, stage: 'lost', followUp: { state: 'none' }
			});
		}
	});

	it('redacts an inaccessible or unrelated Calendar event even with a matching event ID', () => {
		const invalid: Partial<CalendarFollowUp>[] = [
			{ companyId: 'company-b' }, { tenantId: 'tenant-b' }, { recordId: 'lead-b' },
			{ access: 'revoked' }, { eventId: '' }, { calendarId: ' ' }, { title: '' }
		];
		for (const override of invalid) {
			expect(validatePipeline({ ...input, followUp: { ...followUp, ...override } })).toEqual({
				state: 'ready', title: record.title, stage: 'new', kind: 'lead',
				followUp: { state: 'unavailable' }
			});
		}
	});

	it.each([
		'2031-02-29T00:15:00Z', '2032-02-29T24:00:00Z', '2032-02-29T10:60:00Z',
		'2032-02-29T00:15:00', '2032-02-29', 'invalid'
	])('rejects ambiguous or invalid Calendar times (%s)', startsAt => {
		expect(validatePipeline({ ...input, followUp: { ...followUp, startsAt } }))
			.toMatchObject({ state: 'ready', followUp: { state: 'unavailable' } });
	});
});
