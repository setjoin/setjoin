import { describe, expect, it } from 'vitest';
import {
	stages, validatePipeline, validateStageChange,
	type CalendarFollowUp, type PipelineInput, type PipelineRecord
} from './pipeline';

const scope = {
	tenantId: 'tenant-a', companyId: 'company-a', userId: 1, authGeneration: 1, capabilityGeneration: 1
};
const record = {
	...scope, access: 'active', id: 'lead-a', title: 'Renewal', kind: 'lead', stage: 'new'
} satisfies PipelineRecord;
const followUp = {
	...scope, access: 'active', recordId: record.id, calendarId: 'sales', eventId: 'call-a',
	title: 'Discovery call', startsAt: '2032-02-29T00:15:00Z'
} satisfies CalendarFollowUp;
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
		for (const invalid of [
			{ tenantId: '' }, { companyId: ' ' }, { tenantId: ' tenant-a' },
			{ userId: 0 }, { userId: 1.5 }, { authGeneration: -1 },
			{ capabilityGeneration: -1 }, { capabilityGeneration: Number.MAX_SAFE_INTEGER + 1 }
		]) {
			const invalidScope = { ...scope, ...invalid };
			expect(validatePipeline({
				enabled: true, scope: invalidScope, record: { ...record, ...invalidScope }
			})).toEqual({ state: 'unavailable' });
		}
	});

	it('withholds both records for missing, mismatched, revoked or malformed CRM data', () => {
		const invalid: Array<PipelineRecord | null> = [
			null, { ...record, tenantId: 'tenant-b' }, { ...record, companyId: 'company-b' },
			{ ...record, userId: 2 }, { ...record, authGeneration: 2 }, { ...record, capabilityGeneration: 2 },
			{ access: 'revoked' }, { ...record, id: '' }, { ...record, title: ' ' },
			{ ...record, kind: 'opportunity' }, { ...record, stage: 'qualified' },
			{ ...record, stage: 'won' }, { ...record, stage: 'unknown' } as unknown as PipelineRecord
		];
		for (const item of invalid) {
			expect(validatePipeline({ ...input, record: item })).toEqual({ state: 'unavailable' });
		}
	});

	it('reads only the access discriminator on a revoked record or event', () => {
		const revoked = new Proxy({ access: 'revoked' } as const, {
			get(item, key) {
				expect(key).toBe('access');
				return item.access;
			}
		});
		expect(validatePipeline({ ...input, record: revoked })).toEqual({ state: 'unavailable' });
		expect(validatePipeline({ ...input, followUp: revoked })).toEqual({
			state: 'ready', title: record.title, stage: 'new', kind: 'lead',
			followUp: { state: 'unavailable' }
		});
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
		const invalid: CalendarFollowUp[] = [
			{ access: 'revoked' }, { ...followUp, companyId: 'company-b' }, { ...followUp, tenantId: 'tenant-b' },
			{ ...followUp, userId: 2 }, { ...followUp, authGeneration: 2 }, { ...followUp, capabilityGeneration: 2 },
			{ ...followUp, recordId: 'lead-b' }, { ...followUp, eventId: '' },
			{ ...followUp, calendarId: ' ' }, { ...followUp, title: '' }
		];
		for (const event of invalid) {
			expect(validatePipeline({ ...input, followUp: event })).toEqual({
				state: 'ready', title: record.title, stage: 'new', kind: 'lead',
				followUp: { state: 'unavailable' }
			});
		}
	});

	it('preserves the first valid HTML calendar year', () => {
		const startsAt = '0001-01-01T00:00:00Z';
		expect(validatePipeline({ ...input, followUp: { ...followUp, startsAt } })).toEqual({
			state: 'ready', title: record.title, stage: 'new', kind: 'lead',
			followUp: { state: 'linked', title: followUp.title, startsAt }
		});
	});

	it.each([
		'0000-01-01T00:00:00Z', '0000-12-31T23:59:59.999Z',
		'2031-02-29T00:15:00Z', '2032-02-29T24:00:00Z', '2032-02-29T10:60:00Z',
		'2032-02-29T00:15:00', '2032-02-29', 'invalid'
	])('rejects ambiguous or invalid Calendar times (%s)', startsAt => {
		expect(validatePipeline({ ...input, followUp: { ...followUp, startsAt } })).toEqual({
			state: 'ready', title: record.title, stage: 'new', kind: 'lead',
			followUp: { state: 'unavailable' }
		});
	});
});
