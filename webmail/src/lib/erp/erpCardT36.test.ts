import { describe, expect, it } from 'vitest'
import { erpCardT36, modelErpCardT36, type T36Scenario, type T36Step } from './erpCardT36'

const company = { organizationId: 'org-a', companyId: 'company-a' } as const
const target = { ...company, partnerId: 'partner-a', contactId: 'contact-b', voucherId: 'voucher-a' }
const manager = {
	...company, subjectId: 'manager-a', deviceId: 'device-a', role: 'account-manager',
	membership: 'active', membershipRevision: 4, selectionGeneration: 7
} as const
const auditor = {
	...manager, subjectId: 'auditor-b', deviceId: 'device-b', role: 'auditor', membershipRevision: 2
} as const
const asOf = '2024-06-15'
const common = {
	...company, revision: 3, state: 'active' as const, name: 'Example Twin', email: 'twin@example.invalid'
}
const partner = { ...common, id: 'partner-a', paymentDetails: 'restricted payment fixture' }
const contact = { ...common, id: 'contact-b', personalNotes: 'private note fixture' }
const partners = [partner, { ...partner, id: 'partner-b' }]
const contacts = [{ ...contact, id: 'contact-a' }, contact]
const permission = {
	status: 'active', validFrom: '2024-01-01', validUntil: '2024-07-01', accessRevision: 5,
	fields: ['name', 'email', 'paymentDetails', 'personalNotes']
} as const

function evidence(action: T36Step['action'], linkRevision: number, actor: T36Step['actor'] = manager,
	selection: T36Scenario['target'] = target) {
	const receipt = { id: action + '-' + linkRevision, action, linkRevision, actor, asOf, target: selection }
	return { actor, asOf, receipt } as const
}

function live<A extends 'inspect' | 'link' | 'amend' | 'read' | 'unlink'>(
	action: A, revision: number, selection: T36Scenario['target'] = target
) {
	const proof = evidence(action, revision, manager, selection)
	const grant = { ...permission, receiptId: proof.receipt.id, recordRevision: common.revision }
	return {
		...proof, action, partners, contacts,
		partnerGrant: { ...grant, source: 'partner', recordId: selection.partnerId },
		contactGrant: { ...grant, source: 'contact', recordId: selection.contactId }
	} as const
}

const inspect = live('inspect', 0)
const link = { ...live('link', 0), fields: ['name', 'email'] } as const
const read = live('read', 1)
const amend = { ...live('amend', 1), fields: ['name'] } as const
const unlink = live('unlink', 1)
const invalidate = { ...evidence('invalidate', 1), action: 'invalidate', reason: 'revocation' } as const
const proof = evidence('verify-voucher', 2, auditor)
const verify = {
	...proof, action: 'verify-voucher',
	voucherGrant: {
		...permission, receiptId: proof.receipt.id, source: 'voucher', recordId: target.voucherId,
		recordRevision: 1, fields: ['name']
	}
} as const
const names = {
	partner: { id: partner.id, name: common.name }, contact: { id: contact.id, name: common.name }
}
const original = {
	partner: { ...names.partner, email: common.email }, contact: { ...names.contact, email: common.email }
}

function replay(...steps: readonly T36Step[]) {
	return modelErpCardT36({ target, steps })
}

function denied(...steps: readonly T36Step[]) {
	const outcome = replay(...steps)
	if (outcome.status !== 'blocked') throw new Error('Expected a blocked decision')
	expect(outcome).toStrictEqual({ ...erpCardT36, status: 'blocked', reason: outcome.reason })
	expect(Object.isFrozen(outcome)).toBe(true)
}

describe('T36.AC1 explicit identity', () => {
	it('keeps matching imports separate and requires an explicit link', () => {
		expect(erpCardT36).toStrictEqual({
			card: 'T36', enabled: false, g0Status: 'no-go', liveVerification: 'pending'
		})
		expect(Object.isFrozen(erpCardT36)).toBe(true)
		expect(replay(inspect)).toStrictEqual({ ...erpCardT36, status: 'unlinked', revision: 0, pair: original })
		denied(inspect, live('read', 0))
		expect(replay(inspect, link)).toStrictEqual({ ...erpCardT36, status: 'linked', revision: 1, pair: original })

		const other = { ...target, partnerId: 'partner-b', contactId: 'contact-a' }
		expect(modelErpCardT36({ target: other, steps: [live('inspect', 0, other)] })).toMatchObject({
			status: 'unlinked', pair: { partner: { id: 'partner-b' }, contact: { id: 'contact-a' } }
		})
	})

	it('does not infer identity from differing names or emails either', () => {
		const different = { ...contact, name: 'Example Contact', email: 'other@example.invalid' }
		expect(replay({ ...link, contacts: [different] })).toMatchObject({
			status: 'linked', pair: { partner: original.partner, contact: {
				id: contact.id, name: different.name, email: different.email
			} }
		})
	})

	it('rejects missing, duplicate, contradictory and misbound records', () => {
		denied({ ...link, contacts: contacts.slice(0, 1) })
		denied({ ...link, partners: [partner, partner] })
		denied({ ...link, contacts: [contact, { ...contact, state: 'deleted' }] })
		denied({ ...link, partners: [{ ...partner, companyId: 'company-b' }] })
		denied({ ...link, contactGrant: { ...link.contactGrant, recordId: 'contact-a' } })
		denied({ ...link, partnerGrant: { ...link.partnerGrant, source: 'contact' } })
		denied(inspect, { ...link, contacts: [{ ...contact, email: 'changed@example.invalid' }] })
		denied(inspect, { ...link, contactGrant: { ...link.contactGrant, accessRevision: 4 } })
		denied(link, { ...live('link', 1), fields: ['name'] })
	})
})

describe('T36.AC2 mutual field visibility', () => {
	it('intersects both current decisions and never copies payment details or personal notes', () => {
		expect(replay(link, read)).toStrictEqual({ ...erpCardT36, status: 'linked', revision: 1, pair: original })
		for (const side of ['partnerGrant', 'contactGrant'] as const) {
			const limited = { ...read[side], fields: ['name', 'paymentDetails', 'personalNotes'] } as const
			expect(replay(link, { ...read, [side]: limited })).toStrictEqual({
				...erpCardT36, status: 'linked', revision: 1, pair: names
			})
		}
		denied({ ...link, contactGrant: { ...link.contactGrant, fields: ['name'] } })
		denied({ ...link, partnerGrant: { ...link.partnerGrant, fields: [] } })
		denied({ ...link, fields: ['paymentDetails'] } as unknown as T36Step)
		denied({ ...link, fields: ['personalNotes'] } as unknown as T36Step)
		denied({ ...link, fields: ['email', 'email'] })
		denied({ ...link, partnerGrant: { ...link.partnerGrant, fields: ['name', 'name'] } })
	})

	it('amends the selected fields without rewriting the original voucher', () => {
		expect(replay(link, amend, live('read', 2))).toStrictEqual({
			...erpCardT36, status: 'linked', revision: 2, pair: names
		})
		denied(link, amend, read)
		expect(replay(link, amend, { ...verify, voucherGrant: { ...verify.voucherGrant, fields: permission.fields } }))
			.toStrictEqual({ ...erpCardT36, status: 'voucher', voucherId: target.voucherId, original })
	})

	it('returns detached frozen projections without freezing or modifying fixtures', () => {
		const source = { ...partner }
		const fields: ('name' | 'email')[] = ['name', 'email']
		const input = { ...link, partners: [source], fields }
		const outcome = replay(input)
		if (outcome.status !== 'linked' || !outcome.pair) throw new Error('Expected a synthetic link')
		expect(source).toStrictEqual(partner)
		expect(fields).toStrictEqual(['name', 'email'])
		expect(Object.isFrozen(input)).toBe(false)
		expect(Object.isFrozen(input.partners)).toBe(false)
		source.name = 'Renamed fixture'
		fields.pop()
		expect(outcome.pair).toStrictEqual(original)
		for (const value of [outcome, outcome.pair, outcome.pair.partner, outcome.pair.contact]) {
			expect(Object.isFrozen(value)).toBe(true)
		}
	})
})

describe('T36.AC3 terminal association and current voucher access', () => {
	it('disconnects explicitly and rejects replay or regrant', () => {
		expect(replay(link, unlink)).toStrictEqual({ ...erpCardT36, status: 'closed', revision: 2, pair: null })
		denied(link, unlink, live('read', 2))
		denied(link, unlink, { ...live('link', 2), fields: ['name'] })
		denied(link, { ...read, contactGrant: { ...read.contactGrant, accessRevision: 6 } })
		denied(link, { ...read, partners: [{ ...partner, name: 'Renamed fixture' }] })
		denied(link, { ...read, contacts: [{ ...contact, state: 'deleted' }] })
		denied(link, { ...read, partners: [{ ...partner, state: 'departed' }] })
		denied(link, { ...read, partners: [{ ...partner, revision: 4 }],
			partnerGrant: { ...read.partnerGrant, recordRevision: 4 } })
	})

	for (const reason of ['departure', 'revocation', 'rename', 'deletion'] as const) {
		it('preserves an independently authorized original after ' + reason, () => {
			const event = { ...invalidate, reason }
			expect(replay(link, event)).toMatchObject({ status: 'closed', pair: null })
			const outcome = replay(link, event, verify)
			expect(outcome).toStrictEqual({
				...erpCardT36, status: 'voucher', voucherId: target.voucherId, original: names
			})
			if (outcome.status !== 'voucher') throw new Error('Expected a synthetic voucher')
			for (const value of [outcome, outcome.original, outcome.original.partner, outcome.original.contact]) {
				expect(Object.isFrozen(value)).toBe(true)
			}
			const fresh = live('read', 2)
			denied(link, event, verify, { ...fresh, contactGrant: { ...fresh.contactGrant, accessRevision: 6 } })
		})
	}

	it('rejects missing, stale or misdirected evidence from a second account', () => {
		denied(link, unlink, { ...verify, receipt: null })
		denied(link, unlink, { ...verify, actor: { ...auditor, membership: 'departed' } })
		denied(link, unlink, { ...verify, actor: { ...auditor, subjectId: manager.subjectId } })
		denied(link, unlink, { ...verify, voucherGrant: { ...verify.voucherGrant, status: 'revoked' } })
		denied(link, unlink, { ...verify, voucherGrant: { ...verify.voucherGrant, validUntil: asOf } })
		denied(link, unlink, { ...verify, voucherGrant: { ...verify.voucherGrant, recordId: 'voucher-b' } })
		denied(link, unlink, { ...verify, voucherGrant: { ...verify.voucherGrant, recordRevision: 2 } })
		denied(link, unlink, { ...verify, voucherGrant: { ...verify.voucherGrant, source: 'partner' } })
	})
})

describe('T36 fail-closed evidence', () => {
	it('checks scope, device, action, freshness and single-use receipts', () => {
		denied()
		denied({ ...link, receipt: null })
		denied({ ...link, ...evidence('link', 0, auditor) })
		denied({ ...link, ...evidence('link', 0, { ...manager, companyId: 'company-b' }) })
		denied({ ...link, ...evidence('link', 0, { ...manager, organizationId: 'org-b' }) })
		denied({ ...link, actor: { ...manager, deviceId: 'device-b' } })
		denied({ ...link, actor: { ...manager, membershipRevision: 5 } })
		denied({ ...link, actor: { ...manager, selectionGeneration: 8 } })
		denied({ ...link, receipt: { ...link.receipt, action: 'inspect' } })
		denied({ ...link, receipt: { ...link.receipt, target: { ...target, contactId: 'contact-a' } } })
		denied({ ...link, partnerGrant: { ...link.partnerGrant, receiptId: 'other' } })
		denied({ ...link, contactGrant: { ...link.contactGrant, recordRevision: 2 } })
		denied(link, read, read)
		denied(link, { ...read, ...evidence('read', 1, { ...manager, membershipRevision: 5 }) })
		denied(link, { ...read, ...evidence('read', 1, { ...manager, subjectId: 'manager-b' }) })
	})

	it('requires real dates and current grants on both sides', () => {
		denied({ ...link, asOf: '2024-02-30', receipt: { ...link.receipt, asOf: '2024-02-30' } })
		denied(link, { ...read, asOf: '2024-06-14', receipt: { ...read.receipt, asOf: '2024-06-14' } })
		for (const side of ['partnerGrant', 'contactGrant'] as const) {
			for (const change of [{ status: 'revoked' }, { validUntil: asOf }, { validFrom: '2024-06-16' },
				{ validUntil: '2024-06-31' }] as const) {
				denied({ ...link, [side]: { ...link[side], ...change } })
			}
		}
	})

	it('rejects invalid identifiers and unsafe revisions', () => {
		for (const id of ['', ' ', 'bad id', 'a\nb', 'x'.repeat(97)]) {
			const invalid = { ...target, partnerId: id }
			expect(modelErpCardT36({ target: invalid, steps: [live('inspect', 0, invalid)] }))
				.toMatchObject({ status: 'blocked', reason: 'invalid-input' })
			denied({ ...link, ...evidence('link', 0, { ...manager, subjectId: id }) })
			denied({ ...link, receipt: { ...link.receipt, id } })
		}
		for (const value of [NaN, Infinity, -Infinity, 0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
			denied({ ...link, ...evidence('link', 0, { ...manager, membershipRevision: value }) })
			denied({ ...link, ...evidence('link', 0, { ...manager, selectionGeneration: value }) })
			denied({ ...link, partnerGrant: { ...link.partnerGrant, accessRevision: value } })
			denied({ ...link, contacts: [{ ...contact, revision: value }] })
		}
	})

	it('rejects unknown runtime enums even when the fixture repeats them', () => {
		const actor = { ...manager, role: 'unknown' }
		for (const invalid of [
			{ ...link, actor, receipt: { ...link.receipt, actor } },
			{ ...link, action: 'merge', receipt: { ...link.receipt, action: 'merge' } },
			{ ...link, contacts: [{ ...contact, state: 'unknown' }] },
			{ ...link, partnerGrant: { ...link.partnerGrant, status: 'unknown' } },
			{ ...link, contactGrant: { ...link.contactGrant, fields: ['name', 'email', 'unknown'] } }
		]) denied(invalid as unknown as T36Step)
		denied(link, { ...invalidate, reason: 'unknown' } as unknown as T36Step)
	})
})
