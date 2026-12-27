// Stage-0 pure synthetic TypeScript ERP boundary model. All evidence is supplied by fixtures.
export const erpCardT36 = Object.freeze({
	card: 'T36',
	enabled: false,
	g0Status: 'no-go',
	liveVerification: 'pending'
} as const)

type Company = Readonly<{ organizationId: string; companyId: string }>
type Target = Company & Readonly<{ partnerId: string; contactId: string; voucherId: string }>
type Actor = Company & Readonly<{
	subjectId: string
	deviceId: string
	role: 'account-manager' | 'auditor'
	membership: 'active' | 'departed'
	membershipRevision: number
	selectionGeneration: number
}>

type Field = 'name' | 'email'
type Permission = Field | 'paymentDetails' | 'personalNotes'
type Entry = Company & Readonly<{
	id: string
	revision: number
	state: 'active' | 'deleted' | 'departed'
	name: string
	email: string
	paymentDetails?: string
	personalNotes?: string
}>

type Action = LiveStep['action'] | 'invalidate' | 'verify-voucher'
type Receipt = Readonly<{
	id: string
	actor: Actor
	target: Target
	action: Action
	asOf: string
	linkRevision: number
}>

// A receipt binds each scoped decision to this actor, device, selection and action.
type Grant = Readonly<{
	receiptId: string
	source: 'partner' | 'contact' | 'voucher'
	recordId: string
	recordRevision: number
	/** Identifies an uninterrupted authorization period. Regrant advances this revision. */
	accessRevision: number
	status: 'active' | 'revoked'
	validFrom: string
	validUntil: string
	fields: readonly Permission[]
}>

type LiveStep = Readonly<{
	partners: readonly Entry[]
	contacts: readonly Entry[]
	partnerGrant: Grant
	contactGrant: Grant
}> & (Readonly<{ action: 'link' | 'amend'; fields: readonly Field[] }> |
	Readonly<{ action: 'inspect' | 'read' | 'unlink' }>)

export type T36Step = Readonly<{
	actor: Actor
	asOf: string
	receipt: Receipt | null
}> & (LiveStep | Readonly<{
	action: 'invalidate'
	reason: 'departure' | 'revocation' | 'rename' | 'deletion'
}> | Readonly<{ action: 'verify-voucher'; voucherGrant: Grant }>)

export type T36Scenario = Readonly<{
	target: Target
	/** Chronological observations of one association, including terminal events. */
	steps: readonly T36Step[]
}>

type View = Readonly<{ id: string; name?: string; email?: string }>
type Pair = Readonly<{ partner: View; contact: View }>
type Selection = Readonly<{
	owner: Actor
	partner: Entry
	contact: Entry
	partnerGrant: Grant
	contactGrant: Grant
}>
type Association = Readonly<{
	fields: readonly Field[]
	original: Pair
}>

type Blocker = 'invalid-input' | 'unauthorized' | 'receipt' | 'records' | 'grant' |
	'fields' | 'stale' | 'lifecycle'

function blocked(reason: Blocker) {
	return Object.freeze({ ...erpCardT36, status: 'blocked' as const, reason })
}

function result(status: 'unlinked' | 'linked' | 'closed', revision: number, pair: Pair | null) {
	return Object.freeze({ ...erpCardT36, status, revision, pair })
}

function verified(voucherId: string, original: Pair) {
	return Object.freeze({ ...erpCardT36, status: 'voucher' as const, voucherId, original })
}

function validId(value: string): boolean {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$/.test(value)
}

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0
}

function validDate(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false
	const date = new Date(value + 'T00:00:00Z')
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value
}

function sameCompany(a: Company, b: Company): boolean {
	return a?.organizationId === b.organizationId && a.companyId === b.companyId
}

function sameActor(a: Actor, b: Actor): boolean {
	return sameCompany(a, b) && a.subjectId === b.subjectId && a.deviceId === b.deviceId &&
		a.role === b.role && a.membership === b.membership &&
		a.membershipRevision === b.membershipRevision && a.selectionGeneration === b.selectionGeneration
}

function authorized(step: T36Step, target: Target): boolean {
	const actor = step.actor
	return sameCompany(actor, target) && validId(actor.subjectId) && validId(actor.deviceId) &&
		actor.membership === 'active' && positive(actor.membershipRevision) &&
		positive(actor.selectionGeneration) && (actor.role === 'account-manager' ||
			(actor.role === 'auditor' && step.action === 'verify-voucher'))
}

function matches(receipt: Receipt, step: T36Step, target: Target, revision: number): boolean {
	return validId(receipt.id) && sameActor(receipt.actor, step.actor) &&
		sameCompany(receipt.target, target) && receipt.target.partnerId === target.partnerId &&
		receipt.target.contactId === target.contactId && receipt.target.voucherId === target.voucherId &&
		receipt.action === step.action && receipt.asOf === step.asOf && receipt.linkRevision === revision
}

// Import observations select by stable ID only. Reject ambiguous inventories in full.
function select(entries: readonly Entry[], company: Company, id: string): Entry | undefined {
	if (!Array.isArray(entries)) return
	const seen = new Set<string>()
	let selected: Entry | undefined
	for (const entry of entries) {
		if (!sameCompany(entry, company) || !validId(entry.id) || seen.has(entry.id) ||
			!positive(entry.revision) || !['active', 'deleted', 'departed'].includes(entry.state) ||
			typeof entry.name !== 'string' || !entry.name.trim() ||
			typeof entry.email !== 'string' || !entry.email.trim()) return
		seen.add(entry.id)
		if (entry.id === id && entry.state === 'active') selected = entry
	}
	return selected
}

const shareable: readonly Field[] = ['name', 'email']
const permissions: readonly Permission[] = [...shareable, 'paymentDetails', 'personalNotes']

function uniqueFields(fields: readonly Permission[], allowed: readonly Permission[]): boolean {
	return Array.isArray(fields) && new Set(fields).size === fields.length &&
		Array.from(fields).every(field => allowed.includes(field))
}

function allows(grant: Grant, receipt: Receipt, source: Grant['source'], id: string, revision: number) {
	return grant?.receiptId === receipt.id && grant.source === source && grant.recordId === id &&
		grant.recordRevision === revision && positive(grant.accessRevision) && grant.status === 'active' &&
		validDate(grant.validFrom) && validDate(grant.validUntil) &&
		grant.validFrom <= receipt.asOf && receipt.asOf < grant.validUntil &&
		uniqueFields(grant.fields, permissions)
}

function continuous(original: Entry, current: Entry, before: Grant, now: Grant): boolean {
	return original.name === current.name && original.email === current.email &&
		before.accessRevision === now.accessRevision && before.recordRevision === now.recordRevision &&
		before.validFrom === now.validFrom && before.validUntil === now.validUntil
}

function project(entry: View, fields: readonly Field[]): View {
	return Object.freeze({
		id: entry.id,
		...(fields.includes('name') && entry.name !== undefined ? { name: entry.name } : {}),
		...(fields.includes('email') && entry.email !== undefined ? { email: entry.email } : {})
	})
}

function pair(partner: View, contact: View, fields: readonly Field[]): Pair {
	return Object.freeze({ partner: project(partner, fields), contact: project(contact, fields) })
}

/** Replay one synthetic link lifetime. Only the last decision may disclose a projection. */
export function modelErpCardT36(scenario: T36Scenario) {
	const target = scenario?.target
	if (!target || ![target.organizationId, target.companyId, target.partnerId, target.contactId,
		target.voucherId].every(validId) || !Array.isArray(scenario.steps) || !scenario.steps.length) {
		return blocked('invalid-input')
	}

	const receipts = new Set<string>()
	let previousDate = ''
	let revision = 0
	let selection: Selection | undefined
	let link: Association | undefined
	let closed = false
	let decision: ReturnType<typeof result | typeof verified> = result('unlinked', 0, null)

	for (const step of scenario.steps as readonly T36Step[]) {
		if (!step || !validDate(step.asOf) || step.asOf < previousDate) return blocked('invalid-input')
		if (!authorized(step, target)) return blocked('unauthorized')
		const receipt = step.receipt
		if (!receipt || !matches(receipt, step, target, revision) || receipts.has(receipt.id)) {
			return blocked('receipt')
		}
		receipts.add(receipt.id)
		previousDate = step.asOf

		if (step.action === 'verify-voucher') {
			if (!link) return blocked('lifecycle')
			// The original voucher stays at revision one, independent of later link revisions.
			if (!allows(step.voucherGrant, receipt, 'voucher', target.voucherId, 1)) return blocked('grant')
			const fields = shareable.filter(field => step.voucherGrant.fields.includes(field))
			decision = verified(target.voucherId, pair(link.original.partner, link.original.contact, fields))
			continue
		}

		if (closed) return blocked('lifecycle')
		if (step.action === 'invalidate') {
			if (!link || !['departure', 'revocation', 'rename', 'deletion'].includes(step.reason)) {
				return blocked('lifecycle')
			}
			closed = true
			decision = result('closed', ++revision, null)
			continue
		}

		const partner = select(step.partners, target, target.partnerId)
		const contact = select(step.contacts, target, target.contactId)
		if (!partner || !contact) return blocked('records')
		const { partnerGrant, contactGrant } = step
		if (!allows(partnerGrant, receipt, 'partner', partner.id, partner.revision) ||
			!allows(contactGrant, receipt, 'contact', contact.id, contact.revision)) return blocked('grant')
		// An explicit choice must still refer to the records and access period inspected.
		selection ??= { owner: step.actor, partner, contact, partnerGrant, contactGrant }
		if (!sameActor(selection.owner, step.actor) ||
			!continuous(selection.partner, partner, selection.partnerGrant, partnerGrant) ||
			!continuous(selection.contact, contact, selection.contactGrant, contactGrant)) return blocked('stale')

		const shared = shareable.filter(field =>
			partnerGrant.fields.includes(field) && contactGrant.fields.includes(field))
		switch (step.action) {
			case 'inspect':
				if (link) return blocked('lifecycle')
				decision = result('unlinked', revision, pair(partner, contact, shared))
				break
			case 'link':
			case 'amend': {
				if (step.action === 'link' && link) return blocked('lifecycle')
				if (step.action === 'amend' && !link) return blocked('lifecycle')
				if (!uniqueFields(step.fields, shared) || !step.fields.length) return blocked('fields')
				const current = pair(partner, contact, step.fields)
				link = { fields: step.fields, original: link?.original ?? current }
				decision = result('linked', ++revision, current)
				break
			}
			case 'read': {
				if (!link) return blocked('lifecycle')
				const selected = link.fields
				decision = result('linked', revision, pair(partner, contact,
					shared.filter(field => selected.includes(field))))
				break
			}
			case 'unlink':
				if (!link) return blocked('lifecycle')
				closed = true
				decision = result('closed', ++revision, null)
				break
			default:
				return blocked('invalid-input')
		}
	}
	return decision
}
