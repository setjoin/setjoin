// Public (unauthenticated) booking client — /api/public/booking/*. The FIRST
// unauth app surface: no session/JMAP fetch ever happens from these pages, so
// every call here passes loginRedirect: null (there is no login to redirect
// to on this surface, and there never should be a 401 from it).

import { SvelteDate } from 'svelte/reactivity';
import { httpRequest, problemFromResponse } from '$lib/http';

export interface PublicBookingQuestion {
	id: string;
	label: string;
	required: boolean;
}

export interface PublicBookingMeta {
	slug: string;
	title: string;
	description: string;
	durationMinutes: number;
	timezone: string;
	questions: PublicBookingQuestion[];
	ownerName: string;
}

export interface BookingSlot {
	start: string; // ISO instant
	end: string;
}

export class BookingNotFoundError extends Error {}
export class BookingSlotGoneError extends Error {}
export class BookingTokenInvalidError extends Error {}

function invalidResponse() {
	return new Error('Unexpected public booking response');
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function slugSegment(slug: string): string {
	// The URL parser resolves dot segments even after encodeURIComponent.
	if (!slug || slug === '.' || slug === '..') throw new BookingNotFoundError();
	return encodeURIComponent(slug);
}

async function bookingRequest(path: string, body?: BookRequest | { token: string }): Promise<unknown> {
	const response = await httpRequest(`/api/public/booking/${path}`, {
		loginRedirect: null,
		allowStatuses: [404, 409],
		...(body && {
			method: 'POST',
			headers: { 'content-type': 'application/json' },
			body: JSON.stringify(body)
		})
	});
	if (response.status === 404) throw new BookingNotFoundError();
	if (response.status === 409) {
		// Confirmation can fail for either reason. Only the reducer's code
		// distinguishes a lost slot from an expired link.
		const problem = await problemFromResponse(response);
		if (problem.code === 'BZ136' || (body && 'start' in body)) throw new BookingSlotGoneError();
		if (problem.code === 'BZ137') throw new BookingTokenInvalidError();
		throw problem;
	}
	if (response.status !== 200) throw invalidResponse();
	return response.json();
}

export async function getBookingPage(slug: string): Promise<PublicBookingMeta> {
	const data = await bookingRequest(slugSegment(slug));
	if (!isRecord(data) || data.slug !== slug.toLowerCase() || typeof data.title !== 'string' ||
		typeof data.ownerName !== 'string' || typeof data.durationMinutes !== 'number' ||
		typeof data.timezone !== 'string' || !data.timezone ||
		(data.description !== null && typeof data.description !== 'string') ||
		!Array.isArray(data.questions) || !data.questions.every((q: unknown) =>
			isRecord(q) && typeof q.id === 'string' && typeof q.label === 'string' && typeof q.required === 'boolean'
		)) throw invalidResponse();
	return {
		slug: data.slug, title: data.title, ownerName: data.ownerName, description: data.description ?? '',
		durationMinutes: data.durationMinutes, timezone: data.timezone, questions: data.questions
	};
}

function slotInstant(value: unknown): number {
	// Date.parse alone interprets missing offsets locally and rolls invalid dates forward.
	if (typeof value !== 'string' ||
		!/^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d(?::[0-5]\d(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})$/i.test(value)) {
		return NaN;
	}
	const instant = Date.parse(value);
	if (!Number.isFinite(instant)) return NaN;
	const day = value.slice(0, 10);
	return new SvelteDate(day + 'T00:00:00Z').toISOString().slice(0, 10) === day ? instant : NaN;
}

export async function getBookingSlots(slug: string, from: string, to: string): Promise<BookingSlot[]> {
	const data = await bookingRequest(
		`${slugSegment(slug)}/slots?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`
	);
	if (!Array.isArray(data) || !data.every((s: unknown) =>
		isRecord(s) && slotInstant(s.end) > slotInstant(s.start)
	)) throw invalidResponse();
	return data;
}

export interface BookRequest {
	start: string;
	email: string;
	name: string;
	answers: Record<string, string>;
	website: string; // honeypot — always empty from a real browser
}

export async function submitBooking(slug: string, req: BookRequest): Promise<void> {
	const data = await bookingRequest(`${slugSegment(slug)}/book`, req);
	if (!isRecord(data) || data.ok !== true || data.verificationSent !== true) throw invalidResponse();
}

export interface ConfirmResult {
	ok: boolean;
	cancelToken?: string;
}

export async function confirmBooking(token: string): Promise<ConfirmResult> {
	const data = await bookingRequest('confirm', { token });
	if (!isRecord(data) || data.ok !== true) throw invalidResponse();
	return typeof data.cancelToken === 'string' && data.cancelToken.trim()
		? { ok: true, cancelToken: data.cancelToken }
		: { ok: true };
}

export async function cancelBooking(token: string): Promise<void> {
	const data = await bookingRequest('cancel', { token });
	if (!isRecord(data) || data.cancelled !== true) throw invalidResponse();
}
