// The server resolves the authenticated owner's primary mailbox for
// /api/booking/pages. A list 404 hides the disabled feature.
// A missing page on a write is a refusal and must keep its draft intact.

import { httpRequest, problemFromResponse } from '$lib/http';

export interface BookingQuestion {
	id: string;
	label: string;
	required: boolean;
}

export interface BookingAvailabilityWindow {
	dow: number; // 0=Sun..6=Sat
	start: string; // "HH:MM", page-local time
	end: string;
}

export interface BookingPage {
	id?: string;
	slug: string;
	title: string;
	description: string;
	durationMinutes: number;
	bufferMinutes: number;
	maxPerDay: number;
	minNoticeMinutes: number;
	maxAdvanceDays: number;
	availability: BookingAvailabilityWindow[];
	questions: BookingQuestion[];
	timezone: string;
	enabled: boolean;
}

export class BookingFeatureOffError extends Error {}

function pageId(value: unknown): value is string {
	return typeof value === 'string' && /^[1-9]\d*$/.test(value);
}

// Response-shape guard for listBookingPages: the gateway is same-origin and
// first-party, but this boundary validates the JSON instead of a blind cast so
// a regressed response surfaces as a calm request error, never as undefined
// field access downstream (stores/UI read these fields directly).
function isBookingAvailability(v: unknown): v is BookingAvailabilityWindow {
	if (typeof v !== 'object' || v === null) return false;
	const a = v as Partial<BookingAvailabilityWindow>;
	return (
		typeof a.dow === 'number' && Number.isInteger(a.dow) && a.dow >= 0 && a.dow <= 6 &&
		typeof a.start === 'string' &&
		typeof a.end === 'string'
	);
}

function isBookingQuestion(v: unknown): v is BookingQuestion {
	if (typeof v !== 'object' || v === null) return false;
	const q = v as Partial<BookingQuestion>;
	return typeof q.id === 'string' && typeof q.label === 'string' && typeof q.required === 'boolean';
}

function isBookingPage(v: unknown): v is BookingPage {
	if (typeof v !== 'object' || v === null) return false;
	const p = v as Partial<BookingPage>;
	return (
		pageId(p.id) && typeof p.slug === 'string' &&
		typeof p.title === 'string' &&
		typeof p.description === 'string' &&
		typeof p.durationMinutes === 'number' &&
		typeof p.bufferMinutes === 'number' &&
		typeof p.maxPerDay === 'number' &&
		typeof p.minNoticeMinutes === 'number' &&
		typeof p.maxAdvanceDays === 'number' &&
		Array.isArray(p.availability) &&
		p.availability.every(isBookingAvailability) &&
		Array.isArray(p.questions) &&
		p.questions.every(isBookingQuestion) &&
		typeof p.timezone === 'string' &&
		typeof p.enabled === 'boolean'
	);
}

function parseBookingPages(body: unknown): BookingPage[] {
	if (Array.isArray(body)) {
		const pages = body.map((p: unknown) =>
			p && typeof p === 'object' && 'description' in p && p.description === null
				? { ...p, description: '' } : p
		);
		if (pages.every(isBookingPage)) return pages;
	}
	throw new Error('Booking request failed (unexpected response)');
}

export async function listBookingPages(signal?: AbortSignal): Promise<BookingPage[]> {
	const res = await httpRequest('/api/booking/pages', {
		method: 'GET', signal, allowStatuses: [404], onError: problemFromResponse
	});
	if (res.status === 404) throw new BookingFeatureOffError();
	if (res.status !== 200) throw new Error('Booking request failed (unexpected response)');
	return parseBookingPages(await res.json());
}

export async function upsertBookingPage(page: Partial<BookingPage> & { slug: string; title: string }): Promise<{ id: string }> {
	const id = page.id;
	if (id !== undefined && !pageId(id)) throw new TypeError('Invalid booking page ID');
	const res = await httpRequest('/api/booking/pages', {
		method: 'PUT',
		headers: { 'content-type': 'application/json' },
		body: JSON.stringify(page),
		onError: problemFromResponse
	});
	const data: unknown = await res.json();
	if (res.status !== 200 || !data || typeof data !== 'object' || !('id' in data) ||
		!pageId(data.id) || (id !== undefined && data.id !== id)) {
		throw new Error('Unconfirmed booking page save');
	}
	return { id: data.id };
}

export async function deleteBookingPage(id: string): Promise<void> {
	if (!pageId(id)) throw new TypeError('Invalid booking page ID');
	const res = await httpRequest(`/api/booking/pages?id=${encodeURIComponent(id)}`, {
		method: 'DELETE',
		onError: problemFromResponse
	});
	if (res.status !== 200 && res.status !== 204) throw new Error('Unconfirmed booking page deletion');
}
