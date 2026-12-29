import { t } from '$lib/i18n';

// Match notes_category_normalize_one for both capture and filtering.
// HTML maxlength would truncate valid input by counting raw UTF-16 units.
export function quickCategory(raw: string) {
	const value = raw.normalize('NFC').replace(/[ \t\r\n\f\v]+/g, ' ').replace(/^ | $/g, '');
	if (value.includes('\0') || /\p{Cs}/u.test(value)) return { value, error: t('notes.invalidCategory') };
	// A code point takes at most two UTF-16 units. Bound the temporary array on large pastes.
	if (value.length > 2 * 64 || [...value].length > 64) return { value, error: t('notes.categoryTooLong') };
	return { value };
}
