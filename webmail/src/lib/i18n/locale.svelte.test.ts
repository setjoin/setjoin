import { flushSync } from 'svelte';
import { expect, it } from 'vitest';
import { formatNumber, meta, setLocale } from './index';

it('updates metadata and formatted numbers without a translation lookup or remount', () => {
	setLocale('en');
	const languages: string[] = [];
	const amounts: string[] = [];
	const dispose = $effect.root(() => {
		$effect(() => { languages.push(meta().code); });
		$effect(() => { amounts.push(formatNumber(1234.5)); });
	});
	try {
		flushSync();
		setLocale('de');
		flushSync();
		expect(languages).toEqual(['en', 'de']);
		expect(amounts).toEqual(['1,234.5', '1.234,5']);
	} finally {
		dispose();
		setLocale('en');
	}
});
