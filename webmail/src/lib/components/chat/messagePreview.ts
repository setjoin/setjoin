import { SvelteSet } from 'svelte/reactivity';
import type { ChatMessage, ChatSearchFilters } from '$lib/chat/api';
import { t } from '$lib/i18n';

export function validateSearchPage(rows: readonly Pick<ChatMessage, 'messageId' | 'channelId' | 'seq' | 'authorId'>[], filters: ChatSearchFilters): void {
	if (!Array.isArray(rows)) throw new Error('Invalid search page');
	const seen = new SvelteSet<number>();
	for (const row of rows) {
		if (!row || !Number.isSafeInteger(row.messageId) || row.messageId < 1 || seen.has(row.messageId) ||
			!Number.isSafeInteger(row.channelId) || row.channelId < 1 || !Number.isSafeInteger(row.seq) || row.seq < 1 ||
			(filters.in != null && row.channelId !== filters.in) ||
			(filters.from != null && row.authorId !== filters.from) ||
			(filters.before != null && row.messageId >= filters.before)) throw new Error('Invalid search result');
		seen.add(row.messageId);
	}
}

export function snippet(message: ChatMessage): string {
	if (message.deletedAt != null) return t('chat.row.deleted');
	if (message.spamQuarantined) {
		return t('chat.row.quarantineWarning', { domain: message.federatedSenderAddr?.split('@')[1] ?? '' });
	}
	return message.body || (message.msgType === 'voice' ? t('chat.list.voiceMessage') : '');
}
