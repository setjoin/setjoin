import type { ChatMessage } from '$lib/chat/api';
import { t } from '$lib/i18n';

export function snippet(message: ChatMessage): string {
	if (message.deletedAt != null) return t('chat.row.deleted');
	if (message.spamQuarantined) {
		return t('chat.row.quarantineWarning', { domain: message.federatedSenderAddr?.split('@')[1] ?? '' });
	}
	return message.body || (message.msgType === 'voice' ? t('chat.list.voiceMessage') : '');
}
