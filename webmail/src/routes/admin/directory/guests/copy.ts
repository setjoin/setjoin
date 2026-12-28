import type { Locale } from '$lib/i18n';
import type { GuestBlocker } from './guestLifecycle';

const en = {
	title: 'Guest access preview',
	intro: 'Try different settings for a sample guest. This preview sends no invitations, records no consent and changes no accounts.',
	reset: 'Reset example',
	timing: 'Access period',
	inviteExpiry: 'Invitation expires (UTC)',
	inviteHint: 'The guest must accept the invitation before this time.',
	accountExpiry: 'Account expires (UTC)',
	accountHint: 'Guest access ends at this time, even after acceptance.',
	identity: 'Sample guest',
	external: 'External',
	role: 'Requested role',
	guest: 'Guest',
	member: 'Member',
	showBadge: 'Show the External badge',
	disclosure: 'Archival disclosure',
	notice: 'The host organization archives your messages, files and activity under its retention policy. Authorized administrators may review and export this content.',
	accepted: 'Simulate the guest accepting this disclosure',
	allowed: 'Guest access would be allowed',
	blocked: 'Guest access would be blocked',
	reasons: {
		invalidClock: 'Check the device clock before reviewing access.',
		invalidInviteExpiry: 'Enter a valid invitation expiry date and time.',
		inviteExpired: 'The invitation has expired. Choose a future expiry for the invitation.',
		invalidAccountExpiry: 'Enter a valid account expiry date and time.',
		accountExpired: 'The guest account has expired. Choose a future expiry for the account.',
		guestRoleRequired: 'Select Guest. An invitation cannot grant member permissions.',
		externalBadgeRequired: 'Show the External badge so others can identify the guest.',
		disclosureRequired: 'The guest must accept the archival disclosure.'
	} satisfies Record<GuestBlocker, string>
};

const zh: typeof en = {
	title: '来宾访问预览',
	intro: '您可以使用示例来宾测试不同设置。预览不会发送邀请、记录同意结果或更改任何账户。',
	reset: '重置示例',
	timing: '访问期限',
	inviteExpiry: '邀请到期时间（UTC）',
	inviteHint: '来宾须在此时间之前接受邀请。',
	accountExpiry: '账户到期时间（UTC）',
	accountHint: '即使来宾已接受邀请，访问权限也会在此时终止。',
	identity: '示例来宾',
	external: '外部',
	role: '申请的角色',
	guest: '来宾',
	member: '成员',
	showBadge: '显示“外部”标识',
	disclosure: '归档告知书',
	notice: '邀请您的组织会根据其保留策略归档您的消息、文件和活动记录。经授权的管理员可以查看和导出这些内容。',
	accepted: '模拟来宾已阅读并同意归档告知书',
	allowed: '来宾将获准访问',
	blocked: '来宾将无法访问',
	reasons: {
		invalidClock: '请先检查设备时间，再预览访问权限。',
		invalidInviteExpiry: '请输入有效的邀请到期日期和时间。',
		inviteExpired: '邀请已过期。请将邀请到期时间设为未来的时间。',
		invalidAccountExpiry: '请输入有效的账户到期日期和时间。',
		accountExpired: '来宾账户已过期。请将账户到期时间设为未来的时间。',
		guestRoleRequired: '请选择“来宾”。来宾邀请不能授予成员权限。',
		externalBadgeRequired: '请显示“外部”标识，以便他人识别来宾。',
		disclosureRequired: '来宾须阅读并同意归档告知书。'
	}
};

const de: typeof en = {
	title: 'Vorschau des Gastzugriffs',
	intro: 'Testen Sie die Einstellungen mit einem Beispielgast. Die Vorschau verschickt keine Einladungen, erfasst keine Einwilligung und ändert keine Konten.',
	reset: 'Beispiel zurücksetzen',
	timing: 'Zugriffszeitraum',
	inviteExpiry: 'Einladung läuft ab (UTC)',
	inviteHint: 'Der Gast muss die Einladung vor diesem Zeitpunkt annehmen.',
	accountExpiry: 'Konto läuft ab (UTC)',
	accountHint: 'Der Zugriff endet zu diesem Zeitpunkt, auch wenn der Gast die Einladung angenommen hat.',
	identity: 'Beispielgast',
	external: 'Extern',
	role: 'Angeforderte Rolle',
	guest: 'Gast',
	member: 'Mitglied',
	showBadge: 'Kennzeichnung „Extern“ anzeigen',
	disclosure: 'Hinweis zur Archivierung',
	notice: 'Die einladende Organisation archiviert Ihre Nachrichten, Dateien und Aktivitäten gemäß ihrer Aufbewahrungsrichtlinie. Befugte Administratoren können diese Inhalte einsehen und exportieren.',
	accepted: 'Simulieren, dass der Gast der Archivierung zugestimmt hat',
	allowed: 'Der Gast hätte Zugriff',
	blocked: 'Der Gast hätte keinen Zugriff',
	reasons: {
		invalidClock: 'Prüfen Sie vor der Vorschau die Systemzeit.',
		invalidInviteExpiry: 'Geben Sie ein gültiges Ablaufdatum mit Uhrzeit für die Einladung ein.',
		inviteExpired: 'Die Einladung ist abgelaufen. Wählen Sie einen späteren Zeitpunkt in der Zukunft.',
		invalidAccountExpiry: 'Geben Sie ein gültiges Ablaufdatum mit Uhrzeit für das Konto ein.',
		accountExpired: 'Das Gastkonto ist abgelaufen. Wählen Sie einen neuen Ablaufzeitpunkt in der Zukunft.',
		guestRoleRequired: 'Wählen Sie „Gast“. Eine Gasteinladung darf keine Mitgliedsrechte gewähren.',
		externalBadgeRequired: 'Zeigen Sie die Kennzeichnung „Extern“ an, damit andere den Gast erkennen.',
		disclosureRequired: 'Der Gast muss dem Hinweis zur Archivierung zustimmen.'
	}
};

export const copy = { en, zh, de } satisfies Record<Locale, typeof en>;
