import type { Locale } from '$lib/i18n';
import type { Blocker, Mechanism, Protocol, Scenario } from './authProfiles';

type ProfileCopy = {
	title: string;
	preview: string;
	intro: string;
	policy: string;
	scenario: string;
	scenarios: Record<Scenario, string>;
	snapshot: string;
	results: string;
	protocol: string;
	transport: string;
	expires: string;
	generation: string;
	generationHint: string;
	result: string;
	passed: string;
	blocked: string;
	plaintext: string;
	unavailable: string;
	protocols: Record<Protocol, string>;
	mechanisms: Record<Mechanism, string>;
	blockers: Record<Blocker, string>;
};

const protocols = {
	autodiscover: 'Autodiscover',
	ews: 'EWS',
	mapi: 'MAPI/HTTP',
	eas: 'ActiveSync',
	oab: 'OAB',
	nspi: 'NSPI',
	submission: 'SMTP submission'
};
const mechanisms = { bearer: 'OAuth 2.0 Bearer', negotiate: 'Negotiate', basic: 'Basic' };
export const tlsLabel = 'TLS';

export const copy = {
	en: {
		title: 'Exchange authentication profiles',
		preview: 'Preview',
		intro: 'Compare sample profiles. This preview does not read or change your server settings.',
		policy: 'Plaintext authentication is blocked. AUTH requires verified TLS 1.2 or later with an approved AEAD cipher and a valid certificate.',
		scenario: 'Sample scenario',
		scenarios: {
			mixed: 'Mixed profiles',
			corrected: 'After corrections',
			plaintext: 'Plaintext connections'
		},
		snapshot: 'Sample date (UTC)',
		results: 'Qualification by protocol',
		protocol: 'Protocol and method',
		transport: 'TLS and cipher',
		expires: 'Certificate expiry',
		generation: 'Revocation generation',
		generationHint: 'The session generation must match the current revocation generation. Each row shows session / current.',
		result: 'Result',
		passed: 'Passed',
		blocked: 'Blocked',
		plaintext: 'Plaintext',
		unavailable: 'Unavailable',
		protocols,
		mechanisms,
		blockers: {
			plaintext: 'Establish TLS before sending credentials.',
			authBeforeTls: 'AUTH occurred before TLS. Complete the handshake first.',
			unverified: 'Verify the TLS connection.',
			tlsVersion: 'Use TLS 1.2 or 1.3.',
			cipher: 'Use an approved AEAD cipher for this TLS version.',
			certificateUnknown: 'Certificate validity could not be confirmed.',
			certificateExpired: 'Certificate expired. Renew it before retrying.',
			generationUnknown: 'Generation data is missing or invalid.',
			generationMismatch: 'Generations differ. Start a new session.',
			basicDisabled: 'The tenant has not enabled Basic. Use OAuth 2.0.'
		}
	},
	zh: {
		title: 'Exchange 身份验证配置',
		preview: '预览',
		intro: '您可以比较不同的示例配置。此预览不会读取或更改您的服务器设置。',
		policy: '禁止明文身份验证。执行 AUTH 前，必须先建立经过验证的 TLS 1.2 或更高版本的连接，并使用获准的 AEAD 密码套件和有效证书。',
		scenario: '示例场景',
		scenarios: {
			mixed: '混合配置',
			corrected: '修正后的配置',
			plaintext: '明文连接'
		},
		snapshot: '示例日期（UTC）',
		results: '各协议的检查结果',
		protocol: '协议与验证方式',
		transport: 'TLS 与密码套件',
		expires: '证书到期日',
		generation: '撤销代次',
		generationHint: '会话代次必须与当前撤销代次一致。每行依次显示会话代次和当前撤销代次，以斜杠分隔。',
		result: '结果',
		passed: '已通过',
		blocked: '已阻止',
		plaintext: '明文',
		unavailable: '不可用',
		protocols: { ...protocols, submission: 'SMTP 提交' },
		mechanisms: { ...mechanisms, basic: '基本身份验证' },
		blockers: {
			plaintext: '请先建立 TLS 连接，再发送凭据。',
			authBeforeTls: '在建立 TLS 连接前已执行 AUTH。请先完成 TLS 握手。',
			unverified: '请验证 TLS 连接。',
			tlsVersion: '请使用 TLS 1.2 或 1.3。',
			cipher: '请选择此 TLS 版本获准使用的 AEAD 密码套件。',
			certificateUnknown: '无法确认证书是否有效。',
			certificateExpired: '证书已过期。请续订证书后重试。',
			generationUnknown: '代次数据缺失或无效。',
			generationMismatch: '代次不一致。请重新建立会话。',
			basicDisabled: '租户未启用基本身份验证。请使用 OAuth 2.0。'
		}
	},
	de: {
		title: 'Exchange-Authentifizierungsprofile',
		preview: 'Vorschau',
		intro: 'Vergleichen Sie Beispielprofile. Diese Vorschau liest oder ändert Ihre Servereinstellungen nicht.',
		policy: 'Die Authentifizierung im Klartext ist gesperrt. AUTH erfordert eine verifizierte Verbindung ab TLS 1.2 mit einer zugelassenen AEAD-Cipher-Suite und einem gültigen Zertifikat.',
		scenario: 'Beispielszenario',
		scenarios: {
			mixed: 'Gemischte Profile',
			corrected: 'Nach der Korrektur',
			plaintext: 'Klartextverbindungen'
		},
		snapshot: 'Beispieldatum (UTC)',
		results: 'Prüfergebnisse je Protokoll',
		protocol: 'Protokoll und Verfahren',
		transport: 'TLS und Cipher-Suite',
		expires: 'Zertifikatsablauf',
		generation: 'Widerrufsgeneration',
		generationHint: 'Die Sitzungsgeneration muss der aktuellen Widerrufsgeneration entsprechen. Jede Zeile zeigt beide Werte in der Reihenfolge Sitzung / aktuell.',
		result: 'Ergebnis',
		passed: 'Bestanden',
		blocked: 'Gesperrt',
		plaintext: 'Klartext',
		unavailable: 'Nicht verfügbar',
		protocols: { ...protocols, submission: 'SMTP-Übermittlung' },
		mechanisms: { ...mechanisms, basic: 'Basisauthentifizierung' },
		blockers: {
			plaintext: 'Stellen Sie vor der Übermittlung von Anmeldedaten eine TLS-Verbindung her.',
			authBeforeTls: 'AUTH erfolgte vor TLS. Schließen Sie zuerst den TLS-Handshake ab.',
			unverified: 'Verifizieren Sie die TLS-Verbindung.',
			tlsVersion: 'Verwenden Sie TLS 1.2 oder 1.3.',
			cipher: 'Wählen Sie eine für diese TLS-Version zugelassene AEAD-Cipher-Suite.',
			certificateUnknown: 'Die Gültigkeit des Zertifikats ließ sich nicht bestätigen.',
			certificateExpired: 'Zertifikat abgelaufen. Erneuern Sie es vor dem nächsten Versuch.',
			generationUnknown: 'Die Generationsdaten fehlen oder sind ungültig.',
			generationMismatch: 'Die Generationen weichen ab. Starten Sie eine neue Sitzung.',
			basicDisabled: 'Der Mandant hat die Basisauthentifizierung nicht aktiviert. Verwenden Sie OAuth 2.0.'
		}
	}
} satisfies Record<Locale, ProfileCopy>;
