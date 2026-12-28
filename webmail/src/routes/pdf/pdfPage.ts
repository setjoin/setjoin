import { envelopeModel, type EnvelopeEvidence } from '$lib/components/pdfset/envelope-status/envelopeModel';
import type { components } from '$lib/edge/schema';
import type { Locale } from '$lib/i18n';
import { redactionStatus } from '$lib/pdf/operations';
import type { RedactionEvidence, RedactionStatus } from '$lib/pdf/types';

type Protection = components['schemas']['Drive.DriveVersionProtection'];
type CopyEvidence = RedactionEvidence & {
	visualOnly?: boolean;
	audit?: { copySha256: string };
};

export type PdfAction = 'deleteVersion' | 'overwrite' | 'exportCopy' | 'commitCopy';

// Optional SPA host projection. Capture the authenticated tenant and session
// before requesting the version, independently of the returned Drive facts.
// Never derive these facts from a URL, sample pages or viewport messages.
export interface PdfPageContext {
	userId: number;
	authGeneration: number;
	discoveryRevision: number;
	tenantId: number;
	versionId: number;
	envelopeEvidence?: EnvelopeEvidence;
	version: {
		tenantId: number;
		authorized: boolean;
		admission: 'SafeEditable' | 'ReadOnly' | 'Rejected';
		signed: boolean;
		outerEnvelope?: { encrypted: boolean; signatureBytesPreserved: boolean };
		protection: Protection;
		copySha256?: string;
		redaction?: CopyEvidence;
	};
	// Requests open the host workflow. Authority and exact bytes must be
	// rechecked by the server before any operation.
	request?: Partial<Record<PdfAction, () => void>>;
}

interface SessionScope {
	userId?: number;
	authGeneration: number;
	discoveryRevision: number;
}

function copyStatus(version: PdfPageContext['version']): RedactionStatus {
	const { redaction, copySha256 } = version;
	if (redaction?.visualOnly !== undefined && redaction.visualOnly !== false) {
		return 'rejected_faux_overlay';
	}
	const status = redactionStatus(redaction);
	if (status !== 'verified_zero_text') return status;
	return typeof copySha256 === 'string' && /^[a-f0-9]{64}$/.test(copySha256) &&
		redaction?.audit?.copySha256 === copySha256 ? status : 'pending_true_burn';
}

export function pdfPageState(
	features: Record<string, unknown> | undefined,
	session: SessionScope,
	context?: PdfPageContext
) {
	// The app grant admits the Phase A sample only. Discovery has no
	// published viewer key yet, so require an explicit effective opt-in.
	if (!features || !Object.hasOwn(features, 'pdfset') || features.pdfset !== true) {
		return { kind: 'disabled' } as const;
	}
	if (!context) return { kind: 'empty' } as const;
	const { version, userId, tenantId, versionId } = context;
	const protection = version?.protection;
	if (!Number.isSafeInteger(userId) || userId <= 0 || session.userId !== userId ||
		!Number.isSafeInteger(session.authGeneration) || context.authGeneration !== session.authGeneration ||
		!Number.isSafeInteger(session.discoveryRevision) || context.discoveryRevision !== session.discoveryRevision ||
		!Number.isSafeInteger(tenantId) || tenantId <= 0 || version?.tenantId !== tenantId ||
		!Number.isSafeInteger(versionId) || versionId <= 0 || protection?.versionId !== versionId ||
		version.authorized !== true || typeof version.signed !== 'boolean' ||
		(version.admission !== 'SafeEditable' && version.admission !== 'ReadOnly') ||
		typeof protection.deleteProtected !== 'boolean' || typeof protection.legalHoldActive !== 'boolean' ||
		typeof protection.wormActive !== 'boolean' || typeof protection.effectiveDeleteProtected !== 'boolean') {
		return { kind: 'unavailable' } as const;
	}

	const readOnly = version.admission === 'ReadOnly' || version.signed;
	const protectedVersion = protection.deleteProtected || protection.legalHoldActive ||
		protection.wormActive || protection.effectiveDeleteProtected;
	const redaction = copyStatus(version);
	const verifiedCopy = !readOnly && redaction === 'verified_zero_text';
	const envelope = version.outerEnvelope;
	const requests: Partial<Record<PdfAction, () => void>> = {};
	if (!readOnly && !protectedVersion) {
		requests.deleteVersion = context.request?.deleteVersion;
		requests.overwrite = verifiedCopy ? context.request?.overwrite : undefined;
	}
	if (verifiedCopy) {
		requests.exportCopy = context.request?.exportCopy;
		requests.commitCopy = context.request?.commitCopy;
	}
	return {
		kind: 'document', readOnly, protectedVersion, redaction, requests,
		signed: version.signed,
		envelopeVerified: version.signed && envelope?.encrypted === true &&
			envelope.signatureBytesPreserved === true && envelopeModel({
				featureEnabled: features.pdfset,
				evidence: context.envelopeEvidence
			}).status === 'unwrapped_verified'
	} as const;
}

type PageLabel = PdfAction | 'disabled' | 'empty' | 'unavailable' | 'summary' | 'readOnly' |
	'protectedVersion' | 'signed' | 'verifiedEnvelope' | 'unknownEnvelope' | 'blocked';

export const pageLabels: Record<Locale, Record<PageLabel, string>> = {
	en: {
		disabled: 'PDF viewer disabled. You can’t open or change PDF files here.',
		empty: 'No PDF is open.',
		unavailable: 'This PDF is unavailable. Check your access in Drive.',
		summary: 'Version details',
		readOnly: 'Read-only',
		protectedVersion: 'Delete-Protected Version',
		signed: 'Signed PDF',
		verifiedEnvelope: 'Outer envelope encryption verified. Signature bytes preserved verbatim.',
		unknownEnvelope: 'Outer envelope encryption and signature preservation are unverified.',
		blocked: 'Export and save are blocked until permanent removal passes verification.',
		deleteVersion: 'Delete version',
		overwrite: 'Overwrite original',
		exportCopy: 'Export copy',
		commitCopy: 'Save new copy'
	},
	zh: {
		disabled: 'PDF 查看器已停用。无法在此打开或更改 PDF 文件。',
		empty: '尚未打开 PDF。',
		unavailable: '此 PDF 不可用。请在云盘中检查访问权限。',
		summary: '版本详情',
		readOnly: '只读',
		protectedVersion: '受删除保护的版本',
		signed: '已签名的 PDF',
		verifiedEnvelope: '已使用外层信封加密，签名字节原样保留。',
		unknownEnvelope: '尚未验证外层信封加密和签名字节保留情况。',
		blocked: '永久移除内容并通过验证后才能导出或保存。',
		deleteVersion: '删除版本',
		overwrite: '覆盖原件',
		exportCopy: '导出副本',
		commitCopy: '另存为新副本'
	},
	de: {
		disabled: 'PDF-Anzeige deaktiviert. Sie können hier keine PDF-Dateien öffnen oder ändern.',
		empty: 'Keine PDF-Datei geöffnet.',
		unavailable: 'Diese PDF-Datei ist nicht verfügbar. Prüfen Sie Ihre Zugriffsrechte in Drive.',
		summary: 'Versionsdetails',
		readOnly: 'Schreibgeschützt',
		protectedVersion: 'Löschgeschützte Version',
		signed: 'Signierte PDF-Datei',
		verifiedEnvelope: 'Äußere Hülle verschlüsselt. Die Signaturbytes sind unverändert.',
		unknownEnvelope: 'Die Verschlüsselung der äußeren Hülle und der Erhalt der Signatur sind ungeprüft.',
		blocked: 'Export und Speichern sind gesperrt, bis die dauerhafte Entfernung bestätigt ist.',
		deleteVersion: 'Version löschen',
		overwrite: 'Original überschreiben',
		exportCopy: 'Kopie exportieren',
		commitCopy: 'Neue Kopie speichern'
	}
};
