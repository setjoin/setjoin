// Synthetic, leaf-first RSA examples only. No key material, path verification or live policy decisions.
export type Purpose = 'signing' | 'encryption' | 'tlsServer' | 'tlsClient';
export type CertificateFinding = 'expired' | 'weakKey' | 'unpinned' | 'invalidExpiry';
export type CrlFinding = 'issuerUnpinned' | 'invalidWindow' | 'future' | 'overdue' | 'stale';

interface Certificate {
	readonly tenant: number;
	readonly rsaBits: number;
	readonly expiresAt: number;
	readonly pinned: boolean;
}

interface Crl {
	readonly tenant: number;
	readonly issuerPinned: boolean;
	readonly thisUpdate: number;
	readonly nextUpdate: number;
}

export interface SampleChain {
	readonly purpose: Purpose;
	readonly certificates: readonly [Certificate, ...Certificate[]];
	readonly leafCrl: Crl;
}

// All timestamps and durations are UTC milliseconds. The sample allows no future skew.
const day = 24 * 60 * 60 * 1000;
export const snapshot = Date.UTC(2026, 11, 15, 12);

function validTime(value: number): boolean {
	return Number.isSafeInteger(value) && value >= 0 && value <= 253402300799999;
}

function reviewCertificate(cert: Certificate, now: number) {
	const findings: CertificateFinding[] = [];
	const expiresAt = validTime(cert.expiresAt) ? cert.expiresAt : null;
	if (expiresAt === null) findings.push('invalidExpiry');
	else if (now >= expiresAt) findings.push('expired');
	if (!Number.isSafeInteger(cert.rsaBits) || cert.rsaBits < 2048) findings.push('weakKey');
	if (!cert.pinned) findings.push('unpinned');
	return { rsaBits: cert.rsaBits, expiresAt, findings };
}

function reviewCrl(crl: Crl, now: number) {
	const { thisUpdate, nextUpdate } = crl;
	const findings: CrlFinding[] = [];
	if (!crl.issuerPinned) findings.push('issuerUnpinned');
	if (!validTime(thisUpdate) || !validTime(nextUpdate) || nextUpdate <= thisUpdate) {
		findings.push('invalidWindow');
		return { window: null, findings };
	}
	if (thisUpdate > now) findings.push('future');
	else if (now >= nextUpdate) findings.push('overdue');
	else if (now - thisUpdate > day) findings.push('stale');
	return { window: { thisUpdate, nextUpdate }, findings };
}

type ChainReview =
	| { purpose: Purpose; status: 'denied'; path?: never; crl?: never }
	| {
		purpose: Purpose;
		status: 'review' | 'clear';
		path: ReturnType<typeof reviewCertificate>[];
		crl: ReturnType<typeof reviewCrl>;
	};

export function reviewChain(sample: SampleChain, tenant: number, now: number): ChainReview {
	const { purpose, certificates, leafCrl } = sample;
	// Never include another tenant's certificate or CRL details in the view model.
	if (!Number.isSafeInteger(tenant) || tenant <= 0 || leafCrl.tenant !== tenant
		|| certificates.some(cert => cert.tenant !== tenant)) {
		return { purpose, status: 'denied' };
	}
	if (!validTime(now)) throw new RangeError('Invalid snapshot time');

	const path = certificates.map(cert => reviewCertificate(cert, now));
	const crl = reviewCrl(leafCrl, now);
	const flagged = path.some(cert => cert.findings.length > 0) || crl.findings.length > 0;
	return { purpose, status: flagged ? 'review' : 'clear', path, crl };
}

const leaf: Certificate = { tenant: 1, rsaBits: 2048, expiresAt: snapshot + 90 * day, pinned: true };
const intermediate: Certificate = { ...leaf, rsaBits: 4096, expiresAt: snapshot + 365 * day };
const current: Crl = {
	tenant: 1, issuerPinned: true, thisUpdate: snapshot - day / 2, nextUpdate: snapshot + day / 2
};

const samples: readonly SampleChain[] = [
	{
		purpose: 'signing',
		certificates: [{ ...leaf, expiresAt: snapshot - day }, { ...intermediate, rsaBits: 1024 }],
		leafCrl: current
	},
	{
		purpose: 'tlsServer',
		certificates: [{ ...leaf, pinned: false }, intermediate],
		leafCrl: { ...current, issuerPinned: false, thisUpdate: snapshot - 2 * day }
	},
	{
		purpose: 'tlsClient',
		certificates: [{ ...leaf, tenant: 2 }, intermediate],
		leafCrl: current
	},
	{
		purpose: 'encryption',
		certificates: [leaf, intermediate],
		leafCrl: current
	}
];

export const preview = samples.map(sample => reviewChain(sample, 1, snapshot));
