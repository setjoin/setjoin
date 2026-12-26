type Locale = 'en' | 'zh' | 'de';
const kinds = ['office-script', 'cloud-connector', 'python-in-excel'] as const;
const destinations = ['workbook', 'script-service', 'connector-provider', 'python-service', 'unknown'] as const;
const egress = ['none', 'selected-inputs', 'whole-workbook', 'unknown'] as const;
const sandboxes = ['workbook-only', 'isolated-service', 'system-access', 'unknown'] as const;
const secrets = ['none', 'managed-reference', 'embedded', 'unknown'] as const;
const reproducibility = ['pinned-deterministic', 'unpinned', 'volatile', 'unknown'] as const;
const approvals = ['approved', 'pending', 'denied', 'revoked'] as const;
const services = ['available', 'offline', 'unavailable', 'unknown'] as const;
const behaviorFields = [
	'trigger', 'inputs', 'output', 'returnType', 'retry', 'offline', 'replay', 'revocation'
] as const;
type BehaviorField = (typeof behaviorFields)[number];
type Approval = (typeof approvals)[number];

/** Redacted fixture labels or digests for the same synthetic operation. Null means unobserved. */
export type AutomationBehavior = Readonly<Record<BehaviorField, string | null>>;

/** Describes proposed requirements, never code, credentials, workbook bytes or a live grant. */
export interface AutomationSample {
	readonly id: string;
	readonly kind: (typeof kinds)[number];
	readonly destination: (typeof destinations)[number];
	readonly egress: (typeof egress)[number];
	readonly sandbox: (typeof sandboxes)[number];
	readonly secrets: (typeof secrets)[number];
	readonly reproducibility: (typeof reproducibility)[number];
	readonly sampleApproval: Approval;
	readonly adminApproval: Approval;
	readonly userConsent: Approval;
	readonly egressApproval: Approval;
	readonly service: (typeof services)[number];
	readonly reference: AutomationBehavior | null;
	readonly candidate: AutomationBehavior | null;
}

const labels = {
	'local-equivalent': { en: 'Local equivalent candidate', zh: '本地等效候选', de: 'Mögliche lokale Entsprechung' },
	'cloud-required': { en: 'Cloud service required', zh: '需云服务', de: 'Clouddienst erforderlich' },
	unsupported: { en: 'Unsupported path', zh: '不支持此路径', de: 'Nicht unterstützter Weg' },
	'office-script': { en: 'Office Scripts', zh: 'Office 脚本', de: 'Office Scripts' },
	'cloud-connector': { en: 'Cloud connector', zh: '云连接器', de: 'Cloud-Konnektor' },
	'python-in-excel': { en: 'Python in Excel', zh: 'Excel 中的 Python', de: 'Python in Excel' },
	destination: { en: 'Proposed destination', zh: '拟议数据去向', de: 'Vorgesehenes Ziel' },
	workbook: { en: 'Local workbook', zh: '本地工作簿', de: 'Lokale Arbeitsmappe' },
	'script-service': { en: 'Script service', zh: '脚本服务', de: 'Skriptdienst' },
	'connector-provider': { en: 'Connector provider', zh: '连接器提供方', de: 'Konnektoranbieter' },
	'python-service': { en: 'Python compute service', zh: 'Python 计算服务', de: 'Python-Rechendienst' },
	egress: { en: 'Egress', zh: '数据外传', de: 'Datenabfluss' },
	sandbox: { en: 'Sandbox', zh: '执行沙箱', de: 'Sandbox' },
	secrets: { en: 'Secrets', zh: '凭据', de: 'Zugangsdaten' },
	reproducibility: { en: 'Reproducibility', zh: '可复现性', de: 'Reproduzierbarkeit' },
	service: { en: 'Service', zh: '服务', de: 'Dienst' },
	none: { en: 'None', zh: '无', de: 'Keine' },
	unknown: { en: 'Unknown', zh: '未知', de: 'Unbekannt' },
	'selected-inputs': { en: 'Selected inputs to service', zh: '选定输入发往服务', de: 'Ausgewählte Eingaben an den Dienst' },
	'whole-workbook': { en: 'Full workbook transfer blocked', zh: '禁止整本工作簿外传', de: 'Übertragung der ganzen Arbeitsmappe gesperrt' },
	'workbook-only': { en: 'Workbook sandbox', zh: '工作簿内沙箱', de: 'Sandbox der Arbeitsmappe' },
	'isolated-service': { en: 'Isolated service', zh: '隔离服务', de: 'Isolierter Dienst' },
	'system-access': { en: 'System access blocked', zh: '禁止系统级访问', de: 'Systemzugriff gesperrt' },
	'managed-reference': { en: 'Managed secret reference', zh: '托管凭据引用', de: 'Verweis auf verwaltete Zugangsdaten' },
	embedded: { en: 'Embedded secrets blocked', zh: '禁止内嵌凭据', de: 'Eingebettete Zugangsdaten gesperrt' },
	'pinned-deterministic': { en: 'Declared deterministic with fixed versions', zh: '声明版本固定且计算确定', de: 'Als deterministisch mit festen Versionen deklariert' },
	unpinned: { en: 'Versions not fixed', zh: '版本未固定', de: 'Versionen nicht festgelegt' },
	volatile: { en: 'Variable results', zh: '结果可能变化', de: 'Veränderliche Ergebnisse' },
	sampleApproval: { en: 'Sample approval', zh: '样本授权', de: 'Musterfreigabe' },
	adminApproval: { en: 'Admin approval', zh: '管理员审批', de: 'Administratorfreigabe' },
	userConsent: { en: 'User consent', zh: '用户同意', de: 'Nutzereinwilligung' },
	egressApproval: { en: 'Transfer approval', zh: '外传审批', de: 'Übertragungsfreigabe' },
	approved: { en: 'Approved', zh: '已批准', de: 'Genehmigt' },
	pending: { en: 'Pending', zh: '待核', de: 'Ausstehend' },
	denied: { en: 'Denied', zh: '已拒绝', de: 'Abgelehnt' },
	revoked: { en: 'Revoked', zh: '已撤销', de: 'Widerrufen' },
	available: { en: 'Reported available', zh: '申报可用', de: 'Als verfügbar gemeldet' },
	offline: { en: 'Offline', zh: '离线', de: 'Offline' },
	unavailable: { en: 'Service unavailable', zh: '服务不可用', de: 'Dienst nicht verfügbar' },
	missing: { en: 'Missing evidence', zh: '缺少证据', de: 'Fehlende Nachweise' },
	differences: { en: 'Differences', zh: '差异', de: 'Abweichungen' },
	trigger: { en: 'Trigger', zh: '触发方式', de: 'Auslöser' },
	inputs: { en: 'Inputs', zh: '输入', de: 'Eingaben' },
	output: { en: 'Output', zh: '输出', de: 'Ausgabe' },
	returnType: { en: 'Return type', zh: '返回类型', de: 'Rückgabetyp' },
	retry: { en: 'Retry', zh: '重试', de: 'Wiederholungsversuch' },
	replay: { en: 'Replay', zh: '重放', de: 'Erneute Ausführung' },
	revocation: { en: 'Revocation', zh: '撤销', de: 'Widerruf' },
	blocked: { en: 'Review blocked', zh: '审查未通过', de: 'Prüfung gesperrt' },
	'synthetic-match': { en: 'Synthetic descriptions match', zh: '合成描述一致', de: 'Synthetische Angaben stimmen überein' },
	note: {
		en: 'Synthetic assessment only. Keep the original tool. Compatibility unverified. Nothing runs or leaves the device.',
		zh: '仅评估合成样本。保留原工具。兼容性未实测。未执行或外传任何内容。',
		de: 'Nur synthetische Prüfung. Originalwerkzeug beibehalten. Kompatibilität ungeprüft. Keine Ausführung oder Übertragung.'
	}
} as const;

// Read only own data properties, including on nested behavior records.
function record(value: unknown, fields: readonly string[]): Record<string, unknown> {
	if (!value || typeof value !== 'object' || Array.isArray(value) || Reflect.ownKeys(value).length !== fields.length) {
		throw new TypeError('Invalid automation record');
	}
	return Object.fromEntries(fields.map(key => {
		const descriptor = Object.getOwnPropertyDescriptor(value, key);
		if (!descriptor || !Object.hasOwn(descriptor, 'value')) throw new TypeError('Expected static metadata');
		return [key, descriptor.value];
	}));
}

function choice<T extends string>(value: unknown, options: readonly T[]): T {
	const match = options.find(option => option === value);
	if (!match) throw new TypeError('Invalid assessment option');
	return match;
}

function token(value: unknown): string {
	if (typeof value !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/.test(value)) {
		throw new TypeError('Expected a synthetic identifier');
	}
	return value;
}

function behavior(value: unknown): AutomationBehavior | null {
	if (value === null) return null;
	const data = record(value, behaviorFields);
	const result = {} as Record<BehaviorField, string | null>;
	for (const key of behaviorFields) result[key] = data[key] === null ? null : token(data[key]);
	return Object.freeze(result);
}

function snapshot(input: AutomationSample): AutomationSample {
	const data = record(input, [
		'id', 'kind', 'destination', 'egress', 'sandbox', 'secrets', 'reproducibility', 'sampleApproval',
		'adminApproval', 'userConsent', 'egressApproval', 'service', 'reference', 'candidate'
	]);
	const sampleApproval = choice(data.sampleApproval, approvals);
	return Object.freeze({
		id: token(data.id), kind: choice(data.kind, kinds), destination: choice(data.destination, destinations),
		egress: choice(data.egress, egress),
		sandbox: choice(data.sandbox, sandboxes), secrets: choice(data.secrets, secrets),
		reproducibility: choice(data.reproducibility, reproducibility), sampleApproval,
		adminApproval: choice(data.adminApproval, approvals), userConsent: choice(data.userConsent, approvals),
		egressApproval: choice(data.egressApproval, approvals), service: choice(data.service, services),
		reference: sampleApproval === 'approved' ? behavior(data.reference) : null,
		candidate: sampleApproval === 'approved' ? behavior(data.candidate) : null
	});
}

// Only a workbook-scoped rewrite of a script can be a local candidate.
function classify(sample: AutomationSample): 'local-equivalent' | 'cloud-required' | 'unsupported' {
	if (sample.destination === 'workbook' && sample.sandbox === 'workbook-only' && sample.kind === 'office-script' &&
		sample.egress === 'none' && sample.secrets === 'none') return 'local-equivalent';
	const target = {
		'office-script': 'script-service', 'cloud-connector': 'connector-provider', 'python-in-excel': 'python-service'
	} as const;
	if (sample.destination === target[sample.kind] &&
		sample.sandbox === 'isolated-service' && sample.egress === 'selected-inputs' &&
		(sample.secrets === 'none' || sample.secrets === 'managed-reference')) return 'cloud-required';
	return 'unsupported';
}

/** Path concerns the proposed architecture. Review concerns only supplied synthetic evidence. */
export function assessScriptsConnectors(input: AutomationSample) {
	const sample = snapshot(input);
	const classification = classify(sample);
	const gates: ('sampleApproval' | 'adminApproval' | 'userConsent' | 'egressApproval')[] =
		['sampleApproval', 'adminApproval', 'userConsent'];
	if (sample.destination !== 'workbook' || sample.egress !== 'none') gates.push('egressApproval');
	const missing: BehaviorField[] = [];
	const differences: BehaviorField[] = [];
	for (const field of behaviorFields) {
		const expected = sample.reference?.[field];
		const actual = sample.candidate?.[field];
		if (expected == null || actual == null) missing.push(field);
		else if (expected !== actual) differences.push(field);
	}

	const blocked = classification === 'unsupported' || differences.length > 0 ||
		gates.some(key => sample[key] === 'denied' || sample[key] === 'revoked');
	const pending = missing.length > 0 || gates.some(key => sample[key] === 'pending') ||
		sample.reproducibility !== 'pinned-deterministic' ||
		(classification === 'cloud-required' && sample.service !== 'available');

	return Object.freeze({
		sample, classification, gates: Object.freeze(gates),
		missing: Object.freeze(missing), differences: Object.freeze(differences),
		review: blocked ? 'blocked' : pending ? 'pending' : 'synthetic-match',
		originalRetention: 'retain-inert', originalCompatibility: 'unverified',
		canExecute: false, canTransfer: false, canAccessSystem: false
	} as const);
}

export type ScriptsConnectorsAssessment = ReturnType<typeof assessScriptsConnectors>;

export function summarizeScriptsConnectors(item: ScriptsConnectorsAssessment, locale: Locale): string {
	const { sample, classification, gates, review } = item;
	const label = (code: keyof typeof labels) => labels[code][locale];
	const parts: string[] = [label(sample.kind), label(classification)];
	const details = ['destination', 'egress', 'sandbox', 'secrets', 'reproducibility'] as const;
	for (const key of [...details, ...gates]) parts.push(label(key) + ' — ' + label(sample[key]));
	if (classification === 'cloud-required') parts.push(label('service') + ' — ' + label(sample.service));
	for (const key of ['differences', 'missing'] as const) {
		if (item[key].length) parts.push(label(key) + ' — ' + item[key].map(label).join(', '));
	}
	return [...parts, label(review), label('note')].join(' · ');
}
