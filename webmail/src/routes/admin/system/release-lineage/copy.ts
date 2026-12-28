import type { Locale } from '$lib/i18n';
import type { AdvisoryStatus } from './releaseLineage';

const en = {
	title: 'Signed release lineage',
	scope: 'This view is read-only. Your host operator manages package and OCI image upgrades.',
	loading: 'Reading release information…',
	unavailable: 'Could not read release information.',
	retry: 'Retry',
	refresh: 'Refresh status',
	running: 'Running version',
	staged: 'Staged version',
	none: 'None staged',
	digest: 'Staged manifest SHA-256',
	unreported: 'Not reported by the server',
	notApplicable: 'Not applicable',
	advisory: 'Release advisory',
	status: {
		current: 'Up to date',
		update_available: 'New release available',
		stale: 'Advisory expired',
		unknown: 'Release status unknown'
	} satisfies Record<AdvisoryStatus, string>,
	latest: 'Version in advisory',
	published: 'Published',
	expires: 'Advisory expires',
	checked: 'Last checked',
	stale: 'This advisory can no longer tell you whether the running version is current.',
	unknown: 'The server could not confirm whether a newer release is available.',
	channels: 'Release channels',
	lineage: 'Community and Enterprise share one signed release history. Both receive critical security fixes.',
	community: 'Community',
	enterprise: 'Enterprise',
	communityPolicy: 'You receive the latest signed release after automated checks pass. No entitlement is required.',
	enterprisePolicy: 'You receive certified releases after extended testing, signed offline mirrors and long-term security backports.',
	expiry: 'If your Enterprise entitlement expires',
	afterGrace: 'After the grace period, access to new Enterprise packages, OCI images and support pauses.',
	continuity: 'Your installed release keeps running. Mail delivery, sign-in, data access, export and restore continue. Expiry never deletes your data.'
};

type Copy = typeof en;

const zh: Copy = {
	title: '签名版本历史',
	scope: '此页面仅供查看。软件包和 OCI 镜像的升级由您的主机管理员负责。',
	loading: '正在读取版本信息…',
	unavailable: '无法读取版本信息。',
	retry: '重试',
	refresh: '刷新状态',
	running: '当前运行版本',
	staged: '已暂存版本',
	none: '暂无暂存版本',
	digest: '暂存版本清单的 SHA-256 摘要',
	unreported: '服务器未提供',
	notApplicable: '不适用',
	advisory: '版本公告',
	status: {
		current: '已是最新版本',
		update_available: '有新版本可用',
		stale: '公告已过期',
		unknown: '版本状态未知'
	},
	latest: '公告中的版本',
	published: '发布时间',
	expires: '公告到期时间',
	checked: '上次检查时间',
	stale: '此公告已无法确认当前运行的版本是否为最新版本。',
	unknown: '服务器无法确认是否有新版本可用。',
	channels: '发布渠道',
	lineage: '社区版和企业版源自同一系列签名版本，均可获得关键安全修复。',
	community: '社区版',
	enterprise: '企业版',
	communityPolicy: '自动检查通过后，您即可获得最新的签名版本，无需授权。',
	enterprisePolicy: '您可获得经过长期测试和认证的版本、已签名的离线镜像，以及长期支持版本的安全修复。',
	expiry: '如果您的企业版授权到期',
	afterGrace: '宽限期结束后，您将暂时无法获取新的企业版软件包、OCI 镜像和技术支持。',
	continuity: '已安装的版本会继续运行。邮件收发、登录、数据访问、导出和恢复均不受影响。授权到期不会删除您的数据。'
};

const de: Copy = {
	title: 'Signierte Versionshistorie',
	scope: 'Diese Ansicht ist schreibgeschützt. Ihr Betriebsteam aktualisiert Pakete und OCI-Images auf dem Host.',
	loading: 'Versionsinformationen werden abgerufen…',
	unavailable: 'Versionsinformationen konnten nicht abgerufen werden.',
	retry: 'Erneut versuchen',
	refresh: 'Status abrufen',
	running: 'Laufende Version',
	staged: 'Bereitgestellte Version',
	none: 'Keine Version bereitgestellt',
	digest: 'SHA-256 des bereitgestellten Manifests',
	unreported: 'Vom Server nicht gemeldet',
	notApplicable: 'Entfällt',
	advisory: 'Versionshinweis',
	status: {
		current: 'Auf dem neuesten Stand',
		update_available: 'Neue Version verfügbar',
		stale: 'Hinweis abgelaufen',
		unknown: 'Versionsstatus unbekannt'
	},
	latest: 'Version laut Hinweis',
	published: 'Veröffentlicht',
	expires: 'Hinweis gültig bis',
	checked: 'Zuletzt geprüft',
	stale: 'Dieser Hinweis lässt keinen Schluss mehr darauf zu, ob die laufende Version aktuell ist.',
	unknown: 'Der Server konnte nicht bestätigen, ob eine neuere Version verfügbar ist.',
	channels: 'Veröffentlichungskanäle',
	lineage: 'Community und Enterprise haben eine gemeinsame signierte Versionshistorie. Beide erhalten kritische Sicherheitskorrekturen.',
	community: 'Community',
	enterprise: 'Enterprise',
	communityPolicy: 'Sie erhalten die neueste signierte Version nach erfolgreichen automatischen Prüfungen. Sie benötigen keine Berechtigung.',
	enterprisePolicy: 'Sie erhalten nach längeren Tests zertifizierte Versionen, signierte Offline-Spiegel und Sicherheitskorrekturen für ältere LTS-Versionen.',
	expiry: 'Wenn Ihre Enterprise-Berechtigung abläuft',
	afterGrace: 'Nach der Kulanzfrist wird der Zugang zu neuen Enterprise-Paketen, OCI-Images und zum Support ausgesetzt.',
	continuity: 'Ihre installierte Version läuft weiter. E-Mail-Verkehr, Anmeldung, Datenzugriff, Export und Wiederherstellung bleiben möglich. Durch den Ablauf werden keine Ihrer Daten gelöscht.'
};

export const copy = { en, zh, de } satisfies Record<Locale, Copy>;
