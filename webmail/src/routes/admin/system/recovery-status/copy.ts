import type { Locale } from '$lib/i18n';

const en = {
	title: 'Recovery status',
	access: 'You need permission to read backups to review recovery evidence.',
	intro: 'Review trusted receipts on this device. This page does not authenticate or save your entries. Only the installation checks can authorize an upgrade.',
	clear: 'Clear review',
	upgradeTitle: 'Before a destructive upgrade',
	upgrade: {
		missing: 'Pause the upgrade. Supply a verified application recovery point less than 24 hours old.',
		invalid: 'Pause the upgrade. Check the receipt and the device clock, then verify the recovery set again.',
		stale: 'Pause the upgrade. A recovery point expires after 24 hours or sooner. Create and verify a new one with mailctl backup.',
		created: 'The receipt is within the 24-hour window. Run mailctl backup verify --pre-upgrade for this exact set before proceeding.'
	},
	pointTitle: 'Application recovery point',
	point: {
		missing: 'No receipt',
		invalid: 'Invalid receipt',
		created: 'Recovery point created',
		stale: 'Stale recovery point'
	},
	createdAt: 'Created',
	expiresAt: 'Expires',
	restoreTitle: 'Isolated restore rehearsal',
	restore: {
		unproven: 'Restore unproven',
		invalid: 'Invalid proof',
		unmatched: 'No matching set',
		proven: 'Restore proven',
		outdated: 'Proof over 90 days old'
	},
	provedAt: 'Rehearsed',
	snapshotTitle: 'Platform snapshot',
	snapshot: {
		missing: 'No attestation',
		incomplete: 'Incomplete attestation',
		attestationOnly: 'Operator attestation only',
		providerVerified: 'Provider verified'
	},
	receipts: 'Operator receipts',
	pointInput: 'Recovery point receipt (JSON)',
	pointHelp: 'Paste the JSON output of mailctl backup create or verify. A completed backup job alone cannot establish a recovery point.',
	pointError: 'Use the verified mailctl receipt with the set ID, manifest digest, creation time and expiry.',
	restoreInput: 'Restore receipt (JSON)',
	restoreHelp: 'Only use the mailctl backup record-restore-proof receipt for an isolated restore of this set. Creating a backup never proves a restore.',
	restoreError: 'Check the proof ID, target and rehearsal time. Use the returned receipt, not the input file.',
	mismatch: 'Supply a verified recovery point with the same set ID as the restore receipt.',
	attestation: 'External hypervisor snapshot',
	snapshotHelp: 'Enter the provider and snapshot ID from your record of the scope and capture time. Only a provider check of that exact snapshot can verify it. A snapshot proves neither application status.',
	provider: 'Provider',
	snapshotId: 'Snapshot ID'
};

export const copy = {
	en,
	zh: {
		title: '恢复状态',
		access: '您需要备份读取权限才能查看恢复凭据。',
		intro: '请您在本机核对可信回执。本页不会验证回执的真实性，也不会保存输入内容。能否升级取决于安装程序的检查结果。',
		clear: '清空核对内容',
		upgradeTitle: '破坏性升级前的检查',
		upgrade: {
			missing: '请暂停升级。请您提供已验证且创建时间不足 24 小时的应用恢复点。',
			invalid: '请暂停升级。请您检查回执和设备时钟，然后重新验证恢复集。',
			stale: '请暂停升级。恢复点的有效期最长为 24 小时。请您使用 mailctl backup 创建并验证新的恢复点。',
			created: '回执显示恢复点仍在 24 小时有效期内。继续前，请您针对该恢复集运行 mailctl backup verify --pre-upgrade。'
		},
		pointTitle: '应用恢复点',
		point: {
			missing: '未提供回执',
			invalid: '回执无效',
			created: '已创建恢复点',
			stale: '恢复点已过期'
		},
		createdAt: '创建时间',
		expiresAt: '过期时间',
		restoreTitle: '隔离环境恢复演练',
		restore: {
			unproven: '尚未证实可恢复',
			invalid: '恢复证明无效',
			unmatched: '无匹配的恢复集',
			proven: '已证实可恢复',
			outdated: '证明已超过 90 天'
		},
		provedAt: '演练时间',
		snapshotTitle: '平台快照',
		snapshot: {
			missing: '未提供声明',
			incomplete: '声明不完整',
			attestationOnly: '仅有运维人员声明',
			providerVerified: '提供商已验证'
		},
		receipts: '运维回执',
		pointInput: '恢复点回执（JSON）',
		pointHelp: '请粘贴 mailctl backup create 或 verify 输出的 JSON。仅凭备份任务完成记录无法确认恢复点。',
		pointError: '请使用 mailctl 验证成功的回执，其中应包含恢复集 ID、清单摘要、创建时间和过期时间。',
		restoreInput: '恢复回执（JSON）',
		restoreHelp: '请仅使用该恢复集在隔离环境中恢复后由 mailctl backup record-restore-proof 返回的回执。创建备份不能证明可以恢复。',
		restoreError: '请核对证明 ID、目标和演练时间。请使用命令返回的回执，勿粘贴输入文件。',
		mismatch: '请提供已验证的恢复点，其恢复集 ID 必须与恢复回执一致。',
		attestation: '外部虚拟机监控程序快照',
		snapshotHelp: '请您根据已记录的快照范围和创建时间填写提供商及快照 ID。只有提供商核对该快照后才能确认其真实性。快照不能证明已创建应用恢复点或已成功恢复。',
		provider: '提供商',
		snapshotId: '快照 ID'
	},
	de: {
		title: 'Wiederherstellungsstatus',
		access: 'Sie benötigen Leserechte für Sicherungen, um die Nachweise zu prüfen.',
		intro: 'Prüfen Sie vertrauenswürdige Belege auf diesem Gerät. Diese Seite speichert Ihre Eingaben nicht und prüft deren Echtheit nicht. Nur das Installationsprogramm kann ein Upgrade freigeben.',
		clear: 'Eingaben löschen',
		upgradeTitle: 'Vor einem destruktiven Upgrade',
		upgrade: {
			missing: 'Halten Sie das Upgrade an. Geben Sie einen geprüften Wiederherstellungspunkt der Anwendung an, der weniger als 24 Stunden alt ist.',
			invalid: 'Halten Sie das Upgrade an. Prüfen Sie den Beleg und die Geräteuhr. Verifizieren Sie dann den Sicherungssatz erneut.',
			stale: 'Halten Sie das Upgrade an. Ein Wiederherstellungspunkt gilt höchstens 24 Stunden. Erstellen und prüfen Sie mit mailctl backup einen neuen Punkt.',
			created: 'Der Beleg liegt innerhalb der 24-Stunden-Frist. Führen Sie vor dem Upgrade mailctl backup verify --pre-upgrade für genau diesen Sicherungssatz aus.'
		},
		pointTitle: 'Wiederherstellungspunkt der Anwendung',
		point: {
			missing: 'Kein Beleg',
			invalid: 'Ungültiger Beleg',
			created: 'Wiederherstellungspunkt erstellt',
			stale: 'Wiederherstellungspunkt abgelaufen'
		},
		createdAt: 'Erstellt',
		expiresAt: 'Gültig bis',
		restoreTitle: 'Isolierter Wiederherstellungstest',
		restore: {
			unproven: 'Wiederherstellung unbelegt',
			invalid: 'Ungültiger Nachweis',
			unmatched: 'Kein passender Sicherungssatz',
			proven: 'Wiederherstellung nachgewiesen',
			outdated: 'Nachweis älter als 90 Tage'
		},
		provedAt: 'Getestet',
		snapshotTitle: 'Plattform-Snapshot',
		snapshot: {
			missing: 'Keine Bestätigung',
			incomplete: 'Unvollständige Bestätigung',
			attestationOnly: 'Nur vom Betreiber bestätigt',
			providerVerified: 'Vom Anbieter verifiziert'
		},
		receipts: 'Betriebsnachweise',
		pointInput: 'Beleg für den Wiederherstellungspunkt (JSON)',
		pointHelp: 'Fügen Sie die JSON-Ausgabe von mailctl backup create oder verify ein. Ein abgeschlossener Sicherungsauftrag allein belegt keinen Wiederherstellungspunkt.',
		pointError: 'Verwenden Sie den geprüften mailctl-Beleg mit Satz-ID, Manifest-Prüfsumme, Erstellungszeit und Ablaufzeit.',
		restoreInput: 'Wiederherstellungsbeleg (JSON)',
		restoreHelp: 'Verwenden Sie den Beleg von mailctl backup record-restore-proof für den isolierten Test dieses Sicherungssatzes. Eine Sicherung allein belegt keine Wiederherstellung.',
		restoreError: 'Prüfen Sie Nachweis-ID, Ziel und Testzeit. Verwenden Sie den zurückgegebenen Beleg statt der Eingabedatei.',
		mismatch: 'Geben Sie einen geprüften Wiederherstellungspunkt mit derselben Satz-ID wie im Wiederherstellungsbeleg an.',
		attestation: 'Snapshot eines externen Hypervisors',
		snapshotHelp: 'Geben Sie Anbieter und Snapshot-ID aus Ihrer Aufzeichnung zu Umfang und Zeitpunkt an. Nur der Anbieter kann genau diesen Snapshot verifizieren. Er belegt weder den Wiederherstellungspunkt der Anwendung noch einen erfolgreichen Test.',
		provider: 'Anbieter',
		snapshotId: 'Snapshot-ID'
	}
} satisfies Record<Locale, typeof en>;
