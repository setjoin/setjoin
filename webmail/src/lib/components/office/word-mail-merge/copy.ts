import type { Locale } from '$lib/i18n';
import type { MergeAction, MergeIssue, MergeSnapshot } from './mailMerge';

interface Copy {
	title: string;
	sender: string;
	recipients: string;
	limit: string;
	approval: string;
	reviewer: string;
	digest: string;
	position: string;
	draftOnly: string;
	reviewed: string;
	notice: string;
	stage: string;
	working: string;
	staged: string;
	failed: string;
	decisions: Record<MergeSnapshot['approval'], string>;
	actions: Record<MergeAction, string>;
	ready: Record<MergeAction, string>;
	issues: Record<MergeIssue, string>;
}

export const copy: Record<Locale, Copy> = {
	en: {
		title: 'Mail merge approval',
		sender: 'From', recipients: 'Recipients', limit: 'Limit', approval: 'Approval',
		reviewer: 'Second reviewer', digest: 'Batch SHA-256', position: 'Recipients processed',
		draftOnly: 'Drafts only',
		reviewed: 'I have reviewed the sender, recipients and draft contents.',
		notice: 'This panel stages requests. It does not send messages.',
		stage: 'Stage request', working: 'Staging your request…',
		staged: 'Request staged. No messages were sent.',
		failed: 'The request could not be verified. Please refresh the batch before trying again.',
		decisions: {
			awaitingConfirmation: 'Awaiting your confirmation', awaitingReview: 'Awaiting second review',
			approved: 'Approved', rejected: 'Rejected', revoked: 'Revoked', invalidated: 'Expired'
		},
		actions: {
			drafts: 'Stage drafts', confirm: 'Stage confirmation', delivery: 'Stage delivery',
			pause: 'Stage pause', resume: 'Stage resume'
		},
		ready: {
			drafts: 'Drafts only. Turn this off to continue with approval or delivery.',
			confirm: 'Ready to confirm this batch.', delivery: 'Approved for delivery.',
			pause: 'Delivery is in progress.', resume: 'Delivery is paused. You can resume from the saved position.'
		},
		issues: {
			readOnly: 'You have read-only access.',
			invalidCount: 'Please select at least one recipient and verify the count.',
			overCap: 'The recipient limit has been exceeded. Please split the batch.',
			invalidSnapshot: 'Please verify the sender and refresh the batch.',
			invalidPolicy: 'Please verify the approval policy and reviewer.',
			waiting: 'Please wait for the second reviewer to approve this batch.',
			approvalBlocked: 'Approval is no longer valid. Please prepare a new batch.',
			deliveryBlocked: 'Delivery is unavailable. Please check the batch status.',
			stalePosition: 'The saved position could not be verified. Please refresh the batch.',
			complete: 'All recipients have been processed.',
			draftOnly: 'Delivery is paused. Turn off drafts only to review the remaining recipients.',
			review: 'Please confirm that you have reviewed this batch.'
		}
	},
	zh: {
		title: '邮件合并审批',
		sender: '发件人', recipients: '收件人数', limit: '人数上限', approval: '审批状态',
		reviewer: '复核人', digest: '批次 SHA-256', position: '已处理的收件人数',
		draftOnly: '仅生成草稿',
		reviewed: '我已核对发件人、收件人和草稿内容。',
		notice: '此面板仅暂存请求，不会发送邮件。',
		stage: '暂存请求', working: '正在暂存您的请求…',
		staged: '已暂存请求，未发送邮件。',
		failed: '无法核实您的请求。请刷新批次后重试。',
		decisions: {
			awaitingConfirmation: '等待您确认', awaitingReview: '等待复核',
			approved: '已批准', rejected: '已拒绝', revoked: '已撤销', invalidated: '已失效'
		},
		actions: {
			drafts: '暂存草稿', confirm: '暂存确认请求', delivery: '暂存发送请求',
			pause: '暂存暂停请求', resume: '暂存继续发送请求'
		},
		ready: {
			drafts: '当前仅生成草稿。请关闭此选项以继续审批或准备发送。',
			confirm: '您可以确认此批次。', delivery: '此批次已获准发送。',
			pause: '正在发送邮件。', resume: '发送已暂停。您可以从保存的位置继续发送。'
		},
		issues: {
			readOnly: '您仅有查看权限。',
			invalidCount: '请至少选择一位收件人，并核实人数。',
			overCap: '收件人数超过上限。请拆分批次。',
			invalidSnapshot: '请核对发件人并刷新批次。',
			invalidPolicy: '请核对审批策略和复核人。',
			waiting: '请等待复核人批准此批次。',
			approvalBlocked: '审批无效。请重新准备批次。',
			deliveryBlocked: '无法发送。请检查批次状态。',
			stalePosition: '无法核实保存的位置。请刷新批次。',
			complete: '已处理所有收件人。',
			draftOnly: '发送已暂停。请关闭“仅生成草稿”以核对剩余收件人。',
			review: '请确认您已核对此批次。'
		}
	},
	de: {
		title: 'Serienmail freigeben',
		sender: 'Absender', recipients: 'Empfänger', limit: 'Obergrenze', approval: 'Freigabe',
		reviewer: 'Zweite prüfende Person', digest: 'SHA-256 der Serie', position: 'Bearbeitete Empfänger',
		draftOnly: 'Nur Entwürfe',
		reviewed: 'Ich habe Absender, Empfänger und Inhalt der Entwürfe geprüft.',
		notice: 'Hier merken Sie Anfragen vor. Es werden keine Nachrichten versendet.',
		stage: 'Anfrage vormerken', working: 'Ihre Anfrage wird vorgemerkt…',
		staged: 'Anfrage vorgemerkt. Es wurden keine Nachrichten versendet.',
		failed: 'Die Anfrage konnte nicht bestätigt werden. Bitte aktualisieren Sie die Serie vor einem erneuten Versuch.',
		decisions: {
			awaitingConfirmation: 'Ihre Bestätigung steht aus', awaitingReview: 'Zweite Prüfung steht aus',
			approved: 'Freigegeben', rejected: 'Abgelehnt', revoked: 'Widerrufen', invalidated: 'Abgelaufen'
		},
		actions: {
			drafts: 'Entwürfe vormerken', confirm: 'Bestätigung vormerken', delivery: 'Versand vormerken',
			pause: 'Pause vormerken', resume: 'Fortsetzung vormerken'
		},
		ready: {
			drafts: 'Nur Entwürfe. Deaktivieren Sie diese Option für die Freigabe oder den Versand.',
			confirm: 'Sie können diese Serie bestätigen.', delivery: 'Die Serie ist zum Versand freigegeben.',
			pause: 'Der Versand läuft.', resume: 'Der Versand pausiert. Sie können ihn an der gespeicherten Position fortsetzen.'
		},
		issues: {
			readOnly: 'Sie haben nur Leserechte.',
			invalidCount: 'Bitte wählen Sie mindestens einen Empfänger aus und prüfen Sie die Anzahl.',
			overCap: 'Die Empfängerzahl überschreitet die Obergrenze. Bitte teilen Sie die Serie auf.',
			invalidSnapshot: 'Bitte prüfen Sie den Absender und aktualisieren Sie die Serie.',
			invalidPolicy: 'Bitte prüfen Sie die Freigaberegel und die zweite prüfende Person.',
			waiting: 'Bitte warten Sie auf die zweite Freigabe.',
			approvalBlocked: 'Die Freigabe ist ungültig. Bitte bereiten Sie eine neue Serie vor.',
			deliveryBlocked: 'Der Versand ist gesperrt. Bitte prüfen Sie den Status der Serie.',
			stalePosition: 'Die gespeicherte Position konnte nicht bestätigt werden. Bitte aktualisieren Sie die Serie.',
			complete: 'Alle Empfänger wurden bearbeitet.',
			draftOnly: 'Der Versand pausiert. Deaktivieren Sie „Nur Entwürfe“, um die übrigen Empfänger zu prüfen.',
			review: 'Bitte bestätigen Sie, dass Sie diese Serie geprüft haben.'
		}
	}
};
