import type { Locale } from '$lib/i18n';
import type { Audience, Stage } from './review';

const en = {
	title: 'Recruitment and performance reviews',
	preview: 'Preview',
	ready: 'You can check proposed changes here. Nothing will be saved.',
	checked: 'Review checked. No changes were saved.',
	unavailable: 'Record unavailable.',
	empty: 'No reviews are available.',
	candidate: 'Recruitment pipeline',
	appraisal: 'Performance appraisals',
	due: 'Due',
	review: 'Review',
	close: 'Close',
	feedback: 'Feedback',
	noFeedback: 'No feedback is available to you.',
	next: 'Next stage',
	keep: 'Keep current stage',
	audience: 'Who can read your feedback',
	note: 'Your feedback',
	check: 'Check review',
	invalidStage: 'Please select an available stage.',
	invalidAudience: 'Please select who can read your feedback.',
	tooLong: 'Please shorten your feedback.',
	noChange: 'Please choose a new stage or enter feedback.',
	stages: {
		applied: 'Application received',
		screening: 'Screening',
		interview: 'Interview',
		offer: 'Offer',
		hired: 'Hired',
		declined: 'Declined',
		selfReview: 'Self-assessment',
		managerReview: 'Manager review',
		completed: 'Completed'
	} satisfies Record<Stage, string>,
	audiences: {
		private: 'Only you',
		recruiters: 'Recruiters only',
		hiringTeam: 'Recruiters and interviewers',
		managers: 'Managers only',
		shared: 'Employee and manager'
	} satisfies Record<Audience, string>
};

export const copy: Record<Locale, typeof en> = {
	en,
	zh: {
		title: '招聘与绩效评估',
		preview: '预览',
		ready: '您可以在此检查拟议的更改。系统不会保存更改。',
		checked: '检查完毕。系统未保存更改。',
		unavailable: '记录不可用。',
		empty: '暂无可供您查看的记录。',
		candidate: '招聘流程',
		appraisal: '绩效评估',
		due: '截止日期',
		review: '查看',
		close: '关闭',
		feedback: '反馈',
		noFeedback: '暂无您可查看的反馈。',
		next: '下一阶段',
		keep: '保持当前阶段',
		audience: '谁可以查看您的反馈',
		note: '您的反馈',
		check: '检查更改',
		invalidStage: '请选择可用的阶段。',
		invalidAudience: '请选择谁可以查看您的反馈。',
		tooLong: '请缩短您的反馈内容。',
		noChange: '请选择新的阶段或填写反馈。',
		stages: {
			applied: '已收到申请',
			screening: '筛选',
			interview: '面试',
			offer: '已发录用通知',
			hired: '已录用',
			declined: '未录用',
			selfReview: '员工自评',
			managerReview: '主管评估',
			completed: '已完成'
		},
		audiences: {
			private: '仅您本人',
			recruiters: '仅招聘人员',
			hiringTeam: '招聘人员和面试官',
			managers: '仅主管',
			shared: '员工和主管'
		}
	},
	de: {
		title: 'Bewerbungen und Leistungsbeurteilungen',
		preview: 'Vorschau',
		ready: 'Hier können Sie Änderungen prüfen. Es wird nichts gespeichert.',
		checked: 'Prüfung abgeschlossen. Es wurden keine Änderungen gespeichert.',
		unavailable: 'Eintrag nicht verfügbar.',
		empty: 'Es liegen keine Einträge zur Prüfung vor.',
		candidate: 'Bewerbungsverfahren',
		appraisal: 'Leistungsbeurteilungen',
		due: 'Fällig am',
		review: 'Prüfen',
		close: 'Schließen',
		feedback: 'Feedback',
		noFeedback: 'Für Sie ist kein Feedback verfügbar.',
		next: 'Nächste Phase',
		keep: 'Aktuelle Phase beibehalten',
		audience: 'Wer darf Ihr Feedback lesen?',
		note: 'Ihr Feedback',
		check: 'Änderungen prüfen',
		invalidStage: 'Bitte wählen Sie eine verfügbare Phase aus.',
		invalidAudience: 'Bitte wählen Sie aus, wer Ihr Feedback lesen darf.',
		tooLong: 'Bitte kürzen Sie Ihr Feedback.',
		noChange: 'Bitte wählen Sie eine neue Phase oder geben Sie Feedback ein.',
		stages: {
			applied: 'Bewerbung eingegangen',
			screening: 'Vorauswahl',
			interview: 'Vorstellungsgespräch',
			offer: 'Angebot',
			hired: 'Eingestellt',
			declined: 'Absage',
			selfReview: 'Selbstbeurteilung',
			managerReview: 'Beurteilung durch die Führungskraft',
			completed: 'Abgeschlossen'
		},
		audiences: {
			private: 'Nur Sie',
			recruiters: 'Nur das Recruiting-Team',
			hiringTeam: 'Recruiting-Team und Gesprächsführende',
			managers: 'Nur Führungskräfte',
			shared: 'Mitarbeiter und Führungskraft'
		}
	}
};
