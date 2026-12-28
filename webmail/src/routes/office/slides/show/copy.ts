import type { Locale } from '$lib/i18n';
import type { Slide } from './show';

const en = {
	title: 'Slide show rehearsal', checking: 'Checking access…', denied: 'Slide shows are unavailable for this account.',
	sample: 'Sample deck · Changes stay in this tab. Narration timing is simulated.',
	open: 'Open audience window', close: 'End show', blocked: 'Allow pop-ups for this site and try again.',
	share: 'Move the audience window to the second screen. Share only that window.',
	privateScreen: 'My screen is private. Show speaker notes.', notes: 'Speaker notes',
	audience: 'Audience view', slide: 'Slide', next: 'Next', previous: 'Previous',
	play: 'Play', pause: 'Pause', restart: 'Replay', zoom: 'Zoom to slide', back: 'Return from zoom',
	timeline: 'Deck timeline', transition: 'Transition', animation: 'Object animation',
	none: 'None', fade: 'Fade', push: 'Push', appear: 'Fade in', rise: 'Rise',
	duration: 'Duration (ms)', range: 'Enter a whole number of milliseconds in this range',
	trim: 'Trim narration', source: 'Source', start: 'Start (ms)', end: 'End (ms)',
	trimError: 'Use whole milliseconds. Start at zero or later and end after the start, within the source.',
	remote: 'Remote viewer preview', local: 'Local preview only. No broadcast is active.',
	follow: 'Follow presenter', following: 'Following presenter', browsing: 'Browsing independently',
	route: 'Riverside loop', table: 'Route segments', chart: 'Climb by segment',
	pier: 'Pier', park: 'Park', lake: 'Lake', distance: 'Distance (km)', ascent: 'Climb (m)',
	destination: 'Destination', metres: 'm',
	routeNote: 'Ask who has cycled along the river before.',
	tableNote: 'Allow time for a water stop at the park.',
	chartNote: 'Point out the steepest climb on the way to the lake.'
};

export type Labels = typeof en;

export const copy: Record<Locale, Labels> = {
	en,
	zh: {
		title: '幻灯片排练', checking: '正在检查访问权限…', denied: '您的账户无法使用幻灯片放映功能。',
		sample: '示例演示文稿 · 您的更改仅保留在此标签页中。旁白仅模拟播放时间。',
		open: '打开观众窗口', close: '结束放映', blocked: '请您允许此网站打开弹出窗口，然后重试。',
		share: '请您将观众窗口移至第二块屏幕，并仅共享该窗口。',
		privateScreen: '我已确认自己的屏幕仅自己可见，显示演讲者备注。', notes: '演讲者备注',
		audience: '观众视图', slide: '幻灯片', next: '下一张', previous: '上一张',
		play: '播放', pause: '暂停', restart: '重新播放', zoom: '缩放跳转到幻灯片', back: '返回跳转前的幻灯片',
		timeline: '放映时间轴', transition: '切换效果', animation: '对象动画',
		none: '无', fade: '淡化', push: '推入', appear: '淡入', rise: '上浮',
		duration: '持续时间（毫秒）', range: '请您在以下范围内输入整数毫秒值',
		trim: '剪裁旁白', source: '原始音频', start: '开始（毫秒）', end: '结束（毫秒）',
		trimError: '请您输入整数毫秒值。开始时间不得小于零，结束时间须晚于开始时间且不超过原始音频时长。',
		remote: '远程观众预览', local: '仅供本地预览，当前未进行直播。',
		follow: '跟随演示者', following: '正在跟随演示者', browsing: '独立浏览中',
		route: '滨河环线', table: '分段路线', chart: '各路段爬升高度',
		pier: '码头', park: '公园', lake: '湖畔', distance: '距离（公里）', ascent: '爬升（米）',
		destination: '目的地', metres: '米',
		routeNote: '请您问问大家以前是否沿河骑行过。',
		tableNote: '请您提醒大家预留在公园补水的时间。',
		chartNote: '请您指出前往湖畔的路段爬升最多。'
	},
	de: {
		title: 'Bildschirmpräsentation proben', checking: 'Zugriff wird geprüft…',
		denied: 'Bildschirmpräsentationen sind für Ihr Konto nicht verfügbar.',
		sample: 'Beispielpräsentation · Ihre Änderungen bleiben in diesem Tab. Die Wiedergabe des Kommentars wird simuliert.',
		open: 'Publikumsfenster öffnen', close: 'Präsentation beenden',
		blocked: 'Erlauben Sie Pop-ups für diese Website und versuchen Sie es erneut.',
		share: 'Verschieben Sie das Publikumsfenster auf den zweiten Bildschirm und geben Sie nur dieses Fenster frei.',
		privateScreen: 'Nur ich sehe meinen Bildschirm. Sprechernotizen anzeigen.', notes: 'Sprechernotizen',
		audience: 'Publikumsansicht', slide: 'Folie', next: 'Weiter', previous: 'Zurück',
		play: 'Abspielen', pause: 'Anhalten', restart: 'Erneut abspielen', zoom: 'Folienzoom', back: 'Vom Zoom zurückkehren',
		timeline: 'Zeitachse der Präsentation', transition: 'Übergang', animation: 'Objektanimation',
		none: 'Ohne', fade: 'Verblassen', push: 'Schieben', appear: 'Einblenden', rise: 'Aufsteigen',
		duration: 'Dauer (ms)', range: 'Geben Sie ganze Millisekunden in diesem Bereich ein',
		trim: 'Kommentar kürzen', source: 'Original', start: 'Start (ms)', end: 'Ende (ms)',
		trimError: 'Geben Sie ganze Millisekunden ein. Der Start muss mindestens null sein. Das Ende muss nach dem Start und innerhalb der Aufnahme liegen.',
		remote: 'Vorschau für das Fernpublikum', local: 'Nur lokale Vorschau. Es läuft keine Übertragung.',
		follow: 'Vortrag folgen', following: 'Folgt dem Vortrag', browsing: 'Eigenständige Navigation',
		route: 'Rundweg am Fluss', table: 'Streckenabschnitte', chart: 'Anstieg je Abschnitt',
		pier: 'Anleger', park: 'Park', lake: 'See', distance: 'Strecke (km)', ascent: 'Anstieg (m)',
		destination: 'Ziel', metres: 'm',
		routeNote: 'Fragen Sie, wer schon einmal am Fluss entlanggefahren ist.',
		tableNote: 'Planen Sie eine Trinkpause im Park ein.',
		chartNote: 'Weisen Sie auf den stärksten Anstieg auf dem Weg zum See hin.'
	}
};

export function sampleDeck(t: Labels): Slide[] {
	const stops = [t.pier, t.park, t.lake];
	const distance = [3, 5, 4];
	const climb = [12, 24, 48];
	return [
		{
			id: 'route', title: t.route, notes: t.routeNote, visual: { kind: 'shapes', stops },
			timing: {
				transition: 'fade', transitionMs: 500, animation: 'rise', animationMs: 700,
				trim: { durationMs: 9000, startMs: 1000, endMs: 7000 }
			}
		},
		{
			id: 'segments', title: t.table, notes: t.tableNote,
			visual: {
				kind: 'table', columns: [t.destination, t.distance, t.ascent],
				rows: stops.map((stop, i) => [stop, String(distance[i]), String(climb[i])])
			},
			timing: {
				transition: 'push', transitionMs: 400, animation: 'appear', animationMs: 500,
				trim: { durationMs: 8000, startMs: 0, endMs: 6500 }
			}
		},
		{
			id: 'climb', title: t.chart, notes: t.chartNote,
			visual: { kind: 'chart', unit: t.metres, bars: stops.map((label, i) => ({ label, value: climb[i] })) },
			timing: {
				transition: 'fade', transitionMs: 600, animation: 'rise', animationMs: 800,
				trim: { durationMs: 7000, startMs: 500, endMs: 7000 }
			}
		}
	];
}
