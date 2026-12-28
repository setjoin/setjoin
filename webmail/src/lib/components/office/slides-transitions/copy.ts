import type { Locale } from '$lib/i18n';
import type { TransitionCategory } from './transition';

interface Labels {
	title: string;
	category: string;
	samples: Record<TransitionCategory, string>;
	descriptions: Record<TransitionCategory, string>;
	duration: string;
	automatic: string;
	delay: string;
	categoryError: string;
	durationError: string;
	delayError: string;
	reduce: string;
	system: string;
	still: string;
	play: string;
	stop: string;
	playing: string;
	preview: string;
	timing: (duration: string, delay: string | null) => string;
}

export const copy: Record<Locale, Labels> = {
	en: {
		title: 'Slide transition',
		category: 'Transition category',
		samples: {
			subtle: 'Subtle · Fade', exciting: 'Exciting · Curtains',
			dynamic: 'Dynamic · Pan', morph: 'Morph · Objects'
		},
		descriptions: {
			subtle: 'The circle on the left fades out as the square on the right appears.',
			exciting: 'The next slide appears from the center out to both sides.',
			dynamic: 'Both slides move left together, bringing the square into view.',
			morph: 'The circle moves to the right and changes into a square.'
		},
		duration: 'Duration (seconds)',
		automatic: 'Advance automatically',
		delay: 'Delay after transition (seconds)',
		categoryError: 'Please select a transition category.',
		durationError: 'Please enter a duration of 0.1 to 10 seconds with up to three decimal places.',
		delayError: 'Please enter a delay of 0 to 86,400 seconds with up to three decimal places.',
		reduce: 'Reduce motion in preview',
		system: 'Your system requests reduced motion.',
		still: 'Static preview with both slides side by side.',
		play: 'Play preview',
		stop: 'Stop preview',
		playing: 'Playing transition.',
		preview: 'Transition preview',
		timing: (duration, delay) => `${duration} s. ` + (delay === null
			? 'Advance on click.' : `Advance automatically after ${delay} s.`)
	},
	zh: {
		title: '幻灯片切换',
		category: '切换类别',
		samples: {
			subtle: '细微 · 淡化', exciting: '华丽 · 帘式',
			dynamic: '动态内容 · 平移', morph: '平滑 · 对象'
		},
		descriptions: {
			subtle: '左侧的圆形逐渐淡出，右侧的正方形逐渐显现。',
			exciting: '下一张幻灯片从中间向两侧展开。',
			dynamic: '两张幻灯片同时向左平移，正方形随之进入画面。',
			morph: '圆形向右移动并逐渐变为正方形。'
		},
		duration: '持续时间（秒）',
		automatic: '自动换片',
		delay: '切换结束后的等待时间（秒）',
		categoryError: '请您选择切换类别。',
		durationError: '请您输入 0.1 至 10 秒的持续时间，最多保留三位小数。',
		delayError: '请您输入 0 至 86,400 秒的等待时间，最多保留三位小数。',
		reduce: '减少预览中的动态效果',
		system: '您的系统已启用减少动态效果设置。',
		still: '静态预览并排显示两张幻灯片。',
		play: '播放预览',
		stop: '停止预览',
		playing: '正在播放切换效果。',
		preview: '切换预览',
		timing: (duration, delay) => `持续 ${duration} 秒。` + (delay === null
			? '单击时换片。' : `${delay} 秒后自动换片。`)
	},
	de: {
		title: 'Folienübergang',
		category: 'Übergangskategorie',
		samples: {
			subtle: 'Dezent · Verblassen', exciting: 'Spektakulär · Vorhang',
			dynamic: 'Dynamisch · Schwenken', morph: 'Morphen · Objekte'
		},
		descriptions: {
			subtle: 'Der Kreis links verblasst, während rechts das Quadrat erscheint.',
			exciting: 'Die nächste Folie wird von der Mitte zu beiden Seiten hin sichtbar.',
			dynamic: 'Beide Folien bewegen sich nach links und das Quadrat kommt ins Bild.',
			morph: 'Der Kreis bewegt sich nach rechts und wird zu einem Quadrat.'
		},
		duration: 'Dauer (Sekunden)',
		automatic: 'Automatisch weiterschalten',
		delay: 'Wartezeit nach dem Übergang (Sekunden)',
		categoryError: 'Wählen Sie eine Übergangskategorie aus.',
		durationError: 'Geben Sie eine Dauer von 0,1 bis 10 Sekunden mit bis zu drei Nachkommastellen ein.',
		delayError: 'Geben Sie eine Wartezeit von 0 bis 86.400 Sekunden mit bis zu drei Nachkommastellen ein.',
		reduce: 'Bewegung in der Vorschau reduzieren',
		system: 'In Ihrem System ist die Option für reduzierte Bewegung aktiviert.',
		still: 'Die statische Vorschau zeigt beide Folien nebeneinander.',
		play: 'Vorschau starten',
		stop: 'Vorschau beenden',
		playing: 'Der Übergang wird abgespielt.',
		preview: 'Übergangsvorschau',
		timing: (duration, delay) => `${duration} s. ` + (delay === null
			? 'Bei Klick weiterschalten.' : `Nach ${delay} s automatisch weiterschalten.`)
	}
};
