/** Local messages for the host. Do not interpolate document or account data. */
export const handoffCopy = {
	en: {
		lookup: "Checking whether Drive saved your changes. Please wait before trying again.",
		conflict: "Review your changes alongside the Drive version before choosing which to keep.",
		blocked: "Sync paused. Your edits are still pending.",
		revoked: "Access could not be verified. Sync stopped and the pending queue was cleared.",
	},
	zh: {
		lookup: "正在核实云盘是否已保存您的更改。请稍候再试。",
		conflict: "请先比较您的更改和云盘版本，再决定保留哪个版本。",
		blocked: "同步已暂停。您的更改仍待同步。",
		revoked: "无法验证您的访问权限。同步已停止，待同步队列已清空。",
	},
	de: {
		lookup: "Drive prüft, ob Ihre Änderungen gespeichert wurden. Bitte warten Sie.",
		conflict: "Vergleichen Sie Ihre Änderungen mit der Drive-Version, bevor Sie sich entscheiden.",
		blocked: "Die Synchronisierung pausiert. Ihre Änderungen stehen noch aus.",
		revoked: "Zugriff unbestätigt. Die Synchronisierung wurde gestoppt und die Warteschlange geleert.",
	},
} as const satisfies Record<
	"en" | "zh" | "de",
	Record<"lookup" | "conflict" | "blocked" | "revoked", string>
>;
