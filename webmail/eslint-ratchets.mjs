import svelte from 'eslint-plugin-svelte';

/**
 * Validate that a ratchet baseline object is well-formed (POSIX src/ paths,
 * non-empty occurrence fingerprints, non-empty reason).
 */
export function assertRatchetBaselineWellFormed(baseline, label) {
	if (!baseline || typeof baseline !== 'object' || Array.isArray(baseline)) {
		throw new Error(`${label} baseline must be a plain object`);
	}
	for (const [file, entry] of Object.entries(baseline)) {
		if (file.includes('\\') || !file.startsWith('src/')) {
			throw new Error(`${label} baseline key '${file}' must be a POSIX webmail-relative path starting with src/`);
		}
		if (
			!entry ||
			typeof entry !== 'object' ||
			Array.isArray(entry) ||
			!Array.isArray(entry.occurrences) ||
			entry.occurrences.length < 1 ||
			!entry.occurrences.every((fp) => typeof fp === 'string' && fp.trim().length > 0) ||
			typeof entry.reason !== 'string' ||
			entry.reason.trim().length < 8
		) {
			throw new Error(
				`${label} baseline entry '${file}' must carry a non-empty occurrences array and a non-empty reason`
			);
		}
	}
}

/**
 * Extract the brace-balanced `{#each ...}` opening tag (excluding its body)
 * with whitespace collapsed so edits inside the loop body never invalidate
 * unrelated baseline fingerprints.
 */
export function extractEachHeaderFingerprint(sourceCode, node) {
	const full = sourceCode.getText(node);
	let depth = 0;
	for (let i = 0; i < full.length; i += 1) {
		const ch = full[i];
		if (ch === '{') depth += 1;
		else if (ch === '}') {
			depth -= 1;
			if (depth === 0) return full.slice(0, i + 1).replace(/\s+/g, ' ').trim();
		}
	}
	return full.split(/\r?\n/)[0].replace(/\s+/g, ' ').trim();
}

/**
 * Whitespace-collapsed source snippet for single-expression rules such as
 * `svelte/prefer-svelte-reactivity`.
 */
export function extractNodeFingerprint(sourceCode, node) {
	return sourceCode.getText(node).replace(/\s+/g, ' ').trim();
}

function countBy(fingerprints) {
	const counts = new Map();
	for (const fp of fingerprints) counts.set(fp, (counts.get(fp) ?? 0) + 1);
	return counts;
}

/**
 * Wrap an eslint-plugin-svelte rule with an exact-occurrence multiset ratchet.
 */
export function createRatchetedSvelteRule({
	upstreamRule,
	baseline,
	fingerprint,
	messageNoun,
	docsDescription,
	fixGuidance,
}) {
	return {
		meta: {
			type: upstreamRule.meta?.type ?? 'problem',
			docs: { description: docsDescription },
			schema: [
				{
					type: 'object',
					properties: {
						baseline: {
							type: 'object',
							additionalProperties: {
								type: 'object',
								properties: {
									occurrences: { type: 'array', items: { type: 'string', minLength: 1 }, minItems: 1 },
									reason: { type: 'string' },
								},
								required: ['occurrences', 'reason'],
								additionalProperties: false,
							},
						},
					},
					additionalProperties: false,
				},
			],
			messages: {
				noBaseline:
					'{{label}} in {{file}} has no baseline entry ([{{fingerprint}}]). {{guidance}}',
				unknownOccurrence:
					'{{label}} occurrence [{{fingerprint}}] in {{file}} is not in the frozen baseline multiset — replacing an old occurrence at an unchanged count fails this ratchet. {{guidance}} Baseline reason: {{reason}}',
				staleBaseline:
					'{{label}} baseline for {{file}} has stale occurrence(s) [{{missing}}] that no longer exist — shrink or remove the baseline entry in the same change. Baseline reason: {{reason}}',
			},
		},
		create(context) {
			const filename = String(context.filename ?? '').replace(/\\/g, '/');
			const cwd = String(context.cwd ?? '').replace(/\\/g, '/').replace(/\/+$/, '');
			const cwdPrefix = cwd ? `${cwd}/` : '';
			let relPath = null;
			if (cwdPrefix && filename.startsWith(cwdPrefix)) {
				const candidate = filename.slice(cwdPrefix.length);
				if (candidate.startsWith('src/')) relPath = candidate;
			}
			if (!relPath) {
				const lastIdx = filename.lastIndexOf('/src/');
				if (lastIdx !== -1) relPath = filename.slice(lastIdx + 1);
				else if (filename.startsWith('src/')) relPath = filename;
			}
			if (!relPath) return {};
			const options = context.options[0] ?? {};
			const activeBaseline = options.baseline ?? baseline;
			const captured = [];

			// ESLint 9 freezes context.report non-configurable, so derive a child object via Object.create.
			const wrappedContext = Object.create(context, {
				report: {
					value: (descriptor) => {
						const fp = descriptor.node
							? fingerprint(context.sourceCode, descriptor.node)
							: String(descriptor.messageId ?? 'occurrence');
						captured.push({ descriptor, fp });
					},
				},
			});

			const listeners = upstreamRule.create(wrappedContext);
			const origExit = listeners['Program:exit'];
			return {
				...listeners,
				'Program:exit'(node) {
					if (origExit) origExit.call(this, node);
					const entry = activeBaseline[relPath];
					if (!entry) {
						for (const item of captured) {
							context.report({
								...(item.descriptor.node
									? { node: item.descriptor.node }
									: { loc: item.descriptor.loc ?? node.loc }),
								messageId: 'noBaseline',
								data: { label: messageNoun, file: relPath, fingerprint: item.fp, guidance: fixGuidance },
							});
						}
						return;
					}

					const expected = countBy(entry.occurrences);
					const seen = new Map();
					for (const item of captured) {
						const count = seen.get(item.fp) ?? 0;
						seen.set(item.fp, count + 1);
						if (count >= (expected.get(item.fp) ?? 0)) {
							context.report({
								...(item.descriptor.node
									? { node: item.descriptor.node }
									: { loc: item.descriptor.loc ?? node.loc }),
								messageId: 'unknownOccurrence',
								data: {
									label: messageNoun,
									file: relPath,
									fingerprint: item.fp,
									guidance: fixGuidance,
									reason: entry.reason,
								},
							});
						}
					}

					const missing = [];
					for (const [fp, expectedCount] of expected) {
						const present = seen.get(fp) ?? 0;
						for (let i = present; i < expectedCount; i += 1) missing.push(fp);
					}
					if (missing.length > 0) {
						context.report({
							node: captured[0]?.descriptor.node ?? context.sourceCode.ast,
							messageId: 'staleBaseline',
							data: {
								label: messageNoun,
								file: relPath,
								missing: missing.join(' | '),
								reason: entry.reason,
							},
						});
					}
				},
			};
		},
	};
}

// ── Frozen require-each-key baseline (42 files / 93 static or legacy loops) ──
export const REQUIRE_EACH_KEY_BASELINE = {
	"src/lib/admin/offline/DeviceApprovalQueue.svelte": {
		"occurrences": [
			"{#each [1, 2, 3, 4, 5] as _}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/lib/admin/offline/OfflinePolicyEditor.svelte": {
		"occurrences": [
			"{#each [1, 2, 3] as _}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/lib/admin/offline/PrecedenceExplainer.svelte": {
		"occurrences": [
			"{#each tiers as tier, i}",
			"{#each gatePills as pill, i}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/lib/components/ApprovalDetail.svelte": {
		"occurrences": [
			"{#each drive.requestedCapabilities as capability}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/lib/components/AvailabilityGrid.svelte": {
		"occurrences": [
			"{#each row.buckets as bucket, i}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/lib/components/OrgChart.svelte": {
		"occurrences": [
			"{#each managers as m}",
			"{#each buildTree(reports, null) as node}",
			"{#each node.children as child}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/lib/components/RichTextEditorToolbar.svelte": {
		"occurrences": [
			"{#each groups as group}",
			"{#each group as btn}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/lib/components/ShareMailboxDialog.svelte": {
		"occurrences": [
			"{#each Array(2) as _unused}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/lib/components/WatermarkOverlay.svelte": {
		"occurrences": [
			"{#each tiles as _}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/lib/components/admin/AccessReviewsPanel.svelte": {
		"occurrences": [
			"{#each [1, 2, 3] as _}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/lib/components/admin/AdminSignInActivity.svelte": {
		"occurrences": [
			"{#each Array(5) as _}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/lib/components/admin/AssistDrawer.svelte": {
		"occurrences": [
			"{#each suggestedQuestions as q}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/lib/components/admin/identity/IdentityModelConsole.svelte": {
		"occurrences": [
			"{#each sections as item, index}",
			"{#each sections as item}",
			"{#each people.slice(0, 10) as person}",
			"{#each conflicts.slice(0, 6) as conflict}",
			"{#each events.slice(0, 6) as event}",
			"{#each Object.entries(detail.secretConfigured) as [name, configured]}",
			"{#each sources as source}",
			"{#each people as person}",
			"{#each detail.links as link}",
			"{#each detail.fieldAuthority as row}",
			"{#each detail.entitlementProvenance as grant}",
			"{#each detail.transitionHistory as item}",
			"{#each detail.linkHistory as item}",
			"{#each people as person}",
			"{#each conflicts as conflict}",
			"{#each detail.allowedDecisions as decision}",
			"{#each detail.decisionHistory as item}",
			"{#each conflicts as conflict}",
			"{#each detail.steps ?? [] as step}",
			"{#each detail.effects as effect}",
			"{#each transitions as item}",
			"{#each filteredEvents as event}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/lib/components/ui/Slider.svelte": {
		"occurrences": [
			"{#each stops as stop, i}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/routes/admin/(identity)/conditional-access/auth-strengths/+page.svelte": {
		"occurrences": [
			"{#each s.combinations as combo, ci}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/routes/admin/(identity)/conditional-access/auth-strengths/AuthStrengthMatrix.svelte": {
		"occurrences": [
			"{#each FACTORS as factor}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/routes/admin/(identity)/conditional-access/named-locations/+page.svelte": {
		"occurrences": [
			"{#each loc.cidrs as cidr}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/routes/admin/(identity)/identity/+page.svelte": {
		"occurrences": [
			"{#each Object.keys(groupMappings[gmType] || {}) as id}",
			"{#each mappings as gm, i}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/routes/admin/(logs)/audit/+page.svelte": {
		"occurrences": [
			"{#each AREA_CHIPS as area}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/routes/admin/(logs)/threats/+page.svelte": {
		"occurrences": [
			"{#each RISK_OPTIONS as opt}",
			"{#each [0, 1, 2] as i}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/routes/admin/(mail)/dmarc/+page.svelte": {
		"occurrences": [
			"{#each stats.byDomain as d}",
			"{#each trend as d}",
			"{#each failures as f}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/routes/admin/(mail)/dns/+page.svelte": {
		"occurrences": [
			"{#each recordCards as rc}",
			"{#each tlsPolicy.enforce_domains as d}",
			"{#each tlsPolicy.skip_domains as d}",
			"{#each h.checks as c}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/routes/admin/(mail)/exchange-replacement/+page.svelte": {
		"occurrences": [
			"{#each projects as project}",
			"{#each views as view}",
			"{#each runs as run}",
			"{#each registry?.capabilities ?? [] as capability}",
			"{#each registry?.capabilities??[] as capability}",
			"{#each permissionKeys as permission}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/routes/admin/(mail)/reports/+page.svelte": {
		"occurrences": [
			"{#each data.daily as d}",
			"{#each data.topSenders as s}",
			"{#each data.topRecipients as s}",
			"{#each data.ruleTriggers as s}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/routes/admin/(mail)/retention/+page.svelte": {
		"occurrences": [
			"{#each pruneResult as r}",
			"{#each policies as policy}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/routes/admin/(mail)/rules/+page.svelte": {
		"occurrences": [
			"{#each dlpTestResults as r}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/routes/admin/(mail)/spam/+page.svelte": {
		"occurrences": [
			"{#each d.top_users ?? [] as u}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/routes/admin/(mail)/storage/+page.svelte": {
		"occurrences": [
			"{#each s.pools as pool}",
			"{#each srv.drives as d}",
			"{#each a.details as d}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/routes/admin/(mail)/trace/+page.svelte": {
		"occurrences": [
			"{#each eventOptions as opt}",
			"{#each records as r}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/routes/admin/(system)/apps/+page.svelte": {
		"occurrences": [
			"{#each op.allowedActions as action}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/routes/admin/(system)/deploy/+page.svelte": {
		"occurrences": [
			"{#each ds.steps as step}",
			"{#each nodes as node, i}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/routes/admin/(system)/features/+page.svelte": {
		"occurrences": [
			"{#each Object.keys(PRESETS) as preset}",
			"{#each featureOperatorWarnings(toggleTarget, toggleDesired, toggles) as warning}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/routes/admin/(system)/office/+page.svelte": {
		"occurrences": [
			"{#each featureControls as f}",
			"{#each wizardSteps as item}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/routes/admin/content-search/+page.svelte": {
		"occurrences": [
			"{#each results as r}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/routes/admin/ediscovery/+page.svelte": {
		"occurrences": [
			"{#each results as r}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/routes/admin/mam/devices/+page.svelte": {
		"occurrences": [
			"{#each platforms as p}",
			"{#each filteredDevices as d}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/routes/admin/mam/devices/[id]/+page.svelte": {
		"occurrences": [
			"{#each events as evt}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/routes/admin/mam/policies/+page.svelte": {
		"occurrences": [
			"{#each globalPolicies as p}",
			"{#each groupPolicies as p}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/routes/settings/language/+page.svelte": {
		"occurrences": [
			"{#each locales as lang}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/routes/settings/migration/+page.svelte": {
		"occurrences": [
			"{#each Object.entries(progress) as [phase, stats]}",
			"{#each errorLog as err}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/routes/settings/notifications/+page.svelte": {
		"occurrences": [
			"{#each dayNames as day, i}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	},
	"src/routes/settings/sharing/+page.svelte": {
		"occurrences": [
			"{#each Array(3) as _unused}",
			"{#each Array(2) as _unused}"
		],
		"reason": "Static or legacy {#each} block frozen by #708 C1; key it cleanly when modifying."
	}
};

assertRatchetBaselineWellFormed(REQUIRE_EACH_KEY_BASELINE, 'require-each-key');

// ── Frozen prefer-svelte-reactivity baseline (65 files / 187 legacy sites) ──
export const PREFER_SVELTE_REACTIVITY_BASELINE = {
	"src/lib/chat/store.svelte.ts": {
		"occurrences": [
			"new Date()",
			"new Date()",
			"new Date()",
			"new Date()",
			"new Map<string, ReturnType<typeof setTimeout>>()",
			"new Map<number, Promise<number>>()",
			"new Map<string, Promise<void>>()",
			"new Map<string, AbortController>()",
			"new Map<number, number>()",
			"new Map<number, Promise<void>>()",
			"new Map<number, number>()",
			"new Map<number, number>()",
			"new Set<number>()",
			"new Set<number>()",
			"new Set<number>()",
			"new Set(rows.map((r) => r.messageId))"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/CalendarApp.svelte": {
		"occurrences": [
			"new Date($selectedDate)",
			"new Date($selectedDate)",
			"new Date(d.getFullYear(), d.getMonth(), 1)",
			"new Date(start)",
			"new Date(date)",
			"new Date(date)",
			"new Date(d)",
			"new Date(start)",
			"new Date(date)",
			"new Date(date)",
			"new Date(date)",
			"new Date(d)",
			"new Date(ms)",
			"new Date(d.evStart)",
			"new Date(startBase)",
			"new Map<string, any[]>()",
			"new Map<string, Task[]>()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/CommandPalette.svelte": {
		"occurrences": [
			"new Map<Category, CommandAction[]>()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/ComposeScreen.svelte": {
		"occurrences": [
			"new Date()",
			"new Date()",
			"new Map<string, BusyInterval[]>()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/ContactsApp.svelte": {
		"occurrences": [
			"new Set<string>()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/DirectorySidebar.svelte": {
		"occurrences": [
			"new Map<string, TreeNode>()",
			"new Set(expanded)"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/FollowUpPicker.svelte": {
		"occurrences": [
			"new Date()",
			"new Date()",
			"new Date()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/WelcomeTour.svelte": {
		"occurrences": [
			"new Set((priorDescription ?? '').split(/\\s+/).filter(Boolean))"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/admin/AccessReviewCampaign.svelte": {
		"occurrences": [
			"new Set(selected)",
			"new Set(selected)",
			"new Set(selected)",
			"new Set(busyItems)",
			"new Set(busyItems)"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/admin/DepartmentTreePicker.svelte": {
		"occurrences": [
			"new Set<number>()",
			"new Set<number>()",
			"new Set(expanded)"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/admin/RoleEditorDialog.svelte": {
		"occurrences": [
			"new Set(selected)"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/admin/RoleMembersPanel.svelte": {
		"occurrences": [
			"new Map<number, string>()",
			"new Map<string, number[]>()",
			"new Set(bulkSelectedIds)",
			"new Set(selectedIds)"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/admin/ScopeSetEditor.svelte": {
		"occurrences": [
			"new Map<number, { name: string; userCount: number }>()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/admin/ScopeSetMemberControl.svelte": {
		"occurrences": [
			"new Map<number, { name: string; userCount: number }>()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/admin/SignInTrace.svelte": {
		"occurrences": [
			"new URLSearchParams()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/admin/drive/AdminAuditPanel.svelte": {
		"occurrences": [
			"new Set(expanded)"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/chat/ChannelList.svelte": {
		"occurrences": [
			"new Set<number>()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/chat/Composer.svelte": {
		"occurrences": [
			"new Date()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/chat/SearchView.svelte": {
		"occurrences": [
			"new Map<number, ChatMessage[]>()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/chat/ThreadPane.svelte": {
		"occurrences": [
			"new Map<number, StoreMessage>()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/drive/DriveApp.svelte": {
		"occurrences": [
			"new Map<number, number>()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/drive/DriveQuickView.svelte": {
		"occurrences": [
			"new Map<string, DriveQuickViewItem[]>()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/drive/DriveTree.svelte": {
		"occurrences": [
			"new Map()",
			"new Set()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/drive/VersionDrawer.svelte": {
		"occurrences": [
			"new Map<number | null, DriveVersion[]>()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/mail/MailWorkRail.svelte": {
		"occurrences": [
			"new Date(to)"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/mail/MessageList.svelte": {
		"occurrences": [
			"new Map<string, number>()",
			"new Map<string, number>()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/mail/ReadingPane.svelte": {
		"occurrences": [
			"new Map<string, string[]>()",
			"new Set(expandedIds)"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/meet/CaptionsOverlay.svelte": {
		"occurrences": [
			"new Map<string, CaptionSegment>()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/meet/MeetingRoom.svelte": {
		"occurrences": [
			"new Map<number, string>()",
			"new Map<string, string>()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/meet/SemanticReplayPanel.svelte": {
		"occurrences": [
			"new Map<number, ReturnType<typeof replayFidelityNotice>>()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/ui/Toast.svelte": {
		"occurrences": [
			"new Set(pendingActions)",
			"new Set(pendingActions)"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/components/ui/toasts.svelte.ts": {
		"occurrences": [
			"new Map<number, TimerState>()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/drive/versionSave.svelte.ts": {
		"occurrences": [
			"new Date()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/meet/presentationStore.svelte.ts": {
		"occurrences": [
			"new Date()",
			"new Date()",
			"new Map<string, Promise<void>>()",
			"new Set<ReturnType<typeof setTimeout>>()",
			"new Set<() => void>()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/meet/room.svelte.ts": {
		"occurrences": [
			"new Map<string, ReturnType<typeof setTimeout>>()",
			"new Map<string, number>()",
			"new Map()",
			"new Set()",
			"new Set(this.raisedHands)",
			"new Set(this.raisedHands)",
			"new Set()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/stores/calendarEvents.svelte.ts": {
		"occurrences": [
			"new Set(this.events.map((e) => e.id))"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/stores/calendarSubscriptions.svelte.ts": {
		"occurrences": [
			"new Date(lastFetchAt)"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/stores/composeStore.svelte.ts": {
		"occurrences": [
			"new Date(this.scheduledAt)",
			"new Date(this.scheduledAt)",
			"new Map<string, File>()",
			"new Map<string, AbortController>()",
			"new URLSearchParams()",
			"new URLSearchParams()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/stores/emailActionStore.svelte.ts": {
		"occurrences": [
			"new Map<string, Promise<unknown>>()",
			"new Map(this.host.threads)"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/stores/inboxStore.svelte.ts": {
		"occurrences": [
			"new Date(r.receivedAt)",
			"new Date(r.receivedAt)",
			"new Date(b.receivedAt!)",
			"new Date(a.receivedAt!)",
			"new Date(a.receivedAt ?? 0)",
			"new Date(b.receivedAt ?? 0)",
			"new Map()",
			"new Map(snippets.map((s) => [s.emailId, s]))",
			"new Map<string, InboxThread>()",
			"new Map<string, InboxThread>()",
			"new Map()",
			"new Set()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/stores/pushHandler.svelte.ts": {
		"occurrences": [
			"new Set<Registration>()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/stores/reminders.svelte.ts": {
		"occurrences": [
			"new Date()",
			"new Date()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/stores/scheduling.svelte.ts": {
		"occurrences": [
			"new Date(rangeStart)",
			"new Date(rangeEnd)",
			"new Date(t)",
			"new Date(t + bucketMs)",
			"new Date(interval.start)",
			"new Date(interval.end)",
			"new Date(timeRange.start)",
			"new Date(timeRange.end)",
			"new Date(iv.start)",
			"new Date(iv.end)",
			"new Date(iv.start)",
			"new Date(iv.end)",
			"new Date(startTime + runStart * bucketMs)",
			"new Date(startTime + runEnd * bucketMs)",
			"new Date(now)",
			"new Date(now)",
			"new Map()",
			"new Map()",
			"new Set()",
			"new Set()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/lib/tasks/actionCoordinator.svelte.ts": {
		"occurrences": [
			"new Map<string, Promise<unknown>>()",
			"new Map<string, string>()",
			"new Set<string>()",
			"new Set(this.#busyKeys)",
			"new Set(this.#busyKeys)",
			"new Set(this.#busyKeys)",
			"new Set(this.#busyKeys)"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/routes/+page.svelte": {
		"occurrences": [
			"new URLSearchParams({ provider: name })"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/routes/admin/(access)/chat-compliance/EDiscoveryPanel.svelte": {
		"occurrences": [
			"new Set<number>()",
			"new Set(excludedChannelIds)"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/routes/admin/(access)/my-roles/+page.svelte": {
		"occurrences": [
			"new Set<number>()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/routes/admin/(access)/scope-sets/+page.svelte": {
		"occurrences": [
			"new Map<number, { depts: number; groups: number; users: number }>()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/routes/admin/(identity)/device-lockdown/+page.svelte": {
		"occurrences": [
			"new URLSearchParams()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/routes/admin/(logs)/auth-log/+page.svelte": {
		"occurrences": [
			"new URLSearchParams()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/routes/admin/(mail)/background-jobs/+page.svelte": {
		"occurrences": [
			"new Set(confirming)",
			"new Set(retrying)"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/routes/admin/(mail)/migration/+page.svelte": {
		"occurrences": [
			"new Set(selectedJobs)"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/routes/admin/(mail)/quarantine/+page.svelte": {
		"occurrences": [
			"new URLSearchParams({ status, limit: '50' })"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/routes/admin/(mail)/queue/+page.svelte": {
		"occurrences": [
			"new Set(retrying)",
			"new Set(retrying)",
			"new Set(retrying)",
			"new Set(retrying)"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/routes/admin/(mail)/rules/+page.svelte": {
		"occurrences": [
			"new Set(toggling)"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/routes/admin/(system)/logs/+page.svelte": {
		"occurrences": [
			"new URLSearchParams({ since, limit: '200' })",
			"new URLSearchParams({ since, limit: '200' })",
			"new URLSearchParams({ since, limit: '10000' })"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/routes/admin/(system)/welcome-email/welcomeForm.svelte.ts": {
		"occurrences": [
			"new Set([...Object.keys(a.locales), ...Object.keys(b.locales)])",
			"new Set<string>()",
			"new Set<string>()",
			"new Set<string>(WELCOME_TOKENS)"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/routes/admin/content-search/+page.svelte": {
		"occurrences": [
			"new Set(selected)"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/routes/admin/ediscovery/+page.svelte": {
		"occurrences": [
			"new Set(selected)"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/routes/admin/mam/devices/+page.svelte": {
		"occurrences": [
			"new Set(selectedIds)"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/routes/book/[slug]/+page.svelte": {
		"occurrences": [
			"new Date()",
			"new Date(start)",
			"new Map<string, BookingSlot[]>()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/routes/inbox/+page.svelte": {
		"occurrences": [
			"new Date()",
			"new URLSearchParams()",
			"new URLSearchParams()"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/routes/quarantine/+page.svelte": {
		"occurrences": [
			"new Map<number, ReturnType<typeof setTimeout>>()",
			"new Set(acting)"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/routes/recover/+page.svelte": {
		"occurrences": [
			"new Set(processing)",
			"new Set(selectedIds)",
			"new Set(processing)",
			"new Set(selectedIds)",
			"new Set(selectedIds)"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	},
	"src/routes/settings/security/+page.svelte": {
		"occurrences": [
			"new URLSearchParams({ limit: '200', offset: String(offset) })"
		],
		"reason": "Legacy non-reactive Date/Map/Set/URLSearchParams instantiation frozen by #708 C1; migrate to svelte/reactivity or untrack intentionally."
	}
};

assertRatchetBaselineWellFormed(PREFER_SVELTE_REACTIVITY_BASELINE, 'prefer-svelte-reactivity');

export const ratchetedRequireEachKeyRule = createRatchetedSvelteRule({
	upstreamRule: svelte.rules['require-each-key'],
	baseline: REQUIRE_EACH_KEY_BASELINE,
	fingerprint: extractEachHeaderFingerprint,
	messageNoun: 'Unkeyed {#each} block',
	docsDescription: 'Require explicit keys on {#each} blocks (exact-occurrence ratchet for grandfathered static/legacy sites).',
	fixGuidance: 'Add an explicit unique `(key)` expression to the {#each} block.',
});

export const ratchetedPreferSvelteReactivityRule = createRatchetedSvelteRule({
	upstreamRule: svelte.rules['prefer-svelte-reactivity'],
	baseline: PREFER_SVELTE_REACTIVITY_BASELINE,
	fingerprint: extractNodeFingerprint,
	messageNoun: 'Non-reactive collection/date instantiation (prefer-svelte-reactivity)',
	docsDescription: 'Enforce reactive SvelteDate/SvelteMap/SvelteSet/SvelteURL/SvelteURLSearchParams in reactive Svelte modules (exact-occurrence ratchet).',
	fixGuidance: 'Use svelte/reactivity primitives (or untrack if intentionally non-reactive).',
});

export const setjoinRatchetPlugin = {
	rules: {
		'require-each-key': ratchetedRequireEachKeyRule,
		'prefer-svelte-reactivity': ratchetedPreferSvelteReactivityRule,
	},
};
