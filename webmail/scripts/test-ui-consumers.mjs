#!/usr/bin/env node
/**
 * Targeted test runner for UI primitive consumers.
 * Usage: npm run test:consumers -- Table [CommandBar ...]
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, basename, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const __dirname = dirname(fileURLToPath(import.meta.url));
const webmailDir = resolve(__dirname, '..');
const srcDir = join(webmailDir, 'src');

const rawArgs = process.argv.slice(2).filter((a) => a !== '--' && a.trim().length > 0);
if (rawArgs.length === 0) {
	console.error('Usage: npm run test:consumers -- <PrimitiveName> [<PrimitiveName> ...]');
	process.exit(2);
}

const targets = new Set(rawArgs.map((arg) => arg.replace(/\.(svelte|ts)$/i, '').trim()));

function walk(dir) {
	const out = [];
	for (const entry of readdirSync(dir, { withFileTypes: true })) {
		const full = join(dir, entry.name);
		if (entry.isDirectory()) {
			out.push(...walk(full));
		} else if (/\.(svelte|ts|js)$/.test(entry.name)) {
			out.push(full);
		}
	}
	return out;
}

function isTestFile(rel) {
	return /\.(?:test|spec)\.(?:ts|js)$|\.svelte\.test\.(?:ts|js)$/.test(rel);
}

function importsAnyPrimitive(content, names) {
	for (const name of names) {
		const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
		// Named barrel import: import { ..., Table, ... } from '$lib/components/ui'
		const barrelNamed = new RegExp(
			`import\\s+(?:type\\s+)?\\{[^}]*\\b${escaped}\\b[^}]*\\}\\s+from\\s+['"]\\$lib/components/ui['"]`,
			's',
		);
		// Direct import: '$lib/components/ui/Table.svelte' or '$lib/components/ui/table'
		const directPath = new RegExp(`['"]\\$lib/components/ui/${escaped}(?:\\.(?:svelte|ts))?['"]`, 'i');
		if (barrelNamed.test(content) || directPath.test(content)) {
			return true;
		}
	}
	return false;
}

const allFiles = walk(srcDir);
const consumerFiles = new Set();
const testFiles = new Set();

// 1. Include primitive-owned tests under src/lib/components/ui/
for (const full of allFiles) {
	const rel = relative(webmailDir, full).replace(/\\/g, '/');
	if (!rel.startsWith('src/lib/components/ui/') || !isTestFile(rel)) continue;
	const stem = basename(full).replace(/\.(?:svelte\.)?(?:test|spec)\.(?:ts|js)$/i, '');
	for (const name of targets) {
		if (stem.toLowerCase() === name.toLowerCase()) {
			testFiles.add(rel);
		}
	}
}

// 2. Find production consumers outside src/lib/components/ui/
for (const full of allFiles) {
	const rel = relative(webmailDir, full).replace(/\\/g, '/');
	if (rel.startsWith('src/lib/components/ui/')) continue;
	const content = readFileSync(full, 'utf-8');
	if (!importsAnyPrimitive(content, targets)) continue;
	if (isTestFile(rel)) {
		testFiles.add(rel);
	} else {
		consumerFiles.add(full);
	}
}

// 3. Resolve colocated and sibling tests for each consumer file
for (const full of consumerFiles) {
	const dir = dirname(full);
	const file = basename(full);
	const stem = file.replace(/\.(svelte|ts|js)$/i, '');
	const folderName = basename(dir);
	const candidateBases = stem === '+page' || stem === '+layout' ? ['page', folderName, stem] : [stem];

	for (const base of candidateBases) {
		for (const ext of ['.test.ts', '.svelte.test.ts', '.test.js']) {
			const candidate = join(dir, `${base}${ext}`);
			if (existsSync(candidate)) {
				testFiles.add(relative(webmailDir, candidate).replace(/\\/g, '/'));
			}
		}
	}
}

const sortedTests = [...testFiles].sort();
if (sortedTests.length === 0) {
	console.log(`No consumer tests found for: ${[...targets].join(', ')}`);
	process.exit(0);
}

console.log(`Running ${sortedTests.length} test suite(s) for ${[...targets].join(', ')}:`);
for (const file of sortedTests) {
	console.log(`  - ${file}`);
}

const vitestBin = join(webmailDir, 'node_modules', 'vitest', 'vitest.mjs');
const res = spawnSync(process.execPath, [vitestBin, 'run', ...sortedTests], {
	cwd: webmailDir,
	stdio: 'inherit',
});
process.exit(res.status ?? 1);
