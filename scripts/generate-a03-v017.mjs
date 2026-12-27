// Refresh only the function and ACL manifest regions of the V017 migration.
// Preserve its checked-in preflight, table DDL, triggers and postconditions.
import { readFileSync, writeFileSync } from 'node:fs';

const root = new URL('../sql/', import.meta.url);
const read = path => readFileSync(new URL(path, root), 'utf8').replaceAll('\r\n', '\n');
const path = 'dbschema/V017__a03_shared_send.sql';
const template = read(path);
const registry = read('reducers/README.md').split('### V017 delegated submission\n')[1];
const rows = registry.matchAll(/^\| \x60(public\.(\w+)\(([^)]*)\))\x60 \| \[[^\]]+\]\((\w+\.sql)\) \| ([^|]+) \|$/gm);
const functions = [];
const privileges = [];
const seen = new Set();
for (const [, signature, name, args, file, access] of rows) {
    if (seen.has(signature)) throw Error('Duplicate signature ' + signature);
    seen.add(signature);
    const source = read('reducers/' + file);
    const blocks = source.matchAll(/^CREATE OR REPLACE FUNCTION (?:public\.)?(\w+)\s*\(([\s\S]*?)\)\s*RETURNS[\s\S]*?\$\$[\s\S]*?\$\$[^;]*;/gmi);
    const matches = [...blocks].filter(([, candidate, params]) => {
        if (candidate !== name) return false;
        const types = params.replace(/--.*/g, '').split(',').filter(p => p.trim())
            .map(p => p.trim().split(/\s+/)[1].toLowerCase()
                .replace(/^bool$/, 'boolean').replace(/^int$/, 'integer')
                .replace(/^(messages|scheduled_actions)$/, 'public.$1'));
        return types.join(',') === args;
    });
    if (matches.length !== 1) throw Error('Expected one canonical definition for ' + signature);
    const sql = matches[0][0];
    functions.push(sql);
    const definer = /\bSECURITY DEFINER\b/i.test(sql.split('$$')[0]);
    privileges.push("    ('" + signature + "'," + access.includes('application') + ',' + definer + ')');
}
const old = [...template.matchAll(/^    \('(public\.[^']+)',(?:true|false),(?:true|false)\)/gm)];
if (!old.length || old.some(([, sig]) => !seen.has(sig))) throw Error('V017 signature removed');
function replaceRegion(sql, left, right, value) {
    const start = sql.indexOf(left);
    const end = sql.indexOf(right, start);
    if (start < 0 || end < 0) throw Error('Missing migration boundary ' + left);
    return sql.slice(0, start) + value + sql.slice(end);
}
let result = replaceRegion(template, 'CREATE OR REPLACE FUNCTION ', 'CREATE TRIGGER mailbox_delegates_grant_instance_guard',
    functions.join('\n\n') + '\n\n');
result = replaceRegion(result, old[0][0], '  ) AS required(signature,app_allowed,is_definer)',
    privileges.join(',\n') + '\n');
writeFileSync(new URL(path, root), result);
console.log('V017 regenerated from ' + functions.length + ' canonical definitions');
