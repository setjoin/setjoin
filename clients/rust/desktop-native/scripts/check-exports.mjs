import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const binding = require('../index.js');

const expected = [
	'dbExec',
	'dbExecSchemaInit',
	'dbIsOpen',
	'dbMigrateStore',
	'dbOpen',
	'dbQuery',
	'dbTransactionBatch',
	'dbWipe',
	'driveDeleteChunks',
	'driveFetchChunk',
	'driveHasChunk',
	'driveImportFile',
	'drivePushChunk',
	'driveServeGrant',
	'driveSetConfinement',
	'driveServeRevoke',
	'driveServeStart',
	'driveServeStop',
	'mamClearWiped',
	'mamGetPolicy',
	'mamIsWiped',
	'mamMarkWiped',
	'mamStoreDeviceId',
	'mamStorePolicy',
	'pushDevicePublicKey',
	'attachmentCacheOffset',
	'attachmentCacheAppend',
	'secureStoreGet',
	'secureStoreRemove',
	'secureStoreSet',
	'vaultGenerateTotp',
	'vaultIsUnlocked',
	'vaultListTotp',
	'vaultOpen',
].sort();

function checkExports(candidate) {
	const actual = Object.keys(candidate).sort();
	if (JSON.stringify(actual) !== JSON.stringify(expected)) {
		throw new Error(`desktop-native export drift\nexpected: ${expected.join(',')}\nactual:   ${actual.join(',')}`);
	}
	for (const name of expected) {
		if (typeof candidate[name] !== 'function') {
			throw new TypeError(`desktop-native export ${name} must be a function`);
		}
	}
}

checkExports(binding);
// A generated loader can still assign the key when the native method is missing.
assert.throws(() => checkExports({ ...binding, dbQuery: undefined }), {
	name: 'TypeError',
	message: 'desktop-native export dbQuery must be a function',
});

if (binding.vaultIsUnlocked() !== false) {
	throw new Error('fresh desktop-native binding must start with the vault locked');
}

console.log(`desktop-native exports OK: ${expected.length} exact functions; fresh vault locked`);
