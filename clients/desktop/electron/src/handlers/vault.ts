//! Vault (guard-core) handlers:
//! vault_open / vault_is_unlocked / vault_list_totp / vault_generate_totp.
//! The vault db path is resolved to `<userData>/guard.db` and opened via the
//! OS keystore (Model M DeviceUnlock) inside the native module.

import * as path from 'node:path';
import type { NativeBinding } from '../native';
import type { HandlerMap } from './db';

export function makeVaultHandlers(native: NativeBinding, userDataDir: string): HandlerMap {
	const vaultPath = path.join(userDataDir, 'guard.db');
	return {
		vault_open: () => native.vaultOpen(vaultPath),
		vault_is_unlocked: () => native.vaultIsUnlocked(),
		vault_list_totp: () => native.vaultListTotp(),
		vault_generate_totp: (id: unknown) => native.vaultGenerateTotp(String(id)),
	} as HandlerMap;
}
