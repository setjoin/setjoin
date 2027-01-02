import { SvelteSet } from 'svelte/reactivity';
import type { AdminRole } from '$lib/admin/roles';

/**
 * Seed form state for the RoleEditorDialog.
 *
 * clone mode — name is blanked (user must give the clone a new name),
 *              permissions are copied from the source role.
 * edit  mode — name and permissions are loaded from the source role.
 * create mode — start empty even if a previous role is still selected.
 */
export interface EditorForm {
	name: string;
	description: string;
	selected: Set<string>;
}

export function seedEditorForm(
	mode: 'create' | 'edit' | 'clone',
	role: AdminRole | null | undefined
): EditorForm {
	const source = mode === 'edit' || mode === 'clone' ? role : null;
	return {
		name: mode === 'edit' ? (source?.name ?? '') : '',
		description: source?.description ?? '',
		selected: new SvelteSet(source?.permissions ?? [])
	};
}
