// Keep the import calls separate. A failed request can be retried without
// remounting the shell, replacing the active editor owner or reloading data.
export const loadShellOverlays = () => import('./shellOverlays');
export const loadQuickCommandEditor = () => import('./QuickCommandEditor.svelte');
export const loadReminderRows = () => import('./ReminderRows.svelte');
export const loadErrorDetails = () => import('./ErrorDetailsDisclosure.svelte');
