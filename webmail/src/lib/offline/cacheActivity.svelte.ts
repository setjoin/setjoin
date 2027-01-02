// Publish native cache activity without loading the status and settings
// views at startup. This display flag never authorizes cache work.
export const cacheActivity = $state<{ active: boolean }>({ active: false });
