export const TEST_USERS = {
  alice: { email: 'alice@test.local', password: 'TestPass123!' },
  bob:   { email: 'bob@test.local',   password: 'TestPass123!' },
  visual:{ email: 'visual@test.local',password: 'TestPass123!' },
  admin: { email: 'admin@test.local', password: 'AdminPass123!' },
  limitedAdmin: { email: 'limited-admin@test.local', password: 'AdminPass123!' },
} as const;

export const WORKER_USERS = [
  { index: 0, email: 'e2e-w0@test.local', password: TEST_USERS.alice.password },
  { index: 1, email: 'e2e-w1@test.local', password: TEST_USERS.alice.password },
  { index: 2, email: 'e2e-w2@test.local', password: TEST_USERS.alice.password },
  { index: 3, email: 'e2e-w3@test.local', password: TEST_USERS.alice.password },
] as const;

export function workerAuthFile(index: number): string {
  return `playwright/.auth/worker-${index}.json`;
}

export const AUTH_FILE_USER  = 'playwright/.auth/user.json';
export const AUTH_FILE_ADMIN = 'playwright/.auth/admin.json';
export const AUTH_FILE_LIMITED_ADMIN = 'playwright/.auth/limited-admin.json';
