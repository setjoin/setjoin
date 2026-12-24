import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/svelte/svelte5';
import ApprovalQueue from './ApprovalQueue.svelte';
import type { ApprovalRequest } from '$lib/types/approvals';

describe('ApprovalQueue guest invite response shape', () => {
	it('labels guest invites and renders safe requester and invited-email evidence from payload', () => {
		// Exact list response shape: the API does not return requesterName or
		// requesterEmail; guest review evidence is carried in safe payload fields.
		const guestInvite = {
			id: 71,
			consumerType: 'guest.invite',
			subject: 'Invite guest invited@example.net',
			status: 'pending',
			requesterUserId: 19,
			approverKind: 'user',
			approverRef: 44,
			createdAt: new Date().toISOString(),
			expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
			payload: {
				requester_name: 'Alice Requester',
				invited_email: 'invited@example.net',
			},
		} satisfies ApprovalRequest;

		render(ApprovalQueue, {
			pendingItems: [guestInvite],
			myRequests: [],
			selectedId: null,
			tab: 'pending',
			loading: false,
			error: '',
			currentUserEmail: 'approver@example.test',
			onSelect: vi.fn(),
			onTabChange: vi.fn(),
			onRetry: vi.fn(),
		});

		expect(screen.getByText('Guest invitation')).toBeInTheDocument();
		expect(screen.getByText('Alice Requester')).toBeInTheDocument();
		expect(screen.getByText('invited@example.net')).toBeInTheDocument();
		expect(screen.queryByText('Group Mail')).toBeNull();
	});

	it('excludes self by ID or normalized email before rendering while keeping external requesters', () => {
		const base: Omit<ApprovalRequest, 'id' | 'subject'> = {
			consumerType: 'mail.external_send',
			status: 'pending',
			approverKind: 'user',
			approverRef: 44,
			createdAt: new Date().toISOString(),
			expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
		};
		const pendingItems: ApprovalRequest[] = [
			{ ...base, id: 201, subject: 'ID-only self', requesterUserId: 42 },
			{ ...base, id: 202, subject: 'Email-only self', requesterEmail: ' Operator@Example.TEST ' },
			{ ...base, id: 203, subject: 'External sender' },
			{ ...base, id: 204, subject: 'Another requester', requesterUserId: 7, requesterEmail: 'other@example.test' },
			{ ...base, id: 205, consumerType: 'mail.group_moderation', subject: 'Group moderation' },
			{ ...base, id: 206, subject: 'Conflicting ID self', requesterUserId: 42, requesterEmail: 'other@example.test' },
			{ ...base, id: 207, subject: 'Conflicting email self', requesterUserId: 7, requesterEmail: 'operator@example.test' },
		];

		render(ApprovalQueue, {
			pendingItems,
			myRequests: [],
			selectedId: null,
			tab: 'pending',
			loading: false,
			error: '',
			currentUserEmail: 'operator@example.test',
			currentUserId: 42,
			onSelect: vi.fn(),
			onTabChange: vi.fn(),
			onRetry: vi.fn(),
		});

		expect(screen.queryByText('ID-only self')).toBeNull();
		expect(screen.queryByText('Email-only self')).toBeNull();
		expect(screen.queryByText('Conflicting ID self')).toBeNull();
		expect(screen.queryByText('Conflicting email self')).toBeNull();
		expect(screen.getAllByRole('option')).toHaveLength(3);
		expect(screen.getByText('External sender')).toBeInTheDocument();
		expect(screen.getByText('Another requester')).toBeInTheDocument();
		expect(screen.getByText('Group moderation')).toBeInTheDocument();
	});
});
