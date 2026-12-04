import type { ApiResult } from '@gatekeep/api-client';
import { Banner, ConfirmModal, ErrorReference, useMessages } from '@gatekeep/ui/admin';
import { useRef, useState, type ReactNode } from 'react';
import type { ShellRequest } from './CredentialsPage';
import { fillNodes } from './DeleteTenantModal';

/**
 * How one of a User's state-changing actions ended (Story 5.4): done; the User or Session gone (404); the Tenant
 * mismatch the shell's banner already names; the User already in the state asked for (409 `user_already_blocked` or
 * `user_not_blocked`); or a refusal shown where the action was taken.
 */
export type UserActionOutcome =
  | { kind: 'done' }
  | { kind: 'gone' }
  | { kind: 'mismatch' }
  | { kind: 'alreadyBlocked' }
  | { kind: 'notBlocked' }
  | { kind: 'signedInAgain' }
  | { kind: 'forbidden' }
  | { kind: 'failed'; failure: { code: string; traceId: string } };

/** Reads an action's answer as DeleteApplicationModal does: null is a call that never got one. */
export function userActionOutcome(answer: ApiResult<unknown> | null): UserActionOutcome {
  if (answer === null) return { kind: 'failed', failure: { code: 'unavailable', traceId: '' } };
  if (answer.ok && answer.status === 204) return { kind: 'done' };
  const problem = answer.ok ? null : answer.problem;
  if (answer.status === 404) return { kind: 'gone' };
  if (answer.status === 409 && problem?.code === 'tenant_mismatch') return { kind: 'mismatch' };
  if (answer.status === 409 && problem?.code === 'user_already_blocked') return { kind: 'alreadyBlocked' };
  if (answer.status === 409 && problem?.code === 'user_not_blocked') return { kind: 'notBlocked' };
  // The renewal brought the Admin back and didn't send it again: nothing changed.
  if (answer.status === 401) return { kind: 'signedInAgain' };
  if (answer.status === 403) return { kind: 'forbidden' };
  return { kind: 'failed', failure: { code: problem?.code ?? 'unavailable', traceId: problem?.traceId ?? '' } };
}

/** An outcome that ends the action outside the modal: it closes, and the page takes it from there. */
export type UserActionEnd = Extract<UserActionOutcome, { kind: 'done' | 'gone' | 'mismatch' | 'alreadyBlocked' | 'notBlocked' }>;

/** What the failure slot shows: nothing, or a failure, with its reference when it has one. */
type Slot = { kind: 'none' } | { kind: 'failed'; text: string; reference?: { code: string; traceId: string } };

export interface UserActionModalProps {
  /** Whether the modal is open. A new opening starts with an empty failure slot. */
  open: boolean;
  /** What the modal is open for, such as a Session's ID: a new one starts with an empty slot too. */
  subject: string | null;
  title: ReactNode;
  body: ReactNode;
  confirmLabel: string;
  /** The failure banner's text for an answer with no more specific one. */
  failedText: string;
  request: ShellRequest;
  method: 'post' | 'delete';
  /** The call, sent once per confirmation. */
  send: () => Promise<ApiResult<unknown>>;
  /** Cancel or Esc, with nothing sent or after a failure shown here. */
  onClose: () => void;
  /** The action ended outside the modal: the page closes it and reads why. */
  onEnd: (end: UserActionEnd) => void;
  fallbackFocus?: () => HTMLElement | null | undefined;
  'data-testid': string;
}

/**
 * A destructive confirmation for one of a User's actions (Story 5.4), its error handling DeleteApplicationModal's:
 * Cancel and Esc send nothing, Confirm sends once, a 204, a 404, a 409 `tenant_mismatch` or a 409 for a User already
 * in the state asked for ends it, and a 401, a 403 or any other refusal shows here as a banner with the modal open.
 */
export function UserActionModal({
  open,
  subject,
  title,
  body,
  confirmLabel,
  failedText,
  request,
  method,
  send,
  onClose,
  onEnd,
  fallbackFocus,
  'data-testid': testId,
}: UserActionModalProps) {
  const messages = useMessages();
  const [slot, setSlot] = useState<Slot>({ kind: 'none' });
  const [pending, setPending] = useState(false);
  // Set at once, before React re-renders, so a second press sends nothing.
  const inFlight = useRef(false);
  const opening = open ? subject ?? '' : null;
  const [shownFor, setShownFor] = useState<string | null>(null);
  if (shownFor !== opening) {
    setShownFor(opening);
    setSlot({ kind: 'none' });
  }

  function close() {
    if (pending) return;
    setSlot({ kind: 'none' });
    onClose();
  }

  async function confirm() {
    if (!open || inFlight.current) return;
    inFlight.current = true;
    setPending(true);
    setSlot({ kind: 'none' });

    let answer;
    try {
      answer = await request(method, send);
    } catch {
      answer = null;
    }
    inFlight.current = false;
    setPending(false);

    const outcome = userActionOutcome(answer);
    switch (outcome.kind) {
      case 'signedInAgain':
        setSlot({ kind: 'failed', text: messages.actionRetryAfterSignIn });
        return;
      case 'forbidden':
        setSlot({ kind: 'failed', text: messages.actionForbidden });
        return;
      case 'failed':
        setSlot({ kind: 'failed', text: failedText, reference: outcome.failure });
        return;
      default:
        onEnd(outcome);
    }
  }

  const failure =
    slot.kind === 'failed' ? (
      <Banner tone="bad" data-testid={`${testId}-failed`}>
        {slot.reference ? (
          <>
            <p>{slot.text}</p>
            <ErrorReference code={slot.reference.code} traceId={slot.reference.traceId} />
          </>
        ) : (
          slot.text
        )}
      </Banner>
    ) : null;

  return (
    <ConfirmModal
      open={open}
      onCancel={close}
      onConfirm={() => void confirm()}
      tone="destructive"
      title={title}
      confirmLabel={confirmLabel}
      pending={pending}
      reauthentication={failure}
      fallbackFocus={fallbackFocus ?? (() => document.querySelector<HTMLElement>('main h1'))}
      data-testid={testId}
    >
      <p>{body}</p>
    </ConfirmModal>
  );
}

export interface BlockUserModalProps {
  /** The User to block, by its ID and email, or null when the modal is closed. */
  user: { id: string; email: string | null } | null;
  request: ShellRequest;
  /** The path Tenant the User is in. */
  tenantId: string;
  send: (tenantId: string, userId: string) => Promise<ApiResult<unknown>>;
  onClose: () => void;
  onEnd: (end: UserActionEnd) => void;
}

/**
 * Block user (Story 5.4; EXPERIENCE.md, Destructive confirmation): "Block {email}?", the body saying the User is signed
 * out of every Session and can't log in until unblocked, and Block, which sends the block once. No typed confirmation
 * and no fresh assertion. The server decides everything, and revokes every Session in the same command.
 */
export function BlockUserModal({ user, request, tenantId, send, onClose, onEnd }: BlockUserModalProps) {
  const messages = useMessages();
  return (
    <UserActionModal
      open={user !== null}
      subject={user?.id ?? null}
      title={fillNodes(messages.userBlockTitle, { email: user ? <bdi>{user.email ?? user.id}</bdi> : null })}
      body={messages.userBlockBody}
      confirmLabel={messages.userBlockConfirm}
      failedText={messages.userBlockFailed}
      request={request}
      method="post"
      send={() => send(tenantId, user!.id)}
      onClose={onClose}
      onEnd={onEnd}
      data-testid="block-user"
    />
  );
}

