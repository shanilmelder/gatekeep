import { Banner, ConfirmModal, ErrorReference, useMessages } from '@gatekeep/ui/admin';
import { useRef, useState } from 'react';
import { api } from '../session';
import type { ShellRequest } from './CredentialsPage';
import { fillNodes } from './DeleteTenantModal';

/** What the failure slot shows: nothing, or a failure, with its reference when it has one. */
type Slot = { kind: 'none' } | { kind: 'failed'; text: string; reference?: { code: string; traceId: string } };

export interface DeleteUserModalProps {
  /** The User to delete, by its ID and email, or null when the modal is closed. */
  user: { id: string; email: string | null } | null;
  request: ShellRequest;
  /** The path Tenant the User is in. */
  tenantId: string;
  /** Cancel or Esc, with nothing sent or after a failure shown here. */
  onClose: () => void;
  /** The server deleted it: the page leaves for the Users list and says so. */
  onDeleted: () => void;
  /** The User was already gone (404): the page says "This no longer exists." */
  onGone: () => void;
}

/**
 * Delete user (Story 5.5; EXPERIENCE.md, Destructive confirmation): "Delete {email}?", the body saying what goes and that
 * the Log keeps its record, and a typed confirmation of the email, so Delete user stays disabled until the field matches
 * it exactly. No fresh assertion. Cancel and Esc send nothing; Delete user sends the DELETE once. A 202 closes it and the
 * page leaves for the list; a 404 is a User already gone; a 409 `tenant_mismatch` is the shell's banner; every other
 * refusal shows here as a banner, with the modal open, as DeleteApplicationModal does. The server decides everything.
 */
export function DeleteUserModal({ user, request, tenantId, onClose, onDeleted, onGone }: DeleteUserModalProps) {
  const messages = useMessages();
  const [slot, setSlot] = useState<Slot>({ kind: 'none' });
  const [pending, setPending] = useState(false);
  // Set at once, before React re-renders, so a second press sends nothing.
  const inFlight = useRef(false);
  // The User the slot is for: a new opening starts with an empty slot.
  const opening = user?.id ?? null;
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
    if (!user || inFlight.current) return;
    inFlight.current = true;
    setPending(true);
    setSlot({ kind: 'none' });

    let answer;
    try {
      answer = await request('delete', () => api.deleteUser(tenantId, user.id));
    } catch {
      answer = null;
    }
    inFlight.current = false;
    setPending(false);

    if (answer?.status === 202) {
      onDeleted();
      return;
    }
    if (answer?.status === 404) {
      onGone();
      return;
    }
    const problem = answer && !answer.ok ? answer.problem : null;
    if (answer?.status === 409 && problem?.code === 'tenant_mismatch') {
      // The shell's banner names both Tenants: nothing else here.
      return;
    }
    if (answer?.status === 401) {
      // The renewal brought the Admin back and didn't send it again: nothing changed.
      setSlot({ kind: 'failed', text: messages.actionRetryAfterSignIn });
      return;
    }
    if (answer?.status === 403) {
      setSlot({ kind: 'failed', text: messages.actionForbidden });
      return;
    }
    setSlot({
      kind: 'failed',
      text: messages.userDeleteFailed,
      reference: { code: problem?.code ?? 'unavailable', traceId: problem?.traceId ?? '' },
    });
  }

  const failure =
    slot.kind === 'failed' ? (
      <Banner tone="bad" data-testid="delete-user-failed">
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

  // A User always has an email; its ID stands in should one ever be missing, so the typed field is never empty.
  const typed = user ? user.email ?? user.id : undefined;
  return (
    <ConfirmModal
      open={user !== null}
      onCancel={close}
      onConfirm={() => void confirm()}
      tone="destructive"
      title={fillNodes(messages.userDeleteTitle, { email: typed !== undefined ? <bdi>{typed}</bdi> : null })}
      confirmLabel={messages.userDeleteConfirm}
      confirmText={typed}
      confirmTextLabel={fillNodes(messages.userDeleteConfirmLabel, { email: typed !== undefined ? <bdi>{typed}</bdi> : null })}
      pending={pending}
      reauthentication={failure}
      fallbackFocus={() => document.querySelector<HTMLElement>('main h1')}
      data-testid="delete-user"
    >
      <p>{messages.userDeleteBody}</p>
    </ConfirmModal>
  );
}
