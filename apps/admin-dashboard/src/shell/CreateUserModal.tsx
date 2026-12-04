import type { UserResponse } from '@gatekeep/api-client';
import { Banner, Button, ErrorReference, Field, Input, Modal, useMessages } from '@gatekeep/ui/admin';
import { useRef, useState, type FormEvent } from 'react';
import { api } from '../session';
import type { ShellRequest } from './CredentialsPage';
import styles from './ApplicationsPage.module.css';
import { createUserReason, type CreateUserReason } from './users';

type Refusal = { kind: 'saveFailed'; code: string; traceId: string } | { kind: 'forbidden' } | { kind: 'signedInAgain' } | null;

export interface CreateUserModalProps {
  open: boolean;
  request: ShellRequest;
  /** The path Tenant: the create names this one. */
  tenantId: string;
  onClose: () => void;
  /** The 201's User: the modal has closed, and the caller opens its page. */
  onCreated: (created: UserResponse) => void;
}

/**
 * Create user (Story 5.3, FR-31): one Email field and nothing else. There is never a password here: the User sets its
 * own from the verification email sent from its page. An empty email is refused before anything is sent; the server
 * decides the rest, and its field reason and a taken address show inline. A 401 is the shell's renewal, which keeps the
 * email typed and never sends the create again.
 */
export function CreateUserModal({ open, request, tenantId, onClose, onCreated }: CreateUserModalProps) {
  const messages = useMessages();
  const [email, setEmail] = useState('');
  const [emailError, setEmailError] = useState<string | null>(null);
  const [refusal, setRefusal] = useState<Refusal>(null);
  const [pending, setPending] = useState(false);
  const emailInput = useRef<HTMLInputElement>(null);
  // Set at once, before React re-renders, so a second press sends nothing.
  const inFlight = useRef(false);

  function reset() {
    setEmail('');
    setEmailError(null);
    setRefusal(null);
  }

  function close() {
    if (pending) return;
    reset();
    onClose();
  }

  function reasonText(reason: CreateUserReason): string {
    switch (reason) {
      case 'required':
        return messages.createUserEmailRequired;
      case 'too_long':
        return messages.createUserEmailTooLong;
      case 'invalid':
        return messages.createUserEmailInvalid;
    }
  }

  function refuse(text: string) {
    setEmailError(text);
    emailInput.current?.focus();
  }

  async function submit(event?: FormEvent<HTMLFormElement>) {
    event?.preventDefault();
    if (inFlight.current) return;
    if (email.trim() === '') {
      refuse(messages.createUserEmailRequired);
      return;
    }

    inFlight.current = true;
    setPending(true);
    setRefusal(null);
    let result;
    try {
      result = await request('post', () => api.createUser(tenantId, { email }));
    } catch {
      result = null;
    }
    inFlight.current = false;
    setPending(false);

    if (result?.ok && result.status === 201 && result.data && typeof result.data.id === 'string') {
      reset();
      onCreated(result.data);
      return;
    }
    if (result === null) {
      setRefusal({ kind: 'saveFailed', code: 'unavailable', traceId: '' });
      return;
    }
    if (result.status === 401) {
      // The renewal brought the Admin back and didn't send it again: the email typed is kept.
      setRefusal({ kind: 'signedInAgain' });
      return;
    }
    const problem = result.ok ? null : result.problem;
    if (result.status === 409 && problem?.code === 'tenant_mismatch') {
      // The shell's banner names both Tenants: nothing was created.
      close();
      return;
    }
    if (result.status === 409 && problem?.code === 'user_email_taken') {
      refuse(messages.createUserEmailTaken);
      return;
    }
    if (result.status === 400 && problem?.code === 'user_invalid') {
      const refused = problem.errors?.find((e) => e.field === 'email');
      refuse(reasonText(createUserReason(refused?.reason)));
      return;
    }
    if (result.status === 403) {
      setRefusal({ kind: 'forbidden' });
      return;
    }
    setRefusal({ kind: 'saveFailed', code: problem?.code ?? 'unavailable', traceId: problem?.traceId ?? '' });
  }

  return (
    <Modal
      open={open}
      onClose={close}
      dismissible={!pending}
      title={messages.createUserTitle}
      initialFocus={() => emailInput.current}
      fallbackFocus={() => document.querySelector<HTMLElement>('main h1')}
      data-testid="create-user"
      footer={
        <>
          <Button aria-disabled={pending || undefined} onClick={close}>
            {messages.cancel}
          </Button>
          <Button variant="primary" pending={pending} onClick={() => void submit()} data-testid="create-user-submit">
            {messages.createUserSubmit}
          </Button>
        </>
      }
    >
      <form className={styles.form} noValidate onSubmit={(event) => void submit(event)}>
        {refusal?.kind === 'saveFailed' && (
          <Banner tone="bad" data-testid="create-user-failed">
            <p>{messages.createUserFailed}</p>
            <ErrorReference code={refusal.code} traceId={refusal.traceId} />
          </Banner>
        )}
        {refusal?.kind === 'signedInAgain' && (
          <Banner tone="bad" data-testid="create-user-signed-in-again">
            {messages.actionRetryAfterSignIn}
          </Banner>
        )}
        {refusal?.kind === 'forbidden' && (
          <Banner tone="bad" data-testid="create-user-forbidden">
            {messages.actionForbidden}
          </Banner>
        )}
        <Field label={messages.createUserEmail} helper={messages.createUserEmailHelper} error={emailError}>
          <Input
            ref={emailInput}
            name="email"
            type="email"
            value={email}
            autoComplete="off"
            spellCheck={false}
            readOnly={pending}
            onChange={(event) => {
              setEmail(event.currentTarget.value);
              setEmailError(null);
            }}
            data-testid="create-user-email"
          />
        </Field>
        {/* Enter in the field submits, through the same guard as the button. */}
        <button type="submit" hidden aria-hidden tabIndex={-1} />
      </form>
    </Modal>
  );
}
