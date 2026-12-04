import type { RoleDetailResponse } from '@gatekeep/api-client';
import { Banner, Button, ErrorReference, Field, Input, Modal, useMessages } from '@gatekeep/ui/admin';
import { useRef, useState, type FormEvent } from 'react';
import { api } from '../session';
import type { ShellRequest } from './CredentialsPage';
import { checkRoleName, isRoleDescription } from './roles';
import styles from './ApplicationsPage.module.css';

type Refusal = { kind: 'saveFailed'; code: string; traceId: string } | { kind: 'forbidden' } | { kind: 'signedInAgain' } | null;

export interface CreateRoleModalProps {
  open: boolean;
  request: ShellRequest;
  /** The path Tenant: the create names this one. */
  tenantId: string;
  onClose: () => void;
  /** The 201's Role: the modal has closed, and the caller opens its page. */
  onCreated: (created: RoleDetailResponse) => void;
}

/**
 * Create role (Story 5.6): a name and an optional description. The browser checks both first, as feedback only; the
 * server decides, and its field errors and a taken name ("A role with this name already exists.") show inline. A 401 is
 * the shell's renewal, which keeps everything typed and never sends the create again.
 */
export function CreateRoleModal({ open, request, tenantId, onClose, onCreated }: CreateRoleModalProps) {
  const messages = useMessages();
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [nameError, setNameError] = useState<string | null>(null);
  const [descriptionError, setDescriptionError] = useState<string | null>(null);
  const [refusal, setRefusal] = useState<Refusal>(null);
  const [pending, setPending] = useState(false);
  const nameInput = useRef<HTMLInputElement>(null);
  const descriptionInput = useRef<HTMLInputElement>(null);
  // Set at once, before React re-renders, so a second press sends nothing.
  const inFlight = useRef(false);

  function reset() {
    setName('');
    setDescription('');
    setNameError(null);
    setDescriptionError(null);
    setRefusal(null);
  }

  function close() {
    if (pending) return;
    reset();
    onClose();
  }

  async function submit(event?: FormEvent<HTMLFormElement>) {
    event?.preventDefault();
    if (inFlight.current) return;
    const checkedName = checkRoleName(name);
    const nameText =
      checkedName.kind === 'ok' ? null : checkedName.kind === 'empty' ? messages.createRoleNameRequired : messages.createRoleNameInvalid;
    const descriptionText = isRoleDescription(description) ? null : messages.createRoleDescriptionInvalid;
    if (nameText !== null || descriptionText !== null || checkedName.kind !== 'ok') {
      setNameError(nameText);
      setDescriptionError(descriptionText);
      (nameText !== null ? nameInput : descriptionInput).current?.focus();
      return;
    }

    inFlight.current = true;
    setPending(true);
    setRefusal(null);
    const trimmed = description.trim();
    let result;
    try {
      result = await request('post', () =>
        api.createRole(tenantId, trimmed === '' ? { name: checkedName.name } : { name: checkedName.name, description: trimmed }),
      );
    } catch {
      result = null;
    }
    inFlight.current = false;
    setPending(false);

    if (result?.ok && result.status === 201 && result.data && typeof result.data.role?.id === 'string') {
      reset();
      onCreated(result.data);
      return;
    }
    if (result === null) {
      setRefusal({ kind: 'saveFailed', code: 'unavailable', traceId: '' });
      return;
    }
    if (result.status === 401) {
      // The renewal brought the Admin back and didn't send it again: everything typed is kept.
      setRefusal({ kind: 'signedInAgain' });
      return;
    }
    const problem = result.ok ? null : result.problem;
    if (result.status === 409 && problem?.code === 'tenant_mismatch') {
      // The shell's banner names both Tenants: nothing was created.
      close();
      return;
    }
    if (result.status === 409 && problem?.code === 'role_name_taken') {
      setNameError(messages.createRoleNameTaken);
      nameInput.current?.focus();
      return;
    }
    if (result.status === 400 && problem?.code === 'role_invalid' && problem.errors && problem.errors.length > 0) {
      const nameRefused = problem.errors.some((e) => e.field === 'name');
      const descriptionRefused = problem.errors.some((e) => e.field === 'description');
      setNameError(nameRefused ? messages.createRoleNameInvalid : null);
      setDescriptionError(descriptionRefused ? messages.createRoleDescriptionInvalid : null);
      (nameRefused ? nameInput : descriptionInput).current?.focus();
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
      title={messages.createRoleTitle}
      initialFocus={() => nameInput.current}
      fallbackFocus={() => document.querySelector<HTMLElement>('main h1')}
      data-testid="create-role"
      footer={
        <>
          <Button aria-disabled={pending || undefined} onClick={close}>
            {messages.cancel}
          </Button>
          <Button variant="primary" pending={pending} onClick={() => void submit()} data-testid="create-role-submit">
            {messages.createRoleSubmit}
          </Button>
        </>
      }
    >
      <form className={styles.form} noValidate onSubmit={(event) => void submit(event)}>
        {refusal?.kind === 'saveFailed' && (
          <Banner tone="bad" data-testid="create-role-failed">
            <p>{messages.createRoleFailed}</p>
            <ErrorReference code={refusal.code} traceId={refusal.traceId} />
          </Banner>
        )}
        {refusal?.kind === 'signedInAgain' && (
          <Banner tone="bad" data-testid="create-role-signed-in-again">
            {messages.actionRetryAfterSignIn}
          </Banner>
        )}
        {refusal?.kind === 'forbidden' && (
          <Banner tone="bad" data-testid="create-role-forbidden">
            {messages.actionForbidden}
          </Banner>
        )}
        <Field label={messages.createRoleName} error={nameError}>
          <Input
            ref={nameInput}
            name="name"
            value={name}
            autoComplete="off"
            readOnly={pending}
            onChange={(event) => {
              setName(event.currentTarget.value);
              setNameError(null);
            }}
            data-testid="create-role-name"
          />
        </Field>
        <Field label={messages.createRoleDescription} error={descriptionError}>
          <Input
            ref={descriptionInput}
            name="description"
            value={description}
            autoComplete="off"
            readOnly={pending}
            onChange={(event) => {
              setDescription(event.currentTarget.value);
              setDescriptionError(null);
            }}
            data-testid="create-role-description"
          />
        </Field>
        {/* Enter in either field submits, through the same guard as the button. */}
        <button type="submit" hidden aria-hidden tabIndex={-1} />
      </form>
    </Modal>
  );
}
