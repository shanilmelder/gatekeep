// The browser's own WebAuthn API and nothing else (Story 6.1): the Passkey offer's options become the
// PublicKeyCredentialCreationOptions navigator.credentials.create takes, and the credential it returns becomes the JSON
// the server verifies; and for Passkey sign-in at Login (Story 6.3) the request options and the assertion get returns,
// from autofill (conditional mediation) or the "Sign in with a passkey" sheet; and (Story 6.7b) a security key's or Passkey's
// assertion at the MFA challenge. Binary values cross as base64url with no
// padding. Hosted Login carries no WebAuthn library.

import type { PasskeyCreationOptions, PasskeyRequestOptions } from './step';

/** The created credential, as Hosted Login's create request sends it. */
export interface PasskeyCredential {
  id: string;
  rawId: string;
  type: 'public-key';
  response: { clientDataJSON: string; attestationObject: string; transports: string[] };
}

/** Story 6.3: the assertion the browser returned, as Hosted Login's sign-in request sends it. */
export interface PasskeyAssertion {
  id: string;
  rawId: string;
  type: 'public-key';
  response: { clientDataJSON: string; authenticatorData: string; signature: string; userHandle: string | null };
}

function fromBase64Url(value: string): ArrayBuffer {
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/');
  const binary = atob(base64 + '='.repeat((4 - (base64.length % 4)) % 4));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
}

function toBase64Url(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** The server's creation options, as navigator.credentials.create takes them. */
function creationOptions(options: PasskeyCreationOptions): PublicKeyCredentialCreationOptions {
  return {
    rp: { id: options.rp.id, name: options.rp.name },
    user: { id: fromBase64Url(options.user.id), name: options.user.name, displayName: options.user.displayName },
    challenge: fromBase64Url(options.challenge),
    pubKeyCredParams: options.pubKeyCredParams.map((p) => ({ type: 'public-key', alg: p.alg })),
    timeout: options.timeout,
    attestation: options.attestation as AttestationConveyancePreference,
    authenticatorSelection: {
      residentKey: options.authenticatorSelection.residentKey as ResidentKeyRequirement,
      userVerification: options.authenticatorSelection.userVerification as UserVerificationRequirement,
      // Story 6.6: a security key's options steer the browser to a roaming authenticator.
      ...(options.authenticatorSelection.authenticatorAttachment === undefined
        ? {}
        : { authenticatorAttachment: options.authenticatorSelection.authenticatorAttachment }),
    },
    excludeCredentials: options.excludeCredentials.map((c) => ({
      type: 'public-key',
      id: fromBase64Url(c.id),
      ...(c.transports.length > 0 ? { transports: c.transports as AuthenticatorTransport[] } : {}),
    })),
  };
}

/** The ceremony the User or the browser ended without a credential: the card stays as it is, with no error. */
export function isCancelled(error: unknown): boolean {
  return error instanceof DOMException && (error.name === 'NotAllowedError' || error.name === 'AbortError');
}

/**
 * Story 6.6: the browser's own answer to an authenticator that already holds one of the excluded credentials: the key is
 * already set up.
 */
export function isAlreadyRegistered(error: unknown): boolean {
  return error instanceof DOMException && error.name === 'InvalidStateError';
}

/**
 * The browser's passkey sheet for the options: the credential it created as the create request takes it, or null for
 * none. It throws as the browser does, a DOMException when cancelled, refused or unsupported.
 */
export async function createWithSheet(options: PasskeyCreationOptions): Promise<PasskeyCredential | null> {
  const credential = await navigator.credentials.create({ publicKey: creationOptions(options) });
  if (!(credential instanceof PublicKeyCredential)) return null;
  const response = credential.response as AuthenticatorAttestationResponse;
  return {
    id: credential.id,
    rawId: toBase64Url(credential.rawId),
    type: 'public-key',
    response: {
      clientDataJSON: toBase64Url(response.clientDataJSON),
      attestationObject: toBase64Url(response.attestationObject),
      transports: typeof response.getTransports === 'function' ? response.getTransports() : [],
    },
  };
}

/**
 * Story 6.3: the server's request options, as navigator.credentials.get takes them, with the user verification it asks for. No
 * credential is listed at Login; (Story 6.7b) an MFA challenge lists the held User's credentials of its kind, with their
 * transports.
 */
function requestOptions(options: PasskeyRequestOptions): PublicKeyCredentialRequestOptions {
  return {
    challenge: fromBase64Url(options.challenge),
    rpId: options.rpId,
    timeout: options.timeout,
    userVerification: options.userVerification as UserVerificationRequirement,
    allowCredentials: (options.allowCredentials ?? []).map((c) => ({
      type: 'public-key',
      id: fromBase64Url(c.id),
      ...(c.transports.length > 0 ? { transports: c.transports as AuthenticatorTransport[] } : {}),
    })),
  };
}

/**
 * Story 6.3: whether this browser offers passkeys in autofill (conditional mediation), so Login can start a conditional
 * request as it shows. False wherever WebAuthn, or the check itself, is missing.
 */
export async function conditionalMediationAvailable(): Promise<boolean> {
  if (typeof PublicKeyCredential === 'undefined' || typeof PublicKeyCredential.isConditionalMediationAvailable !== 'function') return false;
  try {
    return await PublicKeyCredential.isConditionalMediationAvailable();
  } catch {
    return false;
  }
}

/**
 * Story 6.3: a passkey assertion for the options: from autofill when `conditional`, else the browser's modal sheet. The
 * assertion it returned as the sign-in request takes it, or null for none. It throws as the browser does, a DOMException when
 * cancelled, refused or aborted through `signal`. Called with no await before it, so the sheet keeps the click's activation.
 */
export async function getWithSheet(options: PasskeyRequestOptions, signal: AbortSignal, conditional = false): Promise<PasskeyAssertion | null> {
  const credential = await navigator.credentials.get({
    publicKey: requestOptions(options),
    signal,
    ...(conditional ? { mediation: 'conditional' as CredentialMediationRequirement } : {}),
  });
  if (!(credential instanceof PublicKeyCredential)) return null;
  const response = credential.response as AuthenticatorAssertionResponse;
  return {
    id: credential.id,
    rawId: toBase64Url(credential.rawId),
    type: 'public-key',
    response: {
      clientDataJSON: toBase64Url(response.clientDataJSON),
      authenticatorData: toBase64Url(response.authenticatorData),
      signature: toBase64Url(response.signature),
      // An empty user handle (a security key with no resident key may give one) is sent as none.
      userHandle: response.userHandle && response.userHandle.byteLength > 0 ? toBase64Url(response.userHandle) : null,
    },
  };
}
