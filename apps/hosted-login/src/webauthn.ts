// The browser's own WebAuthn API and nothing else (Story 6.1): the Passkey offer's options become the
// PublicKeyCredentialCreationOptions navigator.credentials.create takes, and the credential it returns becomes the JSON
// the server verifies. Binary values cross as base64url with no padding. Hosted Login carries no WebAuthn library.

import type { PasskeyCreationOptions } from './step';

/** The created credential, as Hosted Login's create request sends it. */
export interface PasskeyCredential {
  id: string;
  rawId: string;
  type: 'public-key';
  response: { clientDataJSON: string; attestationObject: string; transports: string[] };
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
