// Every string the controls render on their own, in one catalogue (UX-DR41, NFR-19). A
// caller translates or rewords them by wrapping its tree in a MessagesProvider; anything it
// leaves out keeps the outer value, and at the top the English defaults below.

import { createContext, useContext, useMemo, type ReactNode } from 'react';

export interface Messages {
  /** Accessible name of the password field's toggle while the password is masked. */
  showPassword: string;
  /** Accessible name of the password field's toggle while the password is shown. */
  hidePassword: string;
  /** Visible text of that toggle while masked. Must stay a part of `showPassword`. */
  show: string;
  /** Visible text of that toggle while shown. Must stay a part of `hidePassword`. */
  hide: string;
  /** Description a pending button carries beside its unchanged name. */
  pending: string;
  /** Visible text of a Copy control at rest. */
  copy: string;
  /** Visible text of a Copy control for 2 seconds after a copy. Also announced. */
  copied: string;
  /** Announced when the clipboard refuses a copy. Never holds the value. */
  copyFailed: string;
  /** The paging controls' group name. */
  pagination: string;
  previousPage: string;
  nextPage: string;
  /** The rows a table page shows. Placeholders: {from}, {to}, {total}. */
  pageRange: string;
  /** The one polite status while skeleton rows show. */
  loading: string;
  /** Status badge texts. */
  statusActive: string;
  statusPending: string;
  statusBlocked: string;
  /** The outlined Draft badge's text. */
  draft: string;
  /** Environment badge texts. */
  environmentProd: string;
  environmentStaging: string;
  environmentDev: string;
  /** The text an RBAC matrix tick carries for assistive technology. */
  allowed: string;
  /** The text an empty RBAC matrix cell carries for assistive technology. */
  notAllowed: string;
  /** A usage bar's visible text. Placeholders: {value}, {max}. */
  usage: string;
  /** A Copy control's name when it says what it copies. Placeholder: {what}. Keep the `copy` word in it. */
  copyNamed: string;
  /** That name for 2 seconds after a copy. Placeholder: {what}. Keep the `copied` word in it. */
  copiedNamed: string;
  /** The RBAC matrix's corner header, over the permission column. */
  permission: string;
  /** What a JSON viewer shows for a value JSON can't represent. It never repeats the value. */
  jsonUnavailable: string;
  /** A modal's Cancel. Closes it and confirms nothing. */
  cancel: string;
  /** A confirm modal's Confirm, when the caller names no action. */
  confirm: string;
  /** A one-time reveal's Close. */
  close: string;
  /** Typed confirmation's helper, naming what to type. Placeholder: {value}. */
  typeToConfirm: string;
  /** Typed confirmation's field label, when the caller gives none. */
  typeToConfirmLabel: string;
  /** A one-time reveal's warning that the value is shown only this once. */
  revealWarning: string;
  /** A one-time reveal's acknowledgement checkbox. */
  revealAcknowledge: string;
  /** Why a one-time reveal's Close is disabled. Keep it naming `revealAcknowledge`. */
  revealCloseHint: string;
  /** What a one-time reveal shows once its value has been closed. It never repeats the value. */
  revealGone: string;
  /** A drawer's Close button. */
  closeDrawer: string;
  /** Names a drawer's body while it scrolls, as a region a keyboard can scroll. */
  drawerBody: string;
  /** An event drawer's raw JSON heading, which also names the JSON viewer. */
  rawEvent: string;
  /** What an event drawer's Copy copies, as its name says: "Copy JSON". Placeholder for `copyNamed`. */
  rawEventCopy: string;
  /** The note an event drawer shows in place of the raw detail for a role that can't see it (FR-39). */
  rawEventLimited: string;
  /** A Hosted card's logo tile name, image or initial alike. Placeholder: {tenant}. */
  tenantLogo: string;
  /** A social sign-in button's name. Placeholder: {provider}. Keep the provider name in it: it's the visible text. */
  continueWith: string;
  /** Generic error's fixed heading (EXPERIENCE.md, Generic error). */
  genericErrorTitle: string;
  /** Generic error's fixed subtitle. It never names the case: the code and trace ID are the only variable detail. */
  genericErrorBody: string;
  /** Generic error's primary action, back to the Application. Placeholder: {tenant}. */
  backTo: string;
  /** The label before an error code. */
  errorCode: string;
  /** The label before a trace ID. */
  traceId: string;
  /** What a trace ID's Copy copies, as its name says: "Copy trace ID". Placeholder for `copyNamed`. */
  traceIdCopy: string;
  /**
   * A Hosted Login page's `<title>` (Story 4.1): the step's heading and the Tenant's name, never
   * Gatekeep's. Placeholders: {heading}, {tenant}.
   */
  hostedPageTitle: string;
  /** Hosted Login's `<title>` before its step renders, written into index.html at build. It names no Tenant and never Gatekeep. */
  hostedFallbackTitle: string;
  /** Hosted Login's fixed `<noscript>` text, written into index.html at build: JavaScript is required. */
  hostedNoScript: string;
  /** A Hosted Login page's `<title>` after a failed submit (EXPERIENCE.md, Focus and titles). Placeholder: {title}, the usual title. */
  hostedErrorTitle: string;
  /** Login's heading (Story 4.2). */
  loginTitle: string;
  /** Login's subtitle, naming the Tenant, never Gatekeep. Placeholder: {tenant}. */
  loginSubtitle: string;
  /** Login's email field label. */
  loginEmailLabel: string;
  /** Login's field error for an email that isn't a valid address (code email_invalid). */
  emailInvalid: string;
  /**
   * Story 6.3: the divider between Login's email form and its other ways in, and the secondary "Sign in with a passkey". A
   * refused Passkey sign-in shows `passkeyOfferFailed` in a Banner on the card.
   */
  loginOr: string;
  loginPasskey: string;
  /** The sign-in expiry warning's heading, two minutes before the sign-in transaction expires (Story 4.2, UX-DR33). */
  expiryWarningTitle: string;
  /** The expiry warning's body: what Keep going does. Keep it naming `keepGoing`. */
  expiryWarningBody: string;
  /** The expiry warning's one action, which extends the sign-in. */
  keepGoing: string;
  /** Story 4.7: Login's sign-up prompt, before `signupLink`, shown only while sign-up is open. */
  signupPrompt: string;
  /** Login's "Sign up" action. */
  signupLink: string;
  /** Signup's heading. */
  signupTitle: string;
  /** Signup's subtitle, naming the Tenant, never Gatekeep. Placeholder: {tenant}. */
  signupSubtitle: string;
  /** Signup's password field label. */
  signupPasswordLabel: string;
  /** Signup's primary action. */
  signupCreate: string;
  /** Signup's prompt back to Login, before `signupLogIn`. */
  signupHaveAccount: string;
  /** Signup's "Log in" action, back to Login with the email kept. */
  signupLogIn: string;
  /** Story 4.8: the terms checkbox's label, before `signupTermsLink`, shown only when the Tenant set a terms URL. */
  signupTermsAgree: string;
  /** Story 4.8: the link to the Tenant's terms, after the checkbox's label and outside it. */
  signupTermsLink: string;
  /** Story 4.8: under the terms checkbox, when Create account was pressed without it ticked. */
  signupTermsRequired: string;
  /** Story 4.9: the Password step's heading. */
  passwordTitle: string;
  /** The Password step's password field label. */
  passwordLabel: string;
  /** The Password step's primary action. */
  passwordLogIn: string;
  /** Under the password after a failed submit (code incorrect), the same for an unknown account and a wrong password. */
  passwordIncorrect: string;
  /** The identifier chip's action, back to Login with the email kept. */
  identifierEdit: string;
  /** Story 4.11: the Password step's link to Forgot password, on the right of the password's label. */
  forgotPasswordLink: string;
  /** Forgot password: heading, body, primary action, and the way back to Login (also on the neutral confirmation). */
  forgotPasswordTitle: string;
  forgotPasswordBody: string;
  forgotPasswordSend: string;
  backToLogin: string;
  /** Reset password: heading, the two field labels, primary action, and the confirmation's error. */
  resetPasswordTitle: string;
  resetPasswordNewLabel: string;
  resetPasswordConfirmLabel: string;
  resetPasswordSubmit: string;
  resetPasswordMismatch: string;
  /** Password changed: heading, body, "Log in" in the browser that asked, and the text anywhere else, which has no action. */
  passwordChangedTitle: string;
  passwordChangedBody: string;
  passwordChangedLogIn: string;
  passwordChangedClose: string;
  /**
   * Story 5.3: Set password, Reset password's form for an Admin-created User's setup link: heading, the line naming the
   * User's email (placeholder: {email}), and primary action; then its Password changed: heading and body.
   */
  setPasswordTitle: string;
  setPasswordFor: string;
  setPasswordSubmit: string;
  passwordSetTitle: string;
  passwordSetBody: string;
  /** The strength meter's label. Placeholder: {level}, one of the three below. */
  strengthMeterLabel: string;
  strengthGood: string;
  strengthExcellent: string;
  strengthNotStrongEnough: string;
  /** The strength meter's rule checklist, as assistive technology names the list. */
  strengthMeterRules: string;
  /** A refused password's rules, as the server names them (Story 4.7), each one sentence. Placeholders: {count}, {max}. */
  passwordErrorLength: string;
  passwordErrorTooLong: string;
  passwordErrorClasses: string;
  passwordErrorRepeats: string;
  passwordErrorDictionary: string;
  passwordErrorPersonalData: string;
  passwordErrorHistory: string;
  /** Email verification required (Story 4.7): heading, body (placeholder {email}, or none) and its actions. */
  verifyEmailTitle: string;
  verifyEmailBody: string;
  verifyEmailBodyNoAddress: string;
  verifyEmailContinue: string;
  /** "I've verified, continue" before the link was used (code not_verified_yet). */
  verifyEmailNotYet: string;
  /** The resend action, its countdown (placeholder {seconds}) and the one announcement after a send. */
  resendEmail: string;
  resendAvailableIn: string;
  emailSent: string;
  /** Email verified (Story 4.7): heading, its Continue, and the text in another browser, which has no action. */
  emailVerifiedTitle: string;
  emailVerifiedContinue: string;
  emailVerifiedClose: string;
  /** Link expired (Story 4.7): heading and its action. */
  linkExpiredTitle: string;
  linkExpiredSendNew: string;
  /** The neutral link confirmation (Story 4.7): heading and body, the same whatever was sent. */
  linkSentTitle: string;
  linkSentBody: string;
  /** Blocked account (Story 5.4): heading and body (placeholder {tenant}), with no action. */
  blockedTitle: string;
  blockedBody: string;
  /**
   * The Passkey offer after a verified email (Story 6.1): heading, body, its two ticks, the primary action, "Not now", and
   * the one error a refused or failed registration shows.
   */
  passkeyOfferTitle: string;
  passkeyOfferBody: string;
  passkeyOfferSynced: string;
  passkeyOfferPhishing: string;
  passkeyOfferCreate: string;
  passkeyOfferNotNow: string;
  passkeyOfferFailed: string;
  /**
   * "Save your recovery codes" after a first Passkey (Story 6.2): heading, body, the list's name, what Copy copies, "Download
   * .txt", the saved checkbox and the message Continue shows while it is unticked.
   */
  recoveryCodesTitle: string;
  recoveryCodesBody: string;
  recoveryCodesList: string;
  recoveryCodesWhat: string;
  recoveryCodesDownload: string;
  recoveryCodesSaved: string;
  recoveryCodesUnsaved: string;
  /** Story 6.5a: `code-input`'s visible label. */
  verificationCodeLabel: string;
  /**
   * The enrolment email check before a first Factor (Story 6.5a): heading, body (placeholder {email}, or none), "Send a new
   * code", the one announcement after a send, and its errors: a wrong code with the attempts left (placeholder {count}, and
   * its form for one), an expired code and too many attempts.
   */
  enrolmentCodeTitle: string;
  enrolmentCodeBody: string;
  enrolmentCodeBodyNoAddress: string;
  enrolmentCodeResend: string;
  enrolmentCodeSent: string;
  enrolmentCodeIncorrect: string;
  enrolmentCodeIncorrectOne: string;
  enrolmentCodeExpired: string;
  enrolmentCodeExhausted: string;
  /**
   * The Factor choice under an Always MFA policy (Story 6.5a): heading, body (placeholder {tenant}), and each method row's
   * title and subtitle.
   */
  enrolmentChoiceTitle: string;
  enrolmentChoiceBody: string;
  methodPasskeyTitle: string;
  methodPasskeySubtitle: string;
  /** Story 6.5b: the Factor choice's authenticator app row: title and subtitle. */
  methodTotpTitle: string;
  methodTotpSubtitle: string;
  /** Story 6.6: the Factor choice's security key row: title and subtitle. */
  methodSecurityKeyTitle: string;
  methodSecurityKeySubtitle: string;
  /** Story 6.8a: "Choose another method"'s Recovery Code row: title and subtitle. */
  methodRecoveryCodeTitle: string;
  methodRecoveryCodeSubtitle: string;
  /**
   * "Use your security key", a security key's enrolment (Story 6.6): heading, body, the primary "Use security key", a key the
   * User already set up (the browser's own answer or the server's), and any other failure.
   */
  enrolmentSecurityKeyTitle: string;
  enrolmentSecurityKeyBody: string;
  enrolmentSecurityKeyUse: string;
  enrolmentSecurityKeyRegistered: string;
  enrolmentSecurityKeyFailed: string;
  /**
   * "Scan with your app", an authenticator app's enrolment (Story 6.5b): heading, subtitle, the three numbered steps and their
   * list's name, the QR's text alternative, the setup key's label and what its Copy copies, "Open in authenticator app", the
   * setup still loading (a failed load shows Generic error instead), "Verify & continue", and a wrong code.
   */
  enrolmentTotpTitle: string;
  enrolmentTotpBody: string;
  enrolmentTotpStepsLabel: string;
  enrolmentTotpStepScan: string;
  enrolmentTotpStepKey: string;
  enrolmentTotpStepCode: string;
  enrolmentTotpQr: string;
  enrolmentTotpSetupKey: string;
  enrolmentTotpSetupKeyWhat: string;
  enrolmentTotpOpenApp: string;
  enrolmentTotpLoading: string;
  enrolmentTotpVerify: string;
  enrolmentTotpIncorrect: string;
  /**
   * "Enter your code", the authenticator app challenge after the password (Story 6.7a): heading, subtitle and "Verify". A wrong,
   * reused or malformed code shows `enrolmentTotpIncorrect`, "That code is incorrect.".
   */
  mfaTotpTitle: string;
  mfaTotpBody: string;
  mfaTotpVerify: string;
  /**
   * Story 6.7b: "Try another method", the text link on each MFA challenge when the User holds two or more methods, and "Choose
   * another method", the picker it opens, listing the User's methods with the Factor choice's rows (`methodPasskeyTitle` and the
   * rest).
   */
  mfaTryAnother: string;
  mfaChoiceTitle: string;
  /**
   * Story 6.7b: "Use your security key", the security key challenge after the password: heading, subtitle and "Use security key".
   * A refused key shows `enrolmentSecurityKeyFailed`, "That key didn't work. Try again.".
   */
  mfaSecurityKeyTitle: string;
  mfaSecurityKeyBody: string;
  mfaSecurityKeyUse: string;
  /**
   * Story 6.7b: "Use your passkey", the Passkey challenge after the password: heading, subtitle and "Use passkey". A refused
   * passkey shows `passkeyOfferFailed`, "That passkey didn't work. Try again or use another method.".
   */
  mfaPasskeyTitle: string;
  mfaPasskeyBody: string;
  mfaPasskeyUse: string;
  /**
   * Story 6.8a: "Use a recovery code", a Recovery Code in place of the second factor, from "Choose another method": heading,
   * subtitle, the `code-input-recovery` field's label and helper, "Verify", and a wrong, used or malformed code, alike.
   */
  mfaRecoveryCodeTitle: string;
  mfaRecoveryCodeBody: string;
  mfaRecoveryCodeLabel: string;
  mfaRecoveryCodeHelper: string;
  mfaRecoveryCodeVerify: string;
  mfaRecoveryCodeInvalid: string;
  /** Story 6.8b: Login's "Use a recovery code" link, shown always. */
  loginRecoveryCode: string;
  /**
   * Story 6.8b: Login's "Use a recovery code" screen, for an account whose only sign-in is a lost Passkey: heading and body. Its
   * fields reuse Login's email label and the recovery code field's label and helper; any refusal shows `mfaRecoveryCodeInvalid`.
   */
  recoveryLoginTitle: string;
  recoveryLoginBody: string;
  /**
   * Story 6.9b: "No codes? Recover by email" on Login's "Use a recovery code", shown only where the Tenant allows email recovery.
   * It opens Forgot password with the email typed.
   */
  recoveryLoginByEmail: string;
  /** Story 6.9b: the email recovery offer link's page: heading, body and "Start recovery". */
  emailRecoveryOfferTitle: string;
  emailRecoveryOfferBody: string;
  emailRecoveryStart: string;
  /** Story 6.9b: the answer to "Start recovery", which has no action. */
  emailRecoveryWaitingTitle: string;
  /** Story 6.9b: the cancel link's page: heading and "Cancel recovery". */
  emailRecoveryCancelTitle: string;
  emailRecoveryCancel: string;
  /** Story 6.9b: the answer to "Cancel recovery", which has no action. */
  emailRecoveryCancelledTitle: string;
  /**
   * Story 6.9b: the enrol link's page: heading, and the line shown in place of `passkeyOfferCreate` in a browser with no
   * WebAuthn. A failed sheet shows `passkeyOfferFailed`.
   */
  emailRecoveryEnrolTitle: string;
  emailRecoveryNoPasskeys: string;
  /**
   * Story 6.9b: after the new Passkey, under the fresh Recovery Codes (`recoveryCodesTitle` and the rest), followed by
   * `passwordChangedClose`. There is no "Sign in": no sign-in outlives the recovery's delay.
   */
  emailRecoveryDone: string;
  /** The logout confirmation (Story 4.13): heading and body (placeholder {tenant}), "Stay signed in" and "Log out". */
  logoutTitle: string;
  logoutBody: string;
  logoutStay: string;
  logoutConfirm: string;
  /** A completed logout with no redirect (Story 4.13), which has no action. */
  loggedOutTitle: string;
  /** "Stay signed in" with no page to go back to (Story 4.13): heading and body, with no action. */
  stillSignedInTitle: string;
  stillSignedInBody: string;
  /** The Admin Dashboard's `<title>`, written into its index.html at build. */
  adminDocumentTitle: string;
  /** The product's name, which the Admin pages before a session speak for, as a Tenant's name does on Hosted Login. */
  productName: string;
  /** Bootstrap's heading (EXPERIENCE.md, Admin: access and Tenants). */
  bootstrapTitle: string;
  /** Bootstrap's subtitle, saying where the token comes from. */
  bootstrapSubtitle: string;
  /** Bootstrap's token field label. */
  bootstrapTokenLabel: string;
  /** Bootstrap's token field helper, saying where the token file is. */
  bootstrapTokenHelper: string;
  /** Bootstrap's one primary action. */
  bootstrapClaim: string;
  /** The heading when there is no bootstrap to claim here: claimed already, or no token issued. */
  bootstrapUnavailableTitle: string;
  /** Its subtitle. It never says which, so it doesn't reveal whether the Deployment was claimed. */
  bootstrapUnavailableBody: string;
  /** Admin credential setup's heading. */
  credentialSetupTitle: string;
  /** Which of the two registrations this is. Placeholders: {step}, {total}. */
  credentialSetupStep: string;
  /** Credential setup's subtitle before the first credential: why two. */
  credentialSetupFirst: string;
  /** Credential setup's subtitle before the second credential: on another device. */
  credentialSetupSecond: string;
  /** Credential setup's one primary action, which opens the browser's passkey sheet. */
  credentialSetupRegister: string;
  /** Shown when the authenticator already holds one of the Admin's credentials, with what to do instead. */
  credentialSetupAlreadyRegistered: string;
  /** Admin sign-in's heading. */
  signInTitle: string;
  /** Admin sign-in's subtitle: WebAuthn only, no email or password. */
  signInSubtitle: string;
  /** Admin sign-in's one primary action, which opens the browser's passkey sheet. */
  signInAction: string;
  /** Shown when a sign-in fails. It never says why, as the server doesn't. */
  signInRefused: string;
  /** The Admin's Sign out action. */
  signOut: string;
  /** Shown when Sign out was refused or couldn't reach the server, with the Session still live. */
  signOutFailed: string;
  /** The Admin sidebar's landmark name. */
  navMain: string;
  /** The nine v1 sidebar group labels, in EXPERIENCE order. */
  navApplications: string;
  navAuthentication: string;
  navUsers: string;
  navAuthorization: string;
  navSecurity: string;
  navBranding: string;
  navMonitoring: string;
  navSettings: string;
  navDeployment: string;
  /** The top bar's wordmark, which also names the brand link. */
  brandWordmark: string;
  /** The avatar menu trigger's name. */
  account: string;
  /** The theme toggle's name: pressed while the scheme is dark. */
  darkTheme: string;
  /** The Admin Dashboard landing page's heading. */
  landingTitle: string;
  /** The landing page's empty state for an Admin with no Tenant to reach (EXPERIENCE.md). */
  landingNoAccess: string;
  /** The forbidden page's heading, over the server's code and trace ID. It never says whether the page exists. */
  forbiddenTitle: string;
  /** The not-found page's heading. */
  notFoundTitle: string;
  /** The not-found page's link back to the landing page. */
  backToDashboard: string;
  /** The banner while the Admin Session has expired: the sheet opens, and nothing typed is lost. */
  sessionExpired: string;
  /** Shown when signing in again is rate limited. Placeholder: {seconds}. */
  signInRateLimited: string;
  /** The same, when the server gave no whole number of seconds to wait. */
  signInRateLimitedNoTime: string;
  /** Announced politely once the Admin is signed in again and the banner has gone. */
  sessionRenewed: string;
  /** A banner for a page whose reads failed: an outage, a lost connection or an answer with no data. */
  loadFailed: string;
  /** A banner's action that reads again. */
  retry: string;
  /** A step's primary action that goes on, such as after a confirmation. */
  continue: string;
  /** Shown in a confirming modal while the browser's sheet is open for a fresh assertion (UX-DR17). */
  freshAssertionPrompt: string;
  /** The modal's text when the fresh assertion's sheet was cancelled. */
  freshAssertionCancelled: string;
  /** The modal's text when a fresh assertion couldn't be made: an outage or a failed sheet. */
  freshAssertionUnavailable: string;
  /** Too many attempts, with the seconds to wait. Placeholder: {seconds}. */
  tooManyAttempts: string;
  /** The same, when the server gave no whole number of seconds. */
  tooManyAttemptsNoTime: string;
  /** Your credentials: the avatar menu item, the page's title and its table's caption. */
  credentialsTitle: string;
  /** Your credentials' description: why two. */
  credentialsDescription: string;
  /** Your credentials' one primary action. */
  credentialsAdd: string;
  /** The table's columns. */
  credentialsColumnCredential: string;
  credentialsColumnAdded: string;
  credentialsColumnLastUsed: string;
  /** A credential's name, by its kind. */
  credentialPasskey: string;
  credentialSecurityKey: string;
  /** The badge on a credential its authenticator says is backed up, as a synced passkey is. */
  credentialSynced: string;
  /** A credential never used since it was added. */
  credentialNeverUsed: string;
  /** A row's Remove action. */
  credentialsRemove: string;
  /** Its accessible name, naming the row. Placeholders: {credential}, {added}. */
  credentialsRemoveNamed: string;
  /** Shown when no credential can be removed: the floor of two. */
  credentialsFloor: string;
  /** Shown when the Admin also holds an offline Recovery Code. */
  credentialsRecoveryCode: string;
  /** The remove modal's title, body and confirm label. */
  credentialsRemoveTitle: string;
  credentialsRemoveBody: string;
  credentialsRemoveConfirm: string;
  /** The toast once a credential is removed. */
  credentialsRemoved: string;
  /** Shown in the remove modal when the server refuses for the floor. */
  credentialsMinimum: string;
  /** The add modal's title and body. */
  credentialsAddTitle: string;
  credentialsAddBody: string;
  /** The add modal's text once confirmed, over the Register button that opens the second sheet. */
  credentialsAddRegister: string;
  /** The toast once a credential is added. */
  credentialsAdded: string;
  /** Shown in the add modal when the Admin holds the most credentials allowed. */
  credentialsMaximum: string;
  /** Admin sign-in's link to the Recovery Code entry. */
  recoveryLink: string;
  /** The Recovery Code entry's heading and subtitle. */
  recoveryTitle: string;
  recoverySubtitle: string;
  /** Its field's label and helper. */
  recoveryCodeLabel: string;
  recoveryCodeHelper: string;
  /** Its link back to sign-in with a passkey. */
  recoveryPasskeyLink: string;
  /** Shown when a Recovery Code is refused. It never says why. */
  recoveryRefused: string;
  /** Credential setup's heading and subtitle in a recovery Session. */
  setupRecoveryTitle: string;
  setupRecoverySubtitle: string;
  /** Credential setup's choice of an offline Recovery Code instead of a second credential. */
  setupUseRecoveryCode: string;
  /** The Recovery Code display's warning. */
  recoveryCodeWarning: string;
  /** What the Copy control copies: names it. */
  recoveryCodeWhat: string;
  /** The checkbox the Admin ticks once the code is saved. */
  recoveryCodeSaved: string;
  /** Shown when Continue is pressed with the checkbox unticked. */
  recoveryCodeSavedRequired: string;
  /** Shown when the code on screen was replaced by a later one before it was confirmed. */
  recoveryCodeSuperseded: string;
  /** Shown when the code on screen can no longer be confirmed in this Session. */
  recoveryCodeNotConfirmable: string;
  /** The Recover page's heading and subtitle (Story 1.32): the link gatekeep recover-admin prints. */
  recoverTitle: string;
  recoverSubtitle: string;
  /** Shown when the link's enrolment is refused, or the link holds none. It never says why. */
  recoverRefused: string;
  /** The Deployment group's Tenants item (Story 1.27), and the Tenants page's title and its table's caption. */
  navTenants: string;
  /** Create Tenant's heading and its description (Story 1.27). */
  createTenantTitle: string;
  createTenantDescription: string;
  /** The Name field's label, and its error when it is empty after trimming. */
  createTenantName: string;
  createTenantNameRequired: string;
  /** Its error when it holds a control or invisible formatting character, or broken text. */
  createTenantNameInvalid: string;
  /** The Tenant Subdomain field's label and helper. No custom-domain copy: custom domains are v2. */
  createTenantSubdomain: string;
  createTenantSubdomainHelper: string;
  /** The browser's own check of the subdomain rule. */
  createTenantSubdomainRule: string;
  /** The server's one refusal of a subdomain. It never says whether it was taken or reserved. */
  createTenantSubdomainRefused: string;
  /** The Environment group's legend and its three options, in the design's order. */
  createTenantEnvironment: string;
  environmentDevelopment: string;
  environmentStagingOption: string;
  environmentProduction: string;
  /** The environment tags beside the options and in the Tenants table. */
  environmentTagDev: string;
  environmentTagStaging: string;
  environmentTagProd: string;
  /** Create Tenant's one primary action. */
  createTenantSubmit: string;
  /** The status line while the creation Operation runs. Placeholder: {name}. */
  createTenantCreating: string;
  /** The toast once the Tenant is created. */
  createTenantCreated: string;
  /** The banner when the creation Operation failed, over its step's code and a Retry. */
  createTenantFailed: string;
  /** The banner when the create request itself failed: values are kept. */
  createTenantSaveFailed: string;
  /** The banner when the creation Operation can't be read after a few tries; it is still read again. */
  createTenantPollFailed: string;
  /** The Tenants table's columns. */
  tenantsColumnName: string;
  tenantsColumnSubdomain: string;
  tenantsColumnEnvironment: string;
  tenantsColumnCreated: string;
  /** The badges on a Tenant still being created, and on one whose creation failed. */
  tenantsCreating: string;
  tenantsCreationFailed: string;
  /** A failed row's Retry, named for its Tenant. Placeholder: {name}. */
  tenantsRetryNamed: string;
  /** The Tenants page's empty state. */
  tenantsEmpty: string;
  /** The action that reads the next page of Tenants. */
  tenantsLoadMore: string;
  /** The Tenants table's Delete column and button (Story 1.29), and the button's name. Placeholder: {name}. */
  tenantsDelete: string;
  tenantsDeleteNamed: string;
  /** The badges on a Tenant being deleted, and on one whose deletion failed. */
  tenantsDeleting: string;
  tenantsDeletionFailed: string;
  /** A failed deletion's Retry, named for its Tenant. Placeholder: {name}. */
  tenantsRetryDeletingNamed: string;
  /** The Delete Tenant modal. Placeholders: {name} in the title, {host} in the body. */
  deleteTenantTitle: string;
  deleteTenantBody: string;
  /** The typed field's label: the value to type is the Tenant's host. */
  deleteTenantConfirmLabel: string;
  deleteTenantConfirm: string;
  /** The toast once a deletion has started. */
  deleteTenantStarted: string;
  /** In the modal when the Tenant's creation is still running. */
  deleteTenantBusy: string;
  /** In the modal when the request failed: nothing was deleted. */
  deleteTenantFailed: string;
  /** The Retry deletion modal. Placeholder in the title: {name}. */
  retryDeletionTitle: string;
  retryDeletionBody: string;
  retryDeletionConfirm: string;
  /** The shell's banner when the Tenant the Admin was in is gone for them. Placeholder: {tenant}. */
  tenantLost: string;
  /** A confirming modal's text when the Session was renewed during the action, which wasn't sent again. */
  actionRetryAfterSignIn: string;
  /** A confirming modal's text when the server refused the action outright. */
  actionForbidden: string;
  /** The Settings group's Tenant item (Story 1.28), which opens the Tenant settings page. */
  navTenant: string;
  /** The Tenant switcher's name: the Tenant's name and its tag first (WCAG 2.5.3). Placeholders: {name}, {tag}. */
  tenantSwitcherNamed: string;
  /** The switcher's trigger when no Tenant is current yet. */
  tenantSwitcherChoose: string;
  /** The switcher's footer item, for an Admin who may create Tenants. */
  tenantSwitcherCreate: string;
  /** The banner when an action named another Tenant than the page shows. Placeholders: {actionTenant}, {pageTenant}. */
  tenantMismatch: string;
  /** The mismatch banner's {pageTenant} when the request carried none. */
  tenantMismatchNoPage: string;
  /** The mismatch banner's action, which loads the page again. */
  reload: string;
  /** The switcher's one item when its list couldn't be read: it reads again. */
  tenantSwitcherRetry: string;
  /** The Tenant settings page's heading. */
  tenantSettingsTitle: string;
  /** The Environment group's helper: what removing Prod asks for. */
  tenantEnvironmentHelper: string;
  /** The Environment group's helper when the Admin can't change it. */
  tenantOwnerOnly: string;
  /** The banner on a Tenant page for an Admin who can change nothing there. */
  tenantViewOnly: string;
  /** The Tenant settings page's primary action. */
  tenantSave: string;
  /** The modal before removing the Prod label. Placeholder in the body: {name}. */
  tenantRemoveProdTitle: string;
  tenantRemoveProdBody: string;
  tenantRemoveProdConfirm: string;
  /** The toast once the environment is saved. */
  tenantEnvironmentSaved: string;
  /** The banner when saving the environment failed: the choice is kept. */
  tenantSaveFailed: string;
  /** The banner when the Tenant is still being created, so its environment can't change yet. */
  tenantNotActive: string;
  /** The prompt before leaving a page with unsaved changes for another Tenant. */
  unsavedTitle: string;
  unsavedBody: string;
  unsavedDiscard: string;
  /** "Discard unsaved changes?"'s confirm for any other navigation than a switch. */
  unsavedLeave: string;
  unsavedKeep: string;
  /** Sign-in's Generic error before bootstrap (Story 1.23): the way on to setting up the Deployment. */
  signInSetUpDeployment: string;
  /** The Monitoring group's Logs item (Story 7.4), and the Logs page's title and its table's caption. */
  navLogs: string;
  /** The field search's field select and value labels. */
  logsField: string;
  logsValue: string;
  /** The fields a Log is searched by. */
  logsFieldType: string;
  logsFieldUser: string;
  logsFieldApplication: string;
  logsFieldOutcome: string;
  logsFieldRange: string;
  /** The value's helper for each typed field. */
  logsTypeHelper: string;
  logsUserHelper: string;
  logsApplicationHelper: string;
  /** The outcome choices. */
  logsOutcomeSuccess: string;
  logsOutcomeFailure: string;
  /** The time range choices, each ending now. */
  logsRangeHour: string;
  logsRangeDay: string;
  logsRangeWeek: string;
  logsRangeMonth: string;
  logsRangeQuarter: string;
  /** The field search's one action. */
  logsSearch: string;
  /** The Logs table's columns. */
  logsColumnTime: string;
  logsColumnType: string;
  logsColumnDescription: string;
  logsColumnUser: string;
  logsColumnApplication: string;
  /** The Logs page's empty state (EXPERIENCE.md). */
  logsEmpty: string;
  /** The action that reads the next, older page of events. */
  logsLoadMore: string;
  /** The banner when the server refused the search as malformed: nothing was read. */
  logsInvalid: string;
  /** The event drawer's summary row labels (Story 7.5), beside the table's Time (UTC), User and Application. */
  logsEventActor: string;
  logsEventTarget: string;
  logsEventIpAddress: string;
  logsEventUserAgent: string;
  logsEventEmail: string;
  /** The event drawer's banner when the event couldn't be read; Retry reads it again. */
  logsEventLoadFailed: string;
  /** The event drawer's banner when the Tenant's Log has no such event: no Retry. */
  logsEventNotFound: string;
  /** The Deployment group's Log item (Story 7.7), and the Deployment Log page's title and its table's caption. */
  navDeploymentLog: string;
  /** The Deployment Log's own fields, in place of User and Application. */
  logsFieldAdmin: string;
  logsFieldTenant: string;
  /** The value's helper for the Deployment Log's own typed fields. */
  logsAdminHelper: string;
  logsTenantHelper: string;
  /** The Deployment Log table's own columns, in place of User and Application. */
  logsColumnAdmin: string;
  logsColumnTenant: string;
  /** The event drawer's banner when the Deployment Log has no such event: no Retry. */
  logsDeploymentEventNotFound: string;
  /** The Security group's Signing keys item (Story 9.1), which opens the Signing keys page. */
  navSigningKeys: string;
  /** The Signing keys page's heading and description (design GEN.keys). */
  signingKeysTitle: string;
  signingKeysDescription: string;
  /** The Signing keys table's column headers. */
  signingKeysColumnKeyId: string;
  signingKeysColumnAlgorithm: string;
  signingKeysColumnStatus: string;
  signingKeysColumnCreated: string;
  /** What a key ID's Copy copies, as its name says: "Copy key ID". Placeholder for `copyNamed`. */
  signingKeyIdWhat: string;
  /** The public JWKS sample's code block title. Placeholder: {uri}, the Tenant's JWKS URI. */
  signingKeysJwksTitle: string;
  /** In place of the JWKS sample when it couldn't be read: the table stays. */
  signingKeysJwksFailed: string;
  /** The Signing keys page's action (Story 9.2): rotate the Signing Key now. */
  signingKeysRotate: string;
  /** The toast once a rotation is done. */
  signingKeysRotated: string;
  /** The banner when the next key is too young to promote. Placeholder: {minutes}, the whole minutes left, rounded up. */
  signingKeysRotateNotReady: string;
  /** The banner when a rotation failed: nothing was changed. */
  signingKeysRotateFailed: string;
  /** A Revoke button's accessible name (Story 9.3), naming its row's key. Placeholder: {keyId}. */
  signingKeysRevokeNamed: string;
  /** A published key's row action (Story 9.3): open the revoke confirmation. */
  signingKeysRevoke: string;
  /** The revoke confirmation's title. */
  signingKeysRevokeTitle: string;
  /** The revoke confirmation's key line. Placeholder: {keyId}, the key's ID in code type. */
  signingKeysRevokeKey: string;
  /** The revoke confirmation's token impact. */
  signingKeysRevokeImpact: string;
  /** The revoke confirmation's line for the current key: next is promoted now. */
  signingKeysRevokeCurrent: string;
  /** The revoke confirmation's checkbox: also revoke every Session and refresh token in the Tenant. */
  signingKeysRevokeAccess: string;
  /** The revoke confirmation's destructive confirm button. */
  signingKeysRevokeConfirm: string;
  /** The toast once a key is revoked. */
  signingKeysRevoked: string;
  /** The banner in the revoke confirmation when it failed: nothing was changed. */
  signingKeysRevokeFailed: string;
  /** A Signing Key's state badges: the text carries the state. */
  keyStateNext: string;
  keyStateCurrent: string;
  keyStatePrevious: string;
  keyStateRetired: string;
  keyStateRevoked: string;
  /** The Applications page's heading and description (Story 3.1; design Applications). */
  applicationsTitle: string;
  applicationsDescription: string;
  /** The Applications list's empty state (EXPERIENCE.md). */
  applicationsEmpty: string;
  /** The Applications list's columns. */
  applicationsColumnName: string;
  applicationsColumnType: string;
  applicationsColumnClientId: string;
  applicationsColumnCreated: string;
  /** The action that reads the next, older page of Applications. */
  applicationsLoadMore: string;
  /** What a client ID's Copy copies, as its name says. Placeholder for `copyNamed`. */
  applicationClientIdWhat: string;
  /** The four Application types' names. */
  applicationTypeSpa: string;
  applicationTypeWeb: string;
  applicationTypeNative: string;
  applicationTypeMachine: string;
  /** Each type's line in Create Application, which says whether it needs a credential. */
  applicationTypeSpaDescription: string;
  applicationTypeWebDescription: string;
  applicationTypeNativeDescription: string;
  applicationTypeMachineDescription: string;
  /** Create Application: the page action, the modal's heading, its fields and its submit. */
  createApplication: string;
  createApplicationTitle: string;
  createApplicationName: string;
  createApplicationType: string;
  createApplicationSubmit: string;
  /** The browser's checks on the name, as feedback only: the server decides. */
  createApplicationNameRequired: string;
  createApplicationNameInvalid: string;
  /** Create Application refused as malformed, or failed: nothing was created. */
  createApplicationInvalid: string;
  createApplicationFailed: string;
  /** The toast once an Application is created. */
  createApplicationCreated: string;
  /** The Application detail page's client ID label, and its Credentials section. */
  applicationClientId: string;
  applicationCredentialsTitle: string;
  /** Credentials for single-page and native. */
  applicationCredentialsNone: string;
  /** The Application detail page when this Tenant has no such Application. */
  applicationNotFound: string;
  /** The Application detail page's breadcrumb trail, as its landmark's name. */
  applicationBreadcrumb: string;
  /** The Application detail page's tabs (Story 3.2): their list's name, and each tab. */
  applicationTabsLabel: string;
  applicationTabSettings: string;
  applicationTabCredentials: string;
  /** The Tokens tab (Story 3.4). */
  applicationTabTokens: string;
  /** The Application URLs card: its title, each field, and the helper with URLs and without. */
  applicationUrlsTitle: string;
  applicationCallbackUrls: string;
  applicationLogoutUrls: string;
  applicationWebOrigins: string;
  applicationUrlsHelper: string;
  applicationUrlsEmptyHelper: string;
  /** A machine-to-machine Application's note in place of the URLs card. */
  applicationMachineNoUrls: string;
  /** A native Application's guidance: the system browser, never an embedded web view. */
  applicationNativeGuidance: string;
  /** The Grant types card: its title and description, each grant's name and line, and why a switch is off. */
  applicationGrantsTitle: string;
  applicationGrantsDescription: string;
  applicationGrantAuthorizationCode: string;
  applicationGrantAuthorizationCodeDescription: string;
  applicationGrantRefreshToken: string;
  applicationGrantRefreshTokenDescription: string;
  applicationGrantClientCredentials: string;
  applicationGrantClientCredentialsDescription: string;
  /** A grant the type can't have. {type} is the type's name. */
  applicationGrantNotAvailable: string;
  /** Refresh Token while Authorization Code is off. */
  applicationGrantNeedsCode: string;
  /** A server error on one line of a field. {line} is the 1-based line, {reason} the reason's text. */
  applicationUrlLine: string;
  /** Each reason the server gives for a refused line or field. */
  applicationUrlNotAbsolute: string;
  applicationOriginNotAbsolute: string;
  applicationUrlWildcard: string;
  applicationUrlSchemeNotAllowed: string;
  applicationUrlTooLong: string;
  applicationUrlTooMany: string;
  applicationUrlDuplicate: string;
  applicationUrlNotAllowedForType: string;
  applicationGrantsNotAllowed: string;
  /** A Prod Tenant's acknowledgement of a new custom-scheme URL, and its error when Save is pressed unticked. */
  applicationCustomSchemeAcknowledge: string;
  applicationCustomSchemeRequired: string;
  /** Save, its toast, and its failure. */
  applicationSave: string;
  applicationSaved: string;
  applicationSaveFailed: string;
  /** What a caller without tenant.application_callbacks.manage sees under the cards. */
  applicationSettingsReadOnly: string;
  /** The Client secret card (Story 3.3): its title and description. */
  applicationSecretTitle: string;
  applicationSecretDescription: string;
  /** A live secret's row. {date} is when the current one was created; {datetime} when the old one stops. */
  applicationSecretCurrent: string;
  applicationSecretOld: string;
  /** No live secret: for a Tenant Owner, and for anyone else. */
  applicationSecretNone: string;
  applicationSecretNoneOwnerOnly: string;
  /** The card's actions, and why Rotate is off while an old secret overlaps. */
  applicationSecretCreate: string;
  applicationSecretRotate: string;
  applicationSecretRotateBlocked: string;
  applicationSecretEndNow: string;
  applicationSecretRevoke: string;
  /** Revoking the current secret: the confirm modal's title, impact and button. */
  applicationSecretRevokeTitle: string;
  applicationSecretRevokeBody: string;
  /** The impact while an old secret still overlaps: it keeps working until {datetime}. */
  applicationSecretRevokeBodyOverlap: string;
  applicationSecretRevokeConfirm: string;
  /** The one-time reveal of a new secret: its title, what Copy copies, and where the secret is used. */
  applicationSecretRevealTitle: string;
  applicationSecretRevealWhat: string;
  applicationSecretRevealBody: string;
  /** The toasts after a create, a rotation, an old secret ended and a revocation. */
  applicationSecretCreated: string;
  applicationSecretRotated: string;
  applicationSecretEnded: string;
  applicationSecretRevoked: string;
  /** A secret change that failed: nothing changed. */
  applicationSecretFailed: string;
  /** The Tokens tab's cards (Story 3.4): access token, ID token, and refresh tokens with their description. */
  applicationTokensAccessTitle: string;
  applicationTokensIdTitle: string;
  applicationTokensRefreshTitle: string;
  applicationTokensRefreshDescription: string;
  /** Each lifetime field's label. */
  applicationTokensAccessLifetime: string;
  applicationTokensIdLifetime: string;
  applicationTokensAbsoluteLifetime: string;
  applicationTokensInactivityLifetime: string;
  /** The unit beside each input, and its hint once the value reads as a duration. {duration} is that duration. */
  applicationTokensSeconds: string;
  applicationTokensSecondsHint: string;
  /** Each field's helper: its default. {duration} is the default as a duration. */
  applicationTokensDefault: string;
  /** A lifetime over its hard limit, in the browser or from the server. {limit} is the limit as a duration. */
  applicationTokensMaximum: string;
  /** A lifetime under 1 second, or not a whole number of seconds. */
  applicationTokensMinimum: string;
  applicationTokensNotWhole: string;
  /** The detail page's danger zone (Story 3.5): its heading, its line on what deleting does, and its button. */
  applicationDeleteTitle: string;
  applicationDeleteDescription: string;
  applicationDelete: string;
  /** The Delete application modal. Placeholder in the title: {name}. The body states the token effect. */
  deleteApplicationTitle: string;
  deleteApplicationBody: string;
  deleteApplicationConfirm: string;
  /** The toast once an Application is deleted, on the Applications list. */
  applicationDeleted: string;
  /** In the modal when the request failed: nothing was deleted, or it was and the rest didn't start. */
  deleteApplicationFailed: string;
  /** A duration's units, one and many; {count} is the number. Each further unit joins with durationJoin. */
  durationDay: string;
  durationDays: string;
  durationHour: string;
  durationHours: string;
  durationMinute: string;
  durationMinutes: string;
  durationSecond: string;
  durationSeconds: string;
  durationJoin: string;
  /** The APIs page (Story 3.6): its nav label and title, its description, the table's columns and the built-in badge. */
  apisTitle: string;
  apisDescription: string;
  apisColumnName: string;
  apisColumnIdentifier: string;
  apisColumnRbac: string;
  apisColumnAccessToken: string;
  apisRbacOn: string;
  apisRbacOff: string;
  apiBuiltIn: string;
  apisLoadMore: string;
  /** Create API: the modal, its fields, the environment advice under the identifier, and its refusals. */
  createApi: string;
  createApiTitle: string;
  createApiName: string;
  createApiIdentifier: string;
  createApiIdentifierAdvice: string;
  /** The Identifier field's placeholder: an example identifier, a URL shape. */
  createApiIdentifierPlaceholder: string;
  createApiSubmit: string;
  createApiNameRequired: string;
  createApiNameInvalid: string;
  createApiIdentifierRequired: string;
  createApiIdentifierInvalid: string;
  createApiIdentifierReserved: string;
  createApiIdentifierTaken: string;
  createApiFailed: string;
  createApiCreated: string;
  /** The API detail page: breadcrumb, not found, its Settings and Permissions sections. */
  apiBreadcrumb: string;
  apiNotFound: string;
  apiSettingsTitle: string;
  apiIdentifier: string;
  apiIdentifierLocked: string;
  apiOfflineAccess: string;
  apiOfflineAccessDescription: string;
  apiRbac: string;
  apiRbacDescription: string;
  apiTokensTitle: string;
  apiTokensDescription: string;
  apiReadOnly: string;
  apiPermissionsTitle: string;
  apiPermissionsEmpty: string;
  apiPermissionsBuiltIn: string;
  apiPermissionsColumnValue: string;
  apiPermissionsColumnDescription: string;
  apiPermissionAdd: string;
  apiPermissionAddTitle: string;
  apiPermissionValue: string;
  apiPermissionValueHelper: string;
  apiPermissionDescription: string;
  apiPermissionValueInvalid: string;
  apiPermissionDescriptionInvalid: string;
  apiPermissionTaken: string;
  apiPermissionLimit: string;
  apiPermissionAdded: string;
  apiPermissionRemove: string;
  /** Placeholder: {value}. */
  apiPermissionRemoveLabel: string;
  apiPermissionRemoved: string;
  apiPermissionFailed: string;
  /** Story 3.7: the API detail page's machine-to-machine grants. */
  apiGrantsTitle: string;
  apiGrantsDescription: string;
  apiGrantsEmpty: string;
  apiGrantsBuiltIn: string;
  apiGrantsLoadFailed: string;
  apiGrantsColumnApplication: string;
  apiGrantsColumnAuthorized: string;
  apiGrantsColumnPermissions: string;
  apiGrantsActions: string;
  apiGrantAuthorizedYes: string;
  apiGrantAuthorizedNo: string;
  apiGrantEdit: string;
  /** Placeholder: {name}. */
  apiGrantEditLabel: string;
  /** Placeholder: {name}. */
  apiGrantEditTitle: string;
  apiGrantPermissionsLegend: string;
  apiGrantNoPermissions: string;
  apiGrantNoneSelected: string;
  apiGrantSave: string;
  apiGrantSaved: string;
  apiGrantRemove: string;
  /** Placeholder: {name}. */
  apiGrantRemoveLabel: string;
  apiGrantRemoved: string;
  apiGrantFailed: string;
  /** Story 4.4: the Email provider page. Its nav label, title and description. */
  navEmailProvider: string;
  emailProviderTitle: string;
  emailProviderDescription: string;
  /** The empty state's one line, and its Add for a Tenant Owner. */
  emailProviderEmpty: string;
  emailProviderAdd: string;
  /** The kind cards' legend, and each card's name and one line. */
  emailProviderKindLegend: string;
  emailProviderKindSmtp: string;
  emailProviderKindSmtpDescription: string;
  emailProviderKindSendgrid: string;
  emailProviderKindSendgridDescription: string;
  emailProviderKindPostmark: string;
  emailProviderKindPostmarkDescription: string;
  emailProviderKindMailgun: string;
  emailProviderKindMailgunDescription: string;
  emailProviderKindSes: string;
  emailProviderKindSesDescription: string;
  emailProviderKindCustomHttp: string;
  emailProviderKindCustomHttpDescription: string;
  /** The settings card's heading, and each setting's label, helper and choices. */
  emailProviderSettingsTitle: string;
  emailProviderHost: string;
  emailProviderPort: string;
  emailProviderTls: string;
  emailProviderTlsStarttls: string;
  emailProviderTlsImplicit: string;
  emailProviderUsername: string;
  emailProviderOptional: string;
  emailProviderRegion: string;
  emailProviderRegionGlobal: string;
  emailProviderRegionEu: string;
  emailProviderRegionUs: string;
  emailProviderSesRegionHelper: string;
  emailProviderMessageStream: string;
  emailProviderDomain: string;
  emailProviderAccessKeyId: string;
  emailProviderEndpoint: string;
  emailProviderEndpointHelper: string;
  emailProviderAuthHeaderName: string;
  emailProviderAuthHeaderNameHelper: string;
  /** The secret field's label per kind, and its helpers. The secret is write-only: it is never shown. */
  emailProviderSecretSmtp: string;
  emailProviderSecretApiKey: string;
  emailProviderSecretServerToken: string;
  emailProviderSecretAccessKey: string;
  emailProviderSecretHeaderValue: string;
  emailProviderSecretSaved: string;
  emailProviderSecretNew: string;
  emailProviderSecretNotUsed: string;
  /** The sender card: the From address and name. */
  emailProviderSenderTitle: string;
  emailProviderFromAddress: string;
  emailProviderFromName: string;
  /** A refused field's text: missing, malformed, or too long; and the specific ones. */
  emailProviderFieldRequired: string;
  emailProviderFieldInvalid: string;
  emailProviderFieldTooLong: string;
  emailProviderHostInvalid: string;
  emailProviderPortInvalid: string;
  emailProviderEndpointInvalid: string;
  emailProviderFromAddressInvalid: string;
  emailProviderSecretRequired: string;
  emailProviderSettingsInvalid: string;
  /** Save and its outcome, and Remove with its confirmation. */
  emailProviderSave: string;
  emailProviderSaved: string;
  emailProviderSaveFailed: string;
  emailProviderConfirming: string;
  emailProviderRemove: string;
  emailProviderRemoveTitle: string;
  emailProviderRemoveBody: string;
  emailProviderRemoveConfirm: string;
  emailProviderRemoved: string;
  emailProviderRemoveFailed: string;
  /** Story 4.6: the Database page. Its nav label, the header's badge and name, its description and its tabs. */
  navDatabase: string;
  databaseBadge: string;
  databaseName: string;
  databaseDescription: string;
  databaseTabsLabel: string;
  databaseTabSettings: string;
  databaseTabPasswordPolicy: string;
  /** The Settings tab's one row. */
  databaseSignup: string;
  databaseSignupDescription: string;
  /** Both tabs' Save, its toast, and a save that failed. */
  databaseSave: string;
  databaseSaved: string;
  databaseSaveFailed: string;
  /**
   * Story 6.1: the Passkeys page. Its nav label and title, its description, the one row's label and description, Save, its
   * toast and a save that failed.
   */
  navPasskeys: string;
  passkeysDescription: string;
  passkeysPrompt: string;
  passkeysPromptDescription: string;
  passkeysSave: string;
  passkeysSaved: string;
  passkeysSaveFailed: string;
  /**
   * Story 6.4: the Multi-factor auth page. Its nav label, its heading, the Require MFA control and its two options, the
   * Factors card and its two rows with their descriptions, Save, its toast and a save that failed, and the modal that
   * lowering Always to Never opens first: its title, body and confirm. Placeholder in the body: {name}.
   */
  navMfa: string;
  mfaTitle: string;
  mfaRequire: string;
  mfaRequireDescription: string;
  mfaPolicyNever: string;
  mfaPolicyAlways: string;
  mfaFactors: string;
  mfaTotp: string;
  mfaTotpDescription: string;
  mfaSecurityKey: string;
  mfaSecurityKeyDescription: string;
  mfaSave: string;
  mfaSaved: string;
  mfaSaveFailed: string;
  mfaLowerTitle: string;
  mfaLowerBody: string;
  mfaLowerConfirm: string;
  /** Story 6.9a: added to mfaLowerBody when email recovery is on in what the lowering saves. */
  mfaLowerBodyEmailRecovery: string;
  /**
   * Story 6.9a: the email recovery switch, shown under Never only, with its helper text, and the modal that allowing it
   * opens first: its title, body and confirm. Placeholder in the body: {name}.
   */
  mfaEmailRecovery: string;
  mfaEmailRecoveryDescription: string;
  mfaEmailRecoveryTitle: string;
  mfaEmailRecoveryBody: string;
  mfaEmailRecoveryConfirm: string;
  /** Story 4.12: the Database page's Applications tab: its label, the list's name, and its empty state. */
  databaseTabApplications: string;
  databaseApplicationsLabel: string;
  databaseApplicationsEmpty: string;
  /** Story 4.12: an Application's Connections tab, its card, each row's kind and state, and the no-Connection banner. */
  applicationTabConnections: string;
  applicationConnectionsTitle: string;
  /** Placeholder: {application}. */
  applicationConnectionsDescription: string;
  applicationConnectionKindDatabase: string;
  applicationConnectionEnabled: string;
  applicationConnectionDisabled: string;
  applicationConnectionsNone: string;
  applicationConnectionsSaved: string;
  applicationConnectionsSaveFailed: string;
  /** The Password policy tab's fields. */
  passwordMinLength: string;
  /** Placeholders: {min}, {max}. */
  passwordMinLengthHelper: string;
  passwordStrength: string;
  passwordStrengthGood: string;
  passwordStrengthGoodDescription: string;
  passwordStrengthExcellent: string;
  passwordStrengthExcellentDescription: string;
  passwordHistory: string;
  passwordHistoryDescription: string;
  passwordHistoryCount: string;
  /** Placeholder: {max}. */
  passwordHistoryCountHelper: string;
  passwordDictionary: string;
  passwordDictionaryDescription: string;
  passwordPersonalData: string;
  passwordPersonalDataDescription: string;
  /** The browser's own refusals, when the server's rule text isn't there. Placeholders: {min}, {max}. */
  /** A minimum below the floor, as the server words it. Placeholder: {min}. */
  passwordMinLengthFloor: string;
  passwordMinLengthInvalid: string;
  passwordHistoryCountInvalid: string;
  passwordFieldInvalid: string;
  /** The "what users see" preview: its title, the sample field, which is never sent, and its rules. */
  passwordPreviewTitle: string;
  passwordPreviewSample: string;
  passwordPreviewSampleHelper: string;
  /** Placeholder: {count}. */
  passwordRuleLength: string;
  passwordRuleClasses: string;
  passwordRuleRepeats: string;
  /** Story 4.7: shown only while a password is longer than the server accepts. Placeholder: {max}. */
  passwordRuleTooLong: string;
  passwordRuleMet: string;
  passwordRuleNotMet: string;
  passwordPreviewServerChecks: string;
  /** Story 4.6: the Tenant settings page's Sign-up card. */
  tenantSignupTitle: string;
  tenantSignupDescription: string;
  tenantTermsUrl: string;
  tenantTermsUrlHelper: string;
  tenantTermsUrlInvalid: string;
  tenantDefaultAudience: string;
  tenantDefaultAudienceHelper: string;
  tenantDefaultAudienceNone: string;
  tenantDefaultAudienceInvalid: string;
  tenantEmailVerificationOff: string;
  tenantEmailVerificationOffDescription: string;
  tenantEmailVerificationOffInvalid: string;
  tenantFieldTooLong: string;
  tenantSignupSave: string;
  tenantSignupSaved: string;
  tenantSignupSaveFailed: string;
  /** Story 5.1: the Users page and its field search. */
  usersTitle: string;
  usersDescription: string;
  usersField: string;
  usersValue: string;
  usersFieldEmail: string;
  usersFieldUser: string;
  usersFieldConnection: string;
  usersFieldStatus: string;
  usersEmailHelper: string;
  usersUserHelper: string;
  usersConnectionHelper: string;
  usersStatusHelper: string;
  usersValueRequired: string;
  usersSearch: string;
  usersInvalid: string;
  usersColumnUser: string;
  usersColumnConnection: string;
  usersColumnStatus: string;
  usersColumnCreated: string;
  usersConnectionDatabase: string;
  usersStatusActive: string;
  usersStatusUnverified: string;
  usersEmpty: string;
  usersNoResults: string;
  usersClearFilters: string;
  usersLoadMore: string;
  /** Story 5.2: one User's detail page, its Details and Sessions & devices tabs. */
  userBreadcrumb: string;
  userVerified: string;
  userUnverified: string;
  userStats: string;
  userLastLogin: string;
  userSignedUp: string;
  userTabsLabel: string;
  userTabDetails: string;
  userTabSessions: string;
  userProfile: string;
  userEmail: string;
  userEmailVerified: string;
  userYes: string;
  userNo: string;
  userStatus: string;
  userConnection: string;
  userId: string;
  userIdWhat: string;
  userSessionsCaption: string;
  userSessionSignedIn: string;
  userSessionStarted: string;
  userSessionMethod: string;
  userSessionConnection: string;
  userSessionExpires: string;
  userSessionMethodPassword: string;
  userSessionsEmpty: string;
  userSessionsMore: string;
  userBackToUsers: string;
  /** Story 5.3: Create user on the Users page, and Send verification on a User's page. */
  createUser: string;
  createUserTitle: string;
  createUserEmail: string;
  createUserEmailHelper: string;
  createUserSubmit: string;
  createUserEmailRequired: string;
  createUserEmailTooLong: string;
  createUserEmailInvalid: string;
  createUserEmailTaken: string;
  createUserFailed: string;
  createUserCreated: string;
  userSendVerification: string;
  userVerificationSent: string;
  userAlreadyVerified: string;
  userHasPassword: string;
  userSendVerificationFailed: string;
  /** Story 5.4: the Actions menu's Block and Unblock, and revoking one or all of a User's Sessions. */
  userActions: string;
  userBlock: string;
  userUnblock: string;
  userBlockTitle: string;
  userBlockBody: string;
  userBlockConfirm: string;
  userBlocked: string;
  userUnblocked: string;
  userAlreadyBlocked: string;
  userNotBlocked: string;
  userBlockFailed: string;
  userUnblockFailed: string;
  userSessionActions: string;
  userSessionRevoke: string;
  userSessionRevokeTitle: string;
  userSessionRevokeBody: string;
  userSessionRevokeConfirm: string;
  userSessionRevoked: string;
  userSessionRevokeFailed: string;
  userSessionsRevokeAll: string;
  userSessionsRevokeAllTitle: string;
  userSessionsRevokeAllBody: string;
  userSessionsRevokeAllConfirm: string;
  userSessionsRevokedAll: string;
  userSessionsRevokeAllFailed: string;
  /** Story 5.5: the Actions menu's Delete user, its typed confirmation and its toast. */
  userDelete: string;
  userDeleteTitle: string;
  userDeleteBody: string;
  userDeleteConfirmLabel: string;
  userDeleteConfirm: string;
  userDeleted: string;
  userDeleteFailed: string;
  /** Story 5.8: the Actions menu's Export data, Owners only, its toast and its failure. */
  userExport: string;
  userExported: string;
  userExportFailed: string;
  /** Story 5.9: the Actions menu's Erase data, Owners only, its typed confirmation, its toast and its failure. */
  userErase: string;
  userEraseTitle: string;
  userEraseBody: string;
  userEraseConfirmLabel: string;
  userEraseConfirm: string;
  userErased: string;
  userEraseFailed: string;
  /** Story 5.6: the Roles page, its Create role modal, and one Role's page with its Permissions and Delete role. */
  rolesTitle: string;
  rolesDescription: string;
  rolesColumnRole: string;
  rolesColumnDescription: string;
  rolesColumnPermissions: string;
  rolesEmpty: string;
  rolesLoadMore: string;
  createRole: string;
  createRoleTitle: string;
  createRoleName: string;
  createRoleDescription: string;
  createRoleSubmit: string;
  createRoleNameRequired: string;
  createRoleNameInvalid: string;
  createRoleDescriptionInvalid: string;
  createRoleNameTaken: string;
  createRoleFailed: string;
  createRoleCreated: string;
  roleBreadcrumb: string;
  roleBackToRoles: string;
  roleDetailsTitle: string;
  roleName: string;
  roleDescription: string;
  roleSave: string;
  roleUpdated: string;
  roleSaveFailed: string;
  rolePermissionsTitle: string;
  rolePermissionsEmpty: string;
  rolePermissionsColumnApi: string;
  rolePermissionsColumnValue: string;
  rolePermissionsColumnDescription: string;
  rolePermissionAdd: string;
  rolePermissionAddTitle: string;
  rolePermissionApi: string;
  rolePermissionValue: string;
  rolePermissionChooseApi: string;
  rolePermissionChooseValue: string;
  rolePermissionApiRequired: string;
  rolePermissionValueRequired: string;
  rolePermissionNoApis: string;
  rolePermissionGoToApis: string;
  rolePermissionAllHeld: string;
  rolePermissionApisFailed: string;
  rolePermissionTaken: string;
  rolePermissionUnknown: string;
  rolePermissionBuiltIn: string;
  rolePermissionLimit: string;
  rolePermissionAdded: string;
  rolePermissionRemove: string;
  /** Placeholders: {value}, {api}. */
  rolePermissionRemoveLabel: string;
  rolePermissionRemoved: string;
  rolePermissionFailed: string;
  roleActions: string;
  roleDelete: string;
  /** Placeholder: {name}. */
  roleDeleteTitle: string;
  roleDeleteBody: string;
  roleDeleteConfirm: string;
  roleDeleted: string;
  roleDeleteFailed: string;
  /** Story 5.7: a User's Roles & permissions tab, its Assign and Remove modals, and the RBAC page. */
  userTabRoles: string;
  userRolesTitle: string;
  userRolesColumnRole: string;
  userRolesColumnActions: string;
  userRolesEmpty: string;
  userRolesLoadFailed: string;
  userRoleAssign: string;
  userRoleAssignTitle: string;
  userRoleAssignRole: string;
  userRoleAssignChoose: string;
  userRoleAssignRequired: string;
  userRoleAssignNone: string;
  userRoleAssignGoToRoles: string;
  userRoleAssignRolesFailed: string;
  userRoleAssignTaken: string;
  userRoleAssignUnknown: string;
  userRoleAssignLimit: string;
  userRoleAssigned: string;
  userRoleAssignFailed: string;
  userRoleRemove: string;
  /** Placeholder: {role}. */
  userRoleRemoveLabel: string;
  /** Placeholder: {role}. */
  userRoleRemoveTitle: string;
  /** Placeholder: {email}. */
  userRoleRemoveBody: string;
  userRoleRemoveConfirm: string;
  userRoleRemoved: string;
  userRoleRemoveFailed: string;
  userPermissionsTitle: string;
  userPermissionsColumnPermission: string;
  userPermissionsColumnApi: string;
  userPermissionsEmpty: string;
  userPermissionsRbacOff: string;
  navRbac: string;
  rbacTitle: string;
  rbacDescription: string;
  rbacApi: string;
  rbacNoApis: string;
  rbacGoToApis: string;
  rbacApisFailed: string;
  rbacMatrixCaption: string;
  rbacColumnPermission: string;
  rbacHeld: string;
  rbacNotHeld: string;
  rbacNoRoles: string;
  rbacStatusOn: string;
  rbacStatusOff: string;
  rbacApiSettings: string;
  /** Story 7.6: a User's History tab, the User's events newest first. */
  userTabHistory: string;
  userHistoryCaption: string;
  userHistoryEmpty: string;
}

export const defaultMessages: Readonly<Messages> = Object.freeze({
  showPassword: 'Show password',
  hidePassword: 'Hide password',
  show: 'Show',
  hide: 'Hide',
  pending: 'Loading',
  copy: 'Copy',
  copied: 'Copied',
  copyFailed: "Couldn't copy. Select the text and copy it instead.",
  pagination: 'Pagination',
  previousPage: 'Previous',
  nextPage: 'Next',
  pageRange: '{from}–{to} of {total}',
  loading: 'Loading',
  statusActive: 'Active',
  statusPending: 'Pending',
  statusBlocked: 'Blocked',
  draft: 'Draft',
  environmentProd: 'Prod',
  environmentStaging: 'Staging',
  environmentDev: 'Dev',
  allowed: 'Allowed',
  notAllowed: 'Not allowed',
  usage: '{value} of {max}',
  copyNamed: 'Copy {what}',
  copiedNamed: 'Copied {what}',
  permission: 'Permission',
  jsonUnavailable: "This value can't be shown as JSON.",
  cancel: 'Cancel',
  confirm: 'Confirm',
  close: 'Close',
  typeToConfirm: 'Type {value} to confirm.',
  typeToConfirmLabel: 'Type to confirm',
  revealWarning: "This is the only time it's shown. Copy it now and store it somewhere safe.",
  revealAcknowledge: "I've copied this",
  revealCloseHint: "Tick \"I've copied this\" to close.",
  revealGone: "This value can't be shown again. Create a new one if you need it.",
  closeDrawer: 'Close',
  drawerBody: 'Details',
  rawEvent: 'Raw event',
  rawEventCopy: 'JSON',
  rawEventLimited: "Raw detail is limited by role, and yours can't see it.",
  tenantLogo: '{tenant} logo',
  continueWith: 'Continue with {provider}',
  genericErrorTitle: 'Something went wrong',
  genericErrorBody: "We couldn't complete this request. Go back and try again.",
  backTo: 'Back to {tenant}',
  errorCode: 'Code',
  traceId: 'Trace ID',
  traceIdCopy: 'trace ID',
  hostedPageTitle: '{heading} – {tenant}',
  hostedFallbackTitle: 'Sign in',
  hostedNoScript: 'Sign-in needs JavaScript. Turn it on in your browser, then reload this page.',
  hostedErrorTitle: 'Error: {title}',
  loginTitle: 'Welcome back',
  loginSubtitle: 'Log in to {tenant} to continue',
  loginEmailLabel: 'Email address',
  emailInvalid: 'Enter a valid email address.',
  loginOr: 'OR',
  loginPasskey: 'Sign in with a passkey',
  expiryWarningTitle: 'Your session is about to expire.',
  expiryWarningBody: 'Choose Keep going to stay on this page and carry on signing in.',
  keepGoing: 'Keep going',
  signupPrompt: "Don't have an account?",
  signupLink: 'Sign up',
  signupTitle: 'Create your account',
  signupSubtitle: 'Sign up for {tenant}',
  signupPasswordLabel: 'Password',
  signupCreate: 'Create account',
  signupHaveAccount: 'Already have an account?',
  signupLogIn: 'Log in',
  signupTermsAgree: 'I agree to the',
  signupTermsLink: 'Terms of Service',
  signupTermsRequired: 'Accept the terms to continue.',
  passwordTitle: 'Enter your password',
  passwordLabel: 'Password',
  passwordLogIn: 'Log in',
  passwordIncorrect: 'Incorrect email or password.',
  identifierEdit: 'Edit',
  forgotPasswordLink: 'Forgot password?',
  forgotPasswordTitle: 'Forgot your password?',
  forgotPasswordBody: "Enter your email and we'll send a reset link.",
  forgotPasswordSend: 'Send reset link',
  backToLogin: 'Back to login',
  resetPasswordTitle: 'Choose a new password',
  resetPasswordNewLabel: 'New password',
  resetPasswordConfirmLabel: 'Confirm password',
  resetPasswordSubmit: 'Reset password',
  resetPasswordMismatch: "Passwords don't match.",
  passwordChangedTitle: 'Password changed',
  passwordChangedBody: "You've been signed out everywhere for your security.",
  passwordChangedLogIn: 'Log in',
  passwordChangedClose: 'You can close this page.',
  setPasswordTitle: 'Set your password',
  setPasswordFor: 'For {email}',
  setPasswordSubmit: 'Set password',
  passwordSetTitle: 'Password set',
  passwordSetBody: 'You can now sign in.',
  strengthMeterLabel: 'Password strength: {level}',
  strengthGood: 'Good',
  strengthExcellent: 'Excellent',
  strengthNotStrongEnough: 'Not strong enough',
  strengthMeterRules: 'Password rules',
  passwordErrorLength: 'Use at least {count} characters.',
  passwordErrorTooLong: 'Use no more than {max} characters.',
  passwordErrorClasses: 'Use 3 of: lower case, upper case, number, special character.',
  passwordErrorRepeats: "Don't repeat a character more than twice in a row.",
  passwordErrorDictionary: 'This password is too common. Choose another.',
  passwordErrorPersonalData: "Don't use your email address in your password.",
  passwordErrorHistory: "You've used this password before. Choose another.",
  verifyEmailTitle: 'Verify your email to continue',
  verifyEmailBody: 'We sent a link to {email}. Click it, then come back here.',
  verifyEmailBodyNoAddress: 'We sent a link to your email address. Click it, then come back here.',
  verifyEmailContinue: "I've verified — continue",
  verifyEmailNotYet: "We haven't seen that yet. Check your inbox.",
  resendEmail: 'Resend email',
  resendAvailableIn: 'Available in {seconds}s',
  emailSent: 'Email sent',
  emailVerifiedTitle: 'Email verified',
  emailVerifiedContinue: 'Continue',
  emailVerifiedClose: 'You can close this page.',
  linkExpiredTitle: 'This link has expired or was already used.',
  linkExpiredSendNew: 'Send a new link',
  linkSentTitle: 'Check your email',
  linkSentBody: "If an account exists for that email, we've sent a link.",
  blockedTitle: 'Your account is blocked',
  blockedBody: 'An administrator has suspended access. Contact your {tenant} admin or support for help.',
  passkeyOfferTitle: 'Create a passkey',
  passkeyOfferBody: 'Sign in with your fingerprint, face or screen lock. No password to remember or leak.',
  passkeyOfferSynced: 'Works across your synced devices',
  passkeyOfferPhishing: "Can't be phished or reused",
  passkeyOfferCreate: 'Create passkey',
  passkeyOfferNotNow: 'Not now',
  passkeyOfferFailed: "That passkey didn't work. Try again or use another method.",
  recoveryCodesTitle: 'Save your recovery codes',
  recoveryCodesBody: "If you lose your device, each code works once. We won't show them again.",
  recoveryCodesList: 'Recovery codes',
  recoveryCodesWhat: 'recovery codes',
  recoveryCodesDownload: 'Download .txt',
  recoveryCodesSaved: "I've saved these codes somewhere safe",
  recoveryCodesUnsaved: "Confirm you've saved your codes.",
  verificationCodeLabel: 'Verification code',
  enrolmentCodeTitle: "Confirm it's your email",
  enrolmentCodeBody: 'We sent a 6-digit code to {email}.',
  enrolmentCodeBodyNoAddress: 'We sent a 6-digit code to your email address.',
  enrolmentCodeResend: 'Send a new code',
  enrolmentCodeSent: 'New code sent',
  enrolmentCodeIncorrect: 'That code is incorrect. {count} attempts left.',
  enrolmentCodeIncorrectOne: 'That code is incorrect. 1 attempt left.',
  enrolmentCodeExpired: 'This code has expired. Request a new one.',
  enrolmentCodeExhausted: 'Too many attempts. Try again later, or use another method.',
  enrolmentChoiceTitle: 'Secure your account',
  enrolmentChoiceBody: '{tenant} requires a second step at sign-in.',
  methodPasskeyTitle: 'Passkey',
  methodPasskeySubtitle: 'Recommended · phishing-resistant',
  methodTotpTitle: 'Authenticator app',
  methodTotpSubtitle: '6-digit codes',
  methodSecurityKeyTitle: 'Security key',
  methodSecurityKeySubtitle: 'Use a USB or NFC key',
  methodRecoveryCodeTitle: 'Recovery code',
  methodRecoveryCodeSubtitle: 'Use one of the codes you saved',
  enrolmentSecurityKeyTitle: 'Use your security key',
  enrolmentSecurityKeyBody: 'Insert your key and touch it when it flashes.',
  enrolmentSecurityKeyUse: 'Use security key',
  enrolmentSecurityKeyRegistered: 'This key is already set up.',
  enrolmentSecurityKeyFailed: "That key didn't work. Try again.",
  enrolmentTotpTitle: 'Scan with your app',
  enrolmentTotpBody: 'Use any authenticator app, then enter the code.',
  enrolmentTotpStepsLabel: 'Steps',
  enrolmentTotpStepScan: 'Open your authenticator app and scan the QR code.',
  enrolmentTotpStepKey: "Can't scan it? Enter the setup key instead.",
  enrolmentTotpStepCode: 'Enter the 6-digit code the app shows.',
  enrolmentTotpQr: "QR code for your authenticator app. Can't scan it? Use the setup key below.",
  enrolmentTotpSetupKey: 'Setup key',
  enrolmentTotpSetupKeyWhat: 'setup key',
  enrolmentTotpOpenApp: 'Open in authenticator app',
  enrolmentTotpLoading: 'Loading your QR code…',
  enrolmentTotpVerify: 'Verify & continue',
  enrolmentTotpIncorrect: 'That code is incorrect.',
  mfaTotpTitle: 'Enter your code',
  mfaTotpBody: 'Enter the 6-digit code from your authenticator app.',
  mfaTotpVerify: 'Verify',
  mfaTryAnother: 'Try another method',
  mfaChoiceTitle: 'Choose another method',
  mfaSecurityKeyTitle: 'Use your security key',
  mfaSecurityKeyBody: 'Insert your key and touch it when it flashes.',
  mfaSecurityKeyUse: 'Use security key',
  mfaPasskeyTitle: 'Use your passkey',
  mfaPasskeyBody: 'Confirm with your fingerprint, face or screen lock.',
  mfaPasskeyUse: 'Use passkey',
  mfaRecoveryCodeTitle: 'Use a recovery code',
  mfaRecoveryCodeBody: 'Enter one of the recovery codes you saved.',
  mfaRecoveryCodeLabel: 'Recovery code',
  mfaRecoveryCodeHelper: 'Format: XXXX-XXXX',
  mfaRecoveryCodeVerify: 'Verify',
  mfaRecoveryCodeInvalid: "That code isn't valid.",
  loginRecoveryCode: 'Use a recovery code',
  recoveryLoginTitle: 'Use a recovery code',
  recoveryLoginBody: 'Enter your email and one of the recovery codes you saved.',
  recoveryLoginByEmail: 'No codes? Recover by email',
  emailRecoveryOfferTitle: 'Recover your account',
  emailRecoveryOfferBody: "We'll email you a link to set up a new passkey in 24 hours. If this wasn't you, ignore this email.",
  emailRecoveryStart: 'Start recovery',
  emailRecoveryWaitingTitle: 'Your recovery starts in 24 hours.',
  emailRecoveryCancelTitle: 'Cancel recovery?',
  emailRecoveryCancel: 'Cancel recovery',
  emailRecoveryCancelledTitle: "Recovery cancelled. Your account hasn't changed.",
  emailRecoveryEnrolTitle: 'Set up a new passkey',
  emailRecoveryNoPasskeys: "This browser can't create passkeys. Open this link in a browser that can.",
  emailRecoveryDone: 'Passkey created. Sign in with it now.',
  logoutTitle: 'Log out of {tenant}?',
  logoutBody: "You'll be signed out of all {tenant} apps on this browser.",
  logoutStay: 'Stay signed in',
  logoutConfirm: 'Log out',
  loggedOutTitle: "You're logged out.",
  stillSignedInTitle: "You're still signed in.",
  stillSignedInBody: 'You can close this page.',
  adminDocumentTitle: 'Gatekeep Admin Dashboard',
  productName: 'Gatekeep',
  bootstrapTitle: 'Claim this Deployment',
  bootstrapSubtitle: 'Paste the one-time token gatekeep init wrote. It works once, within 15 minutes of being issued.',
  bootstrapTokenLabel: 'One-time token',
  bootstrapTokenHelper: 'It is in bootstrap/bootstrap-token in the secrets directory.',
  bootstrapClaim: 'Claim',
  bootstrapUnavailableTitle: "This Deployment can't be claimed here",
  bootstrapUnavailableBody: 'There is no bootstrap to claim at this address.',
  credentialSetupTitle: 'Set up your credentials',
  credentialSetupStep: 'Step {step} of {total}',
  credentialSetupFirst: "Register a passkey or security key. You'll register two, so losing one device can't lock you out. Nothing else is available until you have.",
  credentialSetupSecond: 'Now register a second one, on another device or security key.',
  credentialSetupRegister: 'Register passkey',
  credentialSetupAlreadyRegistered: 'This passkey or security key is already registered. Use a different security key or device.',
  signInTitle: 'Sign in',
  signInSubtitle: 'Sign in with your security key or passkey.',
  signInAction: 'Sign in',
  signInRefused: "That credential wasn't recognised.",
  signOut: 'Sign out',
  signOutFailed: "You're still signed in: signing out didn't complete. Try again.",
  navMain: 'Main',
  navApplications: 'Applications',
  navAuthentication: 'Authentication',
  navUsers: 'User management',
  navAuthorization: 'Authorization',
  navSecurity: 'Security',
  navBranding: 'Branding',
  navMonitoring: 'Monitoring',
  navSettings: 'Settings',
  navDeployment: 'Deployment',
  brandWordmark: 'gatekeep',
  account: 'Account',
  darkTheme: 'Dark theme',
  landingTitle: 'Admin Dashboard',
  landingNoAccess: "You don't have access to a Tenant yet. Ask a Deployment Owner.",
  forbiddenTitle: "You don't have access to this page.",
  notFoundTitle: 'This no longer exists.',
  backToDashboard: 'Back to Admin Dashboard',
  sessionExpired: 'Your session expired. Sign in to continue. Nothing you entered has been lost.',
  signInRateLimited: 'Too many sign-in attempts. Try again in {seconds} seconds.',
  signInRateLimitedNoTime: 'Too many sign-in attempts. Try again later.',
  sessionRenewed: "You're signed in again.",
  loadFailed: "We couldn't load this page.",
  retry: 'Retry',
  continue: 'Continue',
  freshAssertionPrompt: "Confirm it's you with your security key or passkey.",
  freshAssertionCancelled: 'Confirmation cancelled. Nothing was changed.',
  freshAssertionUnavailable: "We couldn't confirm it's you. Try again.",
  tooManyAttempts: 'Too many attempts. Try again in {seconds} seconds.',
  tooManyAttemptsNoTime: 'Too many attempts. Try again later.',
  credentialsTitle: 'Your credentials',
  credentialsDescription: "The passkeys and security keys you sign in with. Keep at least two, so losing one device can't lock you out.",
  credentialsAdd: 'Add credential',
  credentialsColumnCredential: 'Credential',
  credentialsColumnAdded: 'Added',
  credentialsColumnLastUsed: 'Last used',
  credentialPasskey: 'Passkey',
  credentialSecurityKey: 'Security key',
  credentialSynced: 'Synced',
  credentialNeverUsed: 'Never',
  credentialsRemove: 'Remove',
  credentialsRemoveNamed: 'Remove {credential} added {added}',
  credentialsFloor: 'You need at least two credentials. Add another before removing one.',
  credentialsRecoveryCode: 'You also hold an offline recovery code.',
  credentialsRemoveTitle: 'Remove this credential?',
  credentialsRemoveBody: "You won't be able to sign in with it again. Your other Admin sessions will end.",
  credentialsRemoveConfirm: 'Remove credential',
  credentialsRemoved: 'Credential removed.',
  credentialsMinimum: "You can't remove this credential: you need at least two.",
  credentialsAddTitle: 'Add a credential',
  credentialsAddBody: 'Confirm it\'s you with a credential you already have, then register the new passkey or security key.',
  credentialsAddRegister: 'Now register the new passkey or security key.',
  credentialsAdded: 'Credential added.',
  credentialsMaximum: 'You already have 10 credentials. Remove one before adding another.',
  recoveryLink: 'Use a recovery code',
  recoveryTitle: 'Use a recovery code',
  recoverySubtitle: 'Enter the offline recovery code you saved when you set up your credentials. It lets you register a new passkey.',
  recoveryCodeLabel: 'Recovery code',
  recoveryCodeHelper: 'Format: XXXX-XXXX-XXXX-XXXX',
  recoveryPasskeyLink: 'Sign in with a passkey instead',
  recoveryRefused: "That code isn't valid.",
  setupRecoveryTitle: 'Set up a new passkey',
  setupRecoverySubtitle: 'Your recovery code or recovery link has been used. Register a new passkey or security key to continue.',
  setupUseRecoveryCode: 'Use an offline recovery code instead',
  recoveryCodeWarning: "If you lose your device, this code works once. We won't show it again.",
  recoveryCodeWhat: 'recovery code',
  recoveryCodeSaved: "I've saved this code",
  recoveryCodeSavedRequired: "Confirm you've saved your code.",
  recoveryCodeSuperseded: 'A newer recovery code replaced this one, so it was not saved. Start again to get a new code.',
  recoveryCodeNotConfirmable: "This recovery code can no longer be confirmed. Start again.",
  recoverTitle: 'Recover Admin access',
  recoverSubtitle: 'Continue to end every session of this Admin and register a new passkey or security key. This link works once.',
  recoverRefused: "This recovery link isn't valid. It may have been used or expired. Run gatekeep recover-admin again for a new one.",
  navTenants: 'Tenants',
  createTenantTitle: 'Create your Tenant',
  createTenantDescription: 'A Tenant is an isolated directory of Users, Applications and settings.',
  createTenantName: 'Name',
  createTenantNameRequired: 'Enter a name.',
  createTenantNameInvalid: 'Remove control or invisible characters from the name.',
  createTenantSubdomain: 'Tenant Subdomain',
  createTenantSubdomainHelper: "Lowercase letters, numbers and hyphens. Can't be changed later.",
  createTenantSubdomainRule: 'Lowercase letters, numbers and hyphens.',
  createTenantSubdomainRefused: "This subdomain can't be used. Choose another.",
  createTenantEnvironment: 'Environment',
  environmentDevelopment: 'Development',
  environmentStagingOption: 'Staging',
  environmentProduction: 'Production',
  environmentTagDev: 'DEV',
  environmentTagStaging: 'STG',
  environmentTagProd: 'PROD',
  createTenantSubmit: 'Create Tenant',
  createTenantCreating: 'Creating {name}…',
  createTenantCreated: 'Tenant created.',
  createTenantFailed: "We couldn't finish creating this Tenant.",
  createTenantSaveFailed: "Couldn't create the Tenant. Try again.",
  createTenantPollFailed: "We can't check on this Tenant's creation right now. We'll keep trying.",
  tenantsColumnName: 'Name',
  tenantsColumnSubdomain: 'Tenant Subdomain',
  tenantsColumnEnvironment: 'Environment',
  tenantsColumnCreated: 'Created',
  tenantsCreating: 'Creating',
  tenantsCreationFailed: 'Creation failed',
  tenantsRetryNamed: 'Retry creating {name}',
  tenantsEmpty: 'No Tenants yet.',
  tenantsLoadMore: 'Load more',
  tenantsDelete: 'Delete',
  tenantsDeleteNamed: 'Delete {name}',
  tenantsDeleting: 'Deleting',
  tenantsDeletionFailed: 'Deletion failed',
  tenantsRetryDeletingNamed: 'Retry deleting {name}',
  deleteTenantTitle: 'Delete {name}?',
  deleteTenantBody:
    "This permanently removes its Users, Sessions and settings, and destroys its keys. {host} stops answering and can never be used again. Its Logs are kept for 90 days. This can't be undone.",
  deleteTenantConfirmLabel: 'Tenant subdomain',
  deleteTenantConfirm: 'Delete Tenant',
  deleteTenantStarted: 'Tenant deletion started.',
  deleteTenantBusy: 'This Tenant is still being created. Try again once it finishes.',
  deleteTenantFailed: "Couldn't delete the Tenant. Try again.",
  retryDeletionTitle: 'Retry deleting {name}?',
  retryDeletionBody: "Only the steps that didn't finish run again.",
  retryDeletionConfirm: 'Retry deletion',
  tenantLost: 'You no longer have access to {tenant}. It was deleted, or your role in it was removed.',
  actionRetryAfterSignIn: "You're signed in again, but nothing was changed. Confirm to try again.",
  actionForbidden: "You can't do this in this session.",
  navTenant: 'Tenant',
  tenantSwitcherNamed: '{name} {tag}, switch Tenant',
  tenantSwitcherChoose: 'Choose a Tenant',
  tenantSwitcherCreate: '+ Create Tenant',
  tenantMismatch: 'This action was for {actionTenant}, but this page shows {pageTenant}. Nothing was changed.',
  tenantMismatchNoPage: 'no Tenant',
  reload: 'Reload',
  tenantSwitcherRetry: "Couldn't load your Tenants. Retry",
  tenantSettingsTitle: 'Tenant settings',
  tenantEnvironmentHelper: "Removing the Prod label needs you to confirm it's you.",
  tenantOwnerOnly: 'Tenant Owner only',
  tenantViewOnly: 'You have view-only access to this Tenant.',
  tenantSave: 'Save',
  tenantRemoveProdTitle: 'Remove the Prod label?',
  tenantRemoveProdBody: '{name} will no longer be marked Prod. No other setting changes.',
  tenantRemoveProdConfirm: 'Remove Prod label',
  tenantEnvironmentSaved: 'Environment saved.',
  tenantSaveFailed: "Couldn't save the environment. Try again.",
  tenantNotActive: 'This Tenant is still being created.',
  unsavedTitle: 'Discard unsaved changes?',
  unsavedBody: "Your changes on this page aren't saved.",
  unsavedDiscard: 'Discard and switch',
  unsavedLeave: 'Discard and leave',
  unsavedKeep: 'Keep editing',
  signInSetUpDeployment: 'Set up this Deployment',
  navLogs: 'Logs',
  logsField: 'Search by',
  logsValue: 'Value',
  logsFieldType: 'Event type',
  logsFieldUser: 'User',
  logsFieldApplication: 'Application',
  logsFieldOutcome: 'Outcome',
  logsFieldRange: 'Time range',
  logsTypeHelper: 'An event code, such as admin.access.denied',
  logsUserHelper: 'A User ID or an email address',
  logsApplicationHelper: 'An Application ID',
  logsOutcomeSuccess: 'Success',
  logsOutcomeFailure: 'Failure',
  logsRangeHour: 'Last 1 hour',
  logsRangeDay: 'Last 24 hours',
  logsRangeWeek: 'Last 7 days',
  logsRangeMonth: 'Last 30 days',
  logsRangeQuarter: 'Last 90 days',
  logsSearch: 'Search',
  logsColumnTime: 'Time (UTC)',
  logsColumnType: 'Type',
  logsColumnDescription: 'Description',
  logsColumnUser: 'User',
  logsColumnApplication: 'Application',
  logsEmpty: 'No events in this range',
  logsLoadMore: 'Load more',
  logsInvalid: "That search isn't valid. Check the value and search again.",
  logsEventActor: 'Actor',
  logsEventTarget: 'Target',
  logsEventIpAddress: 'IP address',
  logsEventUserAgent: 'User-Agent',
  logsEventEmail: 'Email',
  logsEventLoadFailed: "We couldn't load this event.",
  logsEventNotFound: "This event isn't in this Tenant's Log.",
  navDeploymentLog: 'Log',
  logsFieldAdmin: 'Admin',
  logsFieldTenant: 'Tenant',
  logsAdminHelper: "An Admin's UUID, such as 7c9e6679-7425-40de-944b-e07fc1f90ae7",
  logsTenantHelper: 'A Tenant ID, such as ten_…',
  logsColumnAdmin: 'Admin',
  logsColumnTenant: 'Tenant',
  logsDeploymentEventNotFound: "This event isn't in the Deployment Log.",
  navSigningKeys: 'Signing keys',
  signingKeysTitle: 'Signing keys',
  signingKeysDescription: 'Keys used to sign ID and access tokens. Rotate regularly; revoke if compromised.',
  signingKeysColumnKeyId: 'Key ID',
  signingKeysColumnAlgorithm: 'Algorithm',
  signingKeysColumnStatus: 'Status',
  signingKeysColumnCreated: 'Created',
  signingKeyIdWhat: 'key ID',
  signingKeysJwksTitle: 'JWKS · {uri}',
  signingKeysJwksFailed: "Couldn't load the public keys.",
  signingKeysRotate: 'Rotate now',
  signingKeysRotated: 'Signing key rotated.',
  signingKeysRotateNotReady: 'The next key was published less than 15 minutes ago. Try again in {minutes} min.',
  signingKeysRotateFailed: "Couldn't rotate the signing key. Nothing was changed.",
  signingKeysRevokeNamed: 'Revoke key {keyId}',
  signingKeysRevoke: 'Revoke',
  signingKeysRevokeTitle: 'Revoke signing key?',
  signingKeysRevokeKey: 'Key {keyId}',
  signingKeysRevokeImpact:
    'Tokens signed with this key stop being trusted. Relying parties that cached the JWKS can accept them for up to 15 minutes.',
  signingKeysRevokeCurrent: "The next key becomes current now, even if relying parties haven't fetched it yet.",
  signingKeysRevokeAccess: 'Also end every Session and refresh token in this Tenant',
  signingKeysRevokeConfirm: 'Revoke key',
  signingKeysRevoked: 'Signing key revoked.',
  signingKeysRevokeFailed: "Couldn't revoke the signing key. Nothing was changed.",
  keyStateNext: 'Next',
  keyStateCurrent: 'Current',
  keyStatePrevious: 'Previous',
  keyStateRetired: 'Retired',
  keyStateRevoked: 'Revoked',
  applicationsTitle: 'Applications',
  applicationsDescription: 'Apps that sign users in or call your APIs. Each gets its own client ID.',
  applicationsEmpty: 'No applications yet',
  applicationsColumnName: 'Name',
  applicationsColumnType: 'Type',
  applicationsColumnClientId: 'Client ID',
  applicationsColumnCreated: 'Created',
  applicationsLoadMore: 'Load more',
  applicationClientIdWhat: 'client ID',
  applicationTypeSpa: 'Single-page',
  applicationTypeWeb: 'Regular web',
  applicationTypeNative: 'Native',
  applicationTypeMachine: 'Machine-to-machine',
  applicationTypeSpaDescription: 'A JavaScript app running in the browser. No credential needed.',
  applicationTypeWebDescription: 'A server-side web app. Needs a client secret.',
  applicationTypeNativeDescription: 'A mobile or desktop app. No credential needed.',
  applicationTypeMachineDescription: 'A backend service or job with no user. Needs a client secret.',
  createApplication: 'Create application',
  createApplicationTitle: 'Create application',
  createApplicationName: 'Name',
  createApplicationType: 'Type',
  createApplicationSubmit: 'Create application',
  createApplicationNameRequired: 'Enter a name.',
  createApplicationNameInvalid: 'Use at most 200 characters, with no control characters.',
  createApplicationInvalid: "That application isn't valid. Check the name and type.",
  createApplicationFailed: "Couldn't create the application.",
  createApplicationCreated: 'Application created',
  applicationClientId: 'Client ID',
  applicationCredentialsTitle: 'Credentials',
  applicationCredentialsNone: 'No secret needed.',
  applicationNotFound: "This application doesn't exist in this Tenant.",
  applicationBreadcrumb: 'Breadcrumb',
  applicationTabsLabel: 'Application sections',
  applicationTabSettings: 'Settings',
  applicationTabCredentials: 'Credentials',
  applicationTabTokens: 'Tokens',
  applicationUrlsTitle: 'Application URLs',
  applicationCallbackUrls: 'Allowed Callback URLs',
  applicationLogoutUrls: 'Allowed Logout URLs',
  applicationWebOrigins: 'Allowed Web Origins',
  applicationUrlsHelper: 'Matched exactly. One per line. No wildcards.',
  applicationUrlsEmptyHelper:
    'Matched exactly. One per line. No wildcards. Users are only sent back to a URL listed here, character for character.',
  applicationMachineNoUrls: 'Machine-to-machine applications have no URLs: they sign no users in.',
  applicationNativeGuidance: "Open sign-in in the system browser. Embedded web views aren't supported.",
  applicationGrantsTitle: 'Grant types',
  applicationGrantsDescription: 'Only turn on the flows this app uses.',
  applicationGrantAuthorizationCode: 'Authorization Code with PKCE',
  applicationGrantAuthorizationCodeDescription: 'Signs users in through the hosted login.',
  applicationGrantRefreshToken: 'Refresh Token',
  applicationGrantRefreshTokenDescription: 'Keeps users signed in with rotating refresh tokens.',
  applicationGrantClientCredentials: 'Client Credentials',
  applicationGrantClientCredentialsDescription: 'Gets tokens for the app itself, with no user.',
  applicationGrantNotAvailable: 'Not available for {type}.',
  applicationGrantNeedsCode: 'Turn on Authorization Code with PKCE first.',
  applicationUrlLine: 'Line {line}: {reason}',
  applicationUrlNotAbsolute: 'Must be an absolute URL, with no fragment or user info.',
  applicationOriginNotAbsolute: 'Must be scheme://host[:port], with no path or query.',
  applicationUrlWildcard: "Wildcards aren't allowed.",
  applicationUrlSchemeNotAllowed: 'Use https, or http on 127.0.0.1 or [::1] only.',
  applicationUrlTooLong: 'Use at most 2000 characters.',
  applicationUrlTooMany: 'Use at most 10 URLs.',
  applicationUrlDuplicate: 'This URL is already listed.',
  applicationUrlNotAllowedForType: "This application type can't have these.",
  applicationGrantsNotAllowed: "This application type can't have these grants together.",
  applicationCustomSchemeAcknowledge:
    'I understand this Prod application uses a custom URL scheme, which another app on the device could also claim.',
  applicationCustomSchemeRequired: 'Tick this to save a custom-scheme URL in a Prod Tenant.',
  applicationSave: 'Save changes',
  applicationSaved: 'Changes saved',
  applicationSaveFailed: "Couldn't save the changes. Try again.",
  applicationSettingsReadOnly: 'Only Tenant Editors and Owners can change these.',
  applicationSecretTitle: 'Client secret',
  applicationSecretDescription: 'Your app sends this with its client ID to get tokens. Only a hash is stored, so it is never shown again.',
  applicationSecretCurrent: 'Current secret · Created {date}',
  applicationSecretOld: 'Old secret · Valid until {datetime}',
  applicationSecretNone: 'No client secret yet.',
  applicationSecretNoneOwnerOnly: 'No client secret yet. A Tenant Owner must create one.',
  applicationSecretCreate: 'Create secret',
  applicationSecretRotate: 'Rotate secret',
  applicationSecretRotateBlocked: 'End the old secret before rotating again.',
  applicationSecretEndNow: 'End old secret now',
  applicationSecretRevoke: 'Revoke',
  applicationSecretRevokeTitle: 'Revoke the current secret?',
  applicationSecretRevokeBody:
    "It stops working at once. The application can't get tokens until a new secret is created.",
  applicationSecretRevokeBodyOverlap: 'It stops working at once. The old secret keeps working until {datetime}, then stops too.',
  applicationSecretRevokeConfirm: 'Revoke secret',
  applicationSecretRevealTitle: 'Client secret',
  applicationSecretRevealWhat: 'client secret',
  applicationSecretRevealBody: 'Your app sends this with its client ID at the token endpoint.',
  applicationSecretCreated: 'Secret created',
  applicationSecretRotated: 'New secret created. Old secret valid for 24h.',
  applicationSecretEnded: 'Old secret ended',
  applicationSecretRevoked: 'Secret revoked',
  applicationSecretFailed: "Couldn't change the client secret. Nothing was changed.",
  applicationTokensAccessTitle: 'Access token',
  applicationTokensIdTitle: 'ID token',
  applicationTokensRefreshTitle: 'Refresh tokens',
  applicationTokensRefreshDescription:
    'Refresh tokens rotate on every use, and a reused one revokes its whole family. None outlives the absolute lifetime from sign-in.',
  applicationTokensAccessLifetime: 'Access token lifetime',
  applicationTokensIdLifetime: 'ID token lifetime',
  applicationTokensAbsoluteLifetime: 'Absolute lifetime',
  applicationTokensInactivityLifetime: 'Inactivity lifetime',
  applicationTokensSeconds: 'seconds',
  applicationTokensSecondsHint: 'seconds · {duration}',
  applicationTokensDefault: 'Default: {duration}',
  applicationTokensMaximum: 'Maximum is {limit}.',
  applicationTokensMinimum: 'Use at least 1 second.',
  applicationTokensNotWhole: 'Enter a whole number of seconds.',
  applicationDeleteTitle: 'Delete application',
  applicationDeleteDescription: "Its refresh tokens and grants are revoked, and it can't get new tokens. Users aren't affected.",
  applicationDelete: 'Delete',
  deleteApplicationTitle: 'Delete {name}?',
  deleteApplicationBody:
    "Its refresh tokens and grants are revoked now, and it can't get new tokens. Access tokens it already holds stay valid until they expire. Users aren't affected.",
  deleteApplicationConfirm: 'Delete application',
  applicationDeleted: 'Application deleted.',
  deleteApplicationFailed: "Couldn't delete the application. Try again.",
  durationDay: '1 day',
  durationDays: '{count} days',
  durationHour: '1 hour',
  durationHours: '{count} hours',
  durationMinute: '1 minute',
  durationMinutes: '{count} minutes',
  durationSecond: '1 second',
  durationSeconds: '{count} seconds',
  durationJoin: '{first} {second}',
  apisTitle: 'APIs',
  apisDescription: 'The resource servers your tokens are for, and the permissions each one defines.',
  apisColumnName: 'Name',
  apisColumnIdentifier: 'Identifier',
  apisColumnRbac: 'RBAC',
  apisColumnAccessToken: 'Access token lifetime',
  apisRbacOn: 'On',
  apisRbacOff: 'Off',
  apiBuiltIn: 'Built-in',
  apisLoadMore: 'Load more',
  createApi: 'Create API',
  createApiTitle: 'Create API',
  createApiName: 'Name',
  createApiIdentifier: 'Identifier',
  createApiIdentifierAdvice:
    "Use a different identifier in each environment, such as Dev, Staging and Prod, so a token for one is never accepted by another. It can't be changed later.",
  createApiIdentifierPlaceholder: 'https://api.example.com',
  createApiSubmit: 'Create API',
  createApiNameRequired: 'Enter a name.',
  createApiNameInvalid: 'Use at most 200 characters, with no control characters.',
  createApiIdentifierRequired: 'Enter an identifier.',
  createApiIdentifierInvalid: 'Use an absolute URI of at most 255 characters, such as https://api.example.com, with no fragment.',
  createApiIdentifierReserved: 'Identifiers starting with urn:gatekeep: are reserved.',
  createApiIdentifierTaken: 'Another API in this tenant already uses this identifier.',
  createApiFailed: "Couldn't create the API.",
  createApiCreated: 'API created',
  apiBreadcrumb: 'Breadcrumb',
  apiNotFound: 'This tenant has no such API.',
  apiSettingsTitle: 'Settings',
  apiIdentifier: 'Identifier',
  apiIdentifierLocked: "Can't be changed.",
  apiOfflineAccess: 'Offline access',
  apiOfflineAccessDescription: 'Issue refresh tokens for this API',
  apiRbac: 'Enable RBAC',
  apiRbacDescription: "Check users' roles against this API's permissions.",
  apiTokensTitle: 'Token lifetimes',
  apiTokensDescription: "A token for this API lives the shorter of these and its application's.",
  apiReadOnly: 'Your role can view these settings but not change them.',
  apiPermissionsTitle: 'Permissions',
  apiPermissionsEmpty: 'No permissions yet',
  apiPermissionsBuiltIn: "The Gatekeep Management API's permissions are fixed.",
  apiPermissionsColumnValue: 'Permission',
  apiPermissionsColumnDescription: 'Description',
  apiPermissionAdd: 'Add',
  apiPermissionAddTitle: 'Add permission',
  apiPermissionValue: 'Permission',
  apiPermissionValueHelper: 'resource:action, such as invoices:read',
  apiPermissionDescription: 'Description',
  apiPermissionValueInvalid: 'Use resource:action in lowercase letters, digits, _, . or -, such as invoices:read.',
  apiPermissionDescriptionInvalid: 'Use at most 200 characters, with no control characters.',
  apiPermissionTaken: 'This API already has that permission.',
  apiPermissionLimit: 'This API already has 200 permissions. Remove one first.',
  apiPermissionAdded: 'Permission added',
  apiPermissionRemove: 'Remove',
  apiPermissionRemoveLabel: 'Remove {value}',
  apiPermissionRemoved: 'Permission removed',
  apiPermissionFailed: "Couldn't change the permissions.",
  apiGrantsTitle: 'Machine-to-machine applications',
  apiGrantsDescription: 'A machine-to-machine application gets only the permissions you authorize, in its tokens for this API.',
  apiGrantsEmpty: 'No machine-to-machine applications yet',
  apiGrantsBuiltIn: 'Management API access is granted by a Tenant Owner in a later release.',
  apiGrantsLoadFailed: "Couldn't load the machine-to-machine applications.",
  apiGrantsColumnApplication: 'Application',
  apiGrantsColumnAuthorized: 'Authorized',
  apiGrantsColumnPermissions: 'Permissions',
  apiGrantsActions: 'Actions',
  apiGrantAuthorizedYes: 'Yes',
  apiGrantAuthorizedNo: 'No',
  apiGrantEdit: 'Edit',
  apiGrantEditLabel: 'Edit {name}',
  apiGrantEditTitle: 'Authorize {name}',
  apiGrantPermissionsLegend: 'Permissions',
  apiGrantNoPermissions: 'This API has no permissions yet. Add one first.',
  apiGrantNoneSelected: 'Select at least one permission, or remove the authorization.',
  apiGrantSave: 'Save',
  apiGrantSaved: 'Authorization saved',
  apiGrantRemove: 'Remove authorization',
  apiGrantRemoveLabel: 'Remove authorization for {name}',
  apiGrantRemoved: 'Authorization removed',
  apiGrantFailed: "Couldn't change the authorization.",
  navEmailProvider: 'Email provider',
  emailProviderTitle: 'Email provider',
  emailProviderDescription: 'How this tenant sends verification and password reset emails.',
  emailProviderEmpty: 'No provider set',
  emailProviderAdd: 'Add',
  emailProviderKindLegend: 'Provider',
  emailProviderKindSmtp: 'SMTP',
  emailProviderKindSmtpDescription: 'Any mail server, over STARTTLS or implicit TLS.',
  emailProviderKindSendgrid: 'SendGrid',
  emailProviderKindSendgridDescription: "Twilio SendGrid's API.",
  emailProviderKindPostmark: 'Postmark',
  emailProviderKindPostmarkDescription: "Postmark's API, with a server token.",
  emailProviderKindMailgun: 'Mailgun',
  emailProviderKindMailgunDescription: "Mailgun's API, for one sending domain.",
  emailProviderKindSes: 'Amazon SES',
  emailProviderKindSesDescription: 'Amazon Simple Email Service, with an access key.',
  emailProviderKindCustomHttp: 'Custom HTTP',
  emailProviderKindCustomHttpDescription: 'Your own HTTPS endpoint, with an auth header.',
  emailProviderSettingsTitle: 'Settings',
  emailProviderHost: 'Host',
  emailProviderPort: 'Port',
  emailProviderTls: 'TLS',
  emailProviderTlsStarttls: 'STARTTLS',
  emailProviderTlsImplicit: 'Implicit TLS',
  emailProviderUsername: 'Username',
  emailProviderOptional: 'Optional',
  emailProviderRegion: 'Region',
  emailProviderRegionGlobal: 'Global',
  emailProviderRegionEu: 'EU',
  emailProviderRegionUs: 'US',
  emailProviderSesRegionHelper: 'Such as eu-west-1',
  emailProviderMessageStream: 'Message stream',
  emailProviderDomain: 'Sending domain',
  emailProviderAccessKeyId: 'Access key ID',
  emailProviderEndpoint: 'Endpoint',
  emailProviderEndpointHelper: 'An https URL',
  emailProviderAuthHeaderName: 'Auth header',
  emailProviderAuthHeaderNameHelper: 'Authorization when left empty',
  emailProviderSecretSmtp: 'Password',
  emailProviderSecretApiKey: 'API key',
  emailProviderSecretServerToken: 'Server token',
  emailProviderSecretAccessKey: 'Secret access key',
  emailProviderSecretHeaderValue: 'Auth header value',
  emailProviderSecretSaved: 'Saved – enter a new value to replace it',
  emailProviderSecretNew: "Stored encrypted. It can't be viewed after saving.",
  emailProviderSecretNotUsed: 'SMTP with no username sends with no password.',
  emailProviderSenderTitle: 'Sender',
  emailProviderFromAddress: 'From address',
  emailProviderFromName: 'From name',
  emailProviderFieldRequired: 'Enter a value.',
  emailProviderFieldInvalid: 'Enter a valid value.',
  emailProviderFieldTooLong: 'This is too long.',
  emailProviderHostInvalid: 'Use a DNS name or a public IP address.',
  emailProviderPortInvalid: 'Use a whole number from 1 to 65535.',
  emailProviderEndpointInvalid: "Use an https URL with no user name or fragment, whose host isn't localhost or a private address.",
  emailProviderFromAddressInvalid: 'Enter a valid email address.',
  emailProviderSecretRequired: 'Enter a value: a new provider, or changed settings, need a new one.',
  emailProviderSettingsInvalid: "These settings don't match the provider. Check them and try again.",
  emailProviderSave: 'Save',
  emailProviderSaved: 'Email provider saved',
  emailProviderSaveFailed: "Couldn't save the email provider. Nothing was changed.",
  emailProviderConfirming: "Confirm it's you to save.",
  emailProviderRemove: 'Remove provider',
  emailProviderRemoveTitle: 'Remove email provider?',
  emailProviderRemoveBody: "Verification and password reset emails can't be sent until a provider is added again. The saved secret is deleted.",
  emailProviderRemoveConfirm: 'Remove',
  emailProviderRemoved: 'Email provider removed',
  emailProviderRemoveFailed: "Couldn't remove the email provider.",
  navDatabase: 'Database',
  databaseBadge: 'DB',
  databaseName: 'Username-Password',
  databaseDescription: 'Users sign up and log in with an email address and a password.',
  databaseTabsLabel: 'Database Connection',
  databaseTabSettings: 'Settings',
  databaseTabPasswordPolicy: 'Password policy',
  databaseSignup: 'Allow sign up',
  databaseSignupDescription: 'When off, the Sign up link is hidden and no one can create an account.',
  databaseSave: 'Save',
  databaseSaved: 'Changes saved',
  databaseSaveFailed: "Couldn't save your changes. Nothing was changed.",
  navPasskeys: 'Passkeys',
  passkeysDescription: 'Users can sign in with a passkey: their fingerprint, face or screen lock.',
  passkeysPrompt: 'Offer a passkey after email verification',
  passkeysPromptDescription: 'When on, a user who verifies their email at sign-up is offered to create a passkey. They can choose Not now.',
  passkeysSave: 'Save',
  passkeysSaved: 'Changes saved',
  passkeysSaveFailed: "Couldn't save your changes. Nothing was changed.",
  navMfa: 'Multi-factor auth',
  mfaTitle: 'Multi-factor authentication',
  mfaRequire: 'Require MFA',
  mfaRequireDescription: 'Applies to every application.',
  mfaPolicyNever: 'Never',
  mfaPolicyAlways: 'Always',
  mfaFactors: 'Factors',
  mfaTotp: 'Authenticator app (TOTP)',
  mfaTotpDescription: 'Any RFC 6238 app',
  mfaSecurityKey: 'Security keys (WebAuthn)',
  mfaSecurityKeyDescription: 'Roaming FIDO2 keys',
  mfaSave: 'Save',
  mfaSaved: 'Changes saved',
  mfaSaveFailed: "Couldn't save your changes. Nothing was changed.",
  mfaLowerTitle: 'Stop requiring MFA?',
  mfaLowerBody: '{name} will no longer require a second factor at sign-in. This change is recorded in the Log.',
  mfaLowerConfirm: 'Stop requiring MFA',
  mfaLowerBodyEmailRecovery: 'Email recovery for Passkey-only Users will also be on.',
  mfaEmailRecovery: 'Email recovery for Passkey-only Users',
  mfaEmailRecoveryDescription: 'Users with only a Passkey can recover by email after a 24-hour delay.',
  mfaEmailRecoveryTitle: 'Allow email recovery?',
  mfaEmailRecoveryBody: 'Users of {name} with only a Passkey will be able to recover by email after a 24-hour delay. This change is recorded in the Log.',
  mfaEmailRecoveryConfirm: 'Allow email recovery',
  databaseTabApplications: 'Applications',
  databaseApplicationsLabel: 'Applications using this Connection',
  databaseApplicationsEmpty: 'Not used by any application',
  applicationTabConnections: 'Connections',
  applicationConnectionsTitle: 'Connections enabled for this app',
  applicationConnectionsDescription: 'Users can only sign in to {application} through enabled connections.',
  applicationConnectionKindDatabase: 'Database',
  applicationConnectionEnabled: 'Enabled',
  applicationConnectionDisabled: 'Disabled',
  applicationConnectionsNone: "No Connections enabled. Users can't sign in.",
  applicationConnectionsSaved: 'Changes saved',
  applicationConnectionsSaveFailed: "Couldn't save your changes. Nothing was changed.",
  passwordMinLength: 'Minimum length',
  passwordMinLengthHelper: '{min} to {max} characters.',
  passwordStrength: 'Strength',
  passwordStrengthGood: 'Good',
  passwordStrengthGoodDescription: 'The minimum length, and 3 of: lower case, upper case, number, special character.',
  passwordStrengthExcellent: 'Excellent',
  passwordStrengthExcellentDescription: 'As Good, and no more than 2 identical characters in a row.',
  passwordHistory: 'Password history',
  passwordHistoryDescription: "Users can't reuse their most recent passwords.",
  passwordHistoryCount: 'Passwords remembered',
  passwordHistoryCountHelper: '1 to {max}.',
  passwordDictionary: 'Refuse dictionary words',
  passwordDictionaryDescription: 'Common words and passwords are refused.',
  passwordPersonalData: 'Refuse personal data',
  passwordPersonalDataDescription: "Passwords that contain the user's email address are refused.",
  passwordMinLengthFloor: 'Minimum is {min} characters.',
  passwordMinLengthInvalid: 'Enter a whole number from {min} to {max}.',
  passwordHistoryCountInvalid: 'Enter a whole number from 1 to {max}.',
  passwordFieldInvalid: 'Check this value.',
  passwordPreviewTitle: 'What users see',
  passwordPreviewSample: 'Try a password',
  passwordPreviewSampleHelper: 'Checked here only. Never sent or saved.',
  passwordRuleLength: 'At least {count} characters',
  passwordRuleClasses: '3 of: lower case, upper case, number, special character',
  passwordRuleRepeats: 'No more than 2 identical characters in a row',
  passwordRuleTooLong: 'No more than {max} characters',
  passwordRuleMet: 'Met',
  passwordRuleNotMet: 'Not met',
  passwordPreviewServerChecks: 'Dictionary words, personal data and reused passwords are checked when the user submits.',
  tenantSignupTitle: 'Sign-up',
  tenantSignupDescription: 'What new users see and get when they sign up.',
  tenantTermsUrl: 'Terms URL',
  tenantTermsUrlHelper: 'An https link shown when users sign up. Leave empty for none.',
  tenantTermsUrlInvalid: 'Enter an https URL.',
  tenantDefaultAudience: 'Default audience',
  tenantDefaultAudienceHelper: "The API a user's token is for when an Application asks for none.",
  tenantDefaultAudienceNone: 'None',
  tenantDefaultAudienceInvalid: "Choose one of the Tenant's APIs.",
  tenantEmailVerificationOff: 'Turn off email verification',
  tenantEmailVerificationOffDescription: 'Dev Tenants only. New users can log in without verifying their email address.',
  tenantEmailVerificationOffInvalid: 'Only a Dev Tenant can turn off email verification.',
  tenantFieldTooLong: 'This is too long.',
  tenantSignupSave: 'Save',
  tenantSignupSaved: 'Changes saved',
  tenantSignupSaveFailed: "Couldn't save the sign-up settings. Nothing was changed.",
  usersTitle: 'Users',
  usersDescription: 'Everyone who can sign in to this tenant, across every connection.',
  usersField: 'Search by',
  usersValue: 'Value',
  usersFieldEmail: 'Email',
  usersFieldUser: 'User ID',
  usersFieldConnection: 'Connection',
  usersFieldStatus: 'Status',
  usersEmailHelper: 'The whole address, in any case.',
  usersUserHelper: 'A usr_ ID.',
  usersConnectionHelper: 'Enter database for the Username-Password connection.',
  usersStatusHelper: 'Enter active, unverified or blocked.',
  usersValueRequired: 'Enter a value to search for.',
  usersSearch: 'Search',
  usersInvalid: "That search isn't valid. Check the value and try again.",
  usersColumnUser: 'User',
  usersColumnConnection: 'Connection',
  usersColumnStatus: 'Status',
  usersColumnCreated: 'Created',
  usersConnectionDatabase: 'Username-Password',
  usersStatusActive: 'Active',
  usersStatusUnverified: 'Unverified',
  usersEmpty: 'No users yet',
  usersNoResults: 'No results',
  usersClearFilters: 'Clear filters',
  usersLoadMore: 'Load more',
  userBreadcrumb: 'Breadcrumb',
  userVerified: '✓ verified',
  userUnverified: 'Unverified',
  userStats: 'Activity',
  userLastLogin: 'Last login',
  userSignedUp: 'Signed up',
  userTabsLabel: 'User',
  userTabDetails: 'Details',
  userTabSessions: 'Sessions & devices',
  userProfile: 'Profile',
  userEmail: 'Email',
  userEmailVerified: 'Email verified',
  userYes: 'Yes',
  userNo: 'No',
  userStatus: 'Status',
  userConnection: 'Connection',
  userId: 'User ID',
  userIdWhat: 'user ID',
  userSessionsCaption: 'Live sessions',
  userSessionSignedIn: 'Signed in',
  userSessionStarted: 'Started',
  userSessionMethod: 'Method',
  userSessionConnection: 'Connection',
  userSessionExpires: 'Expires',
  userSessionMethodPassword: 'Password',
  userSessionsEmpty: 'No active sessions',
  userSessionsMore: 'Showing the 50 most recent sessions.',
  userBackToUsers: 'Back to Users',
  createUser: 'Create user',
  createUserTitle: 'Create user',
  createUserEmail: 'Email',
  createUserEmailHelper: 'The user sets their own password from the verification email you send next.',
  createUserSubmit: 'Create user',
  createUserEmailRequired: 'Enter an email address.',
  createUserEmailTooLong: 'Use at most 254 characters.',
  createUserEmailInvalid: 'Enter an email address, such as name@example.com, with no spaces.',
  createUserEmailTaken: 'A user with this email already exists in this tenant.',
  createUserFailed: "Couldn't create the user.",
  createUserCreated: 'User created',
  userSendVerification: 'Send verification email',
  userVerificationSent: 'Verification email sent',
  userAlreadyVerified: 'This user is already verified.',
  userHasPassword: 'This user already has a password.',
  userSendVerificationFailed: "Couldn't send the verification email.",
  userActions: 'Actions',
  userBlock: 'Block user',
  userUnblock: 'Unblock user',
  userBlockTitle: 'Block {email}?',
  userBlockBody: 'The user will be signed out of all sessions and unable to log in until unblocked.',
  userBlockConfirm: 'Block',
  userBlocked: 'User blocked',
  userUnblocked: 'User unblocked',
  userAlreadyBlocked: 'This user is already blocked.',
  userNotBlocked: "This user isn't blocked.",
  userBlockFailed: "Couldn't block the user.",
  userUnblockFailed: "Couldn't unblock the user.",
  userSessionActions: 'Actions',
  userSessionRevoke: 'Revoke',
  userSessionRevokeTitle: 'Revoke this session?',
  userSessionRevokeBody: 'The user is signed out of this session and its refresh tokens stop working.',
  userSessionRevokeConfirm: 'Revoke',
  userSessionRevoked: 'Session revoked',
  userSessionRevokeFailed: "Couldn't revoke the session.",
  userSessionsRevokeAll: 'Revoke all sessions',
  userSessionsRevokeAllTitle: 'Revoke all sessions?',
  userSessionsRevokeAllBody: 'The user is signed out everywhere and every refresh token stops working.',
  userSessionsRevokeAllConfirm: 'Revoke all',
  userSessionsRevokedAll: 'All sessions revoked',
  userSessionsRevokeAllFailed: "Couldn't revoke the sessions.",
  userDelete: 'Delete user',
  userDeleteTitle: 'Delete {email}?',
  userDeleteBody: 'This permanently removes the user, their sessions and sign-in data. The Log keeps its record. This cannot be undone.',
  userDeleteConfirmLabel: 'Type {email} to confirm',
  userDeleteConfirm: 'Delete user',
  userDeleted: 'User deleted',
  userDeleteFailed: "Couldn't delete the user.",
  userExport: 'Export data',
  userExported: 'Export downloaded',
  userExportFailed: "Couldn't export the user's data.",
  userErase: 'Erase data',
  userEraseTitle: "Erase {email}'s data?",
  userEraseBody: 'This permanently removes the user, their sessions and sign-in data, and the personal detail (email, IP address, User-Agent) of their events in the Log. The Log keeps its record of the events themselves. This cannot be undone.',
  userEraseConfirmLabel: 'Type {email} to confirm',
  userEraseConfirm: 'Erase data',
  userErased: 'User erased',
  userEraseFailed: "Couldn't erase the user's data.",
  rolesTitle: 'Roles',
  rolesDescription: 'Bundles of API permissions you assign to users.',
  rolesColumnRole: 'Role',
  rolesColumnDescription: 'Description',
  rolesColumnPermissions: 'Permissions',
  rolesEmpty: 'No roles yet',
  rolesLoadMore: 'Load more',
  createRole: 'Create role',
  createRoleTitle: 'Create role',
  createRoleName: 'Name',
  createRoleDescription: 'Description',
  createRoleSubmit: 'Create role',
  createRoleNameRequired: 'Enter a name.',
  createRoleNameInvalid: 'Use at most 100 characters, with no control characters.',
  createRoleDescriptionInvalid: 'Use at most 200 characters, with no control characters.',
  createRoleNameTaken: 'A role with this name already exists.',
  createRoleFailed: "Couldn't create the role.",
  createRoleCreated: 'Role created',
  roleBreadcrumb: 'Breadcrumb',
  roleBackToRoles: 'Back to roles',
  roleDetailsTitle: 'Details',
  roleName: 'Name',
  roleDescription: 'Description',
  roleSave: 'Save changes',
  roleUpdated: 'Role updated',
  roleSaveFailed: "Couldn't save the role.",
  rolePermissionsTitle: 'Permissions',
  rolePermissionsEmpty: 'No permissions yet',
  rolePermissionsColumnApi: 'API',
  rolePermissionsColumnValue: 'Permission',
  rolePermissionsColumnDescription: 'Description',
  rolePermissionAdd: 'Add permission',
  rolePermissionAddTitle: 'Add permission',
  rolePermissionApi: 'API',
  rolePermissionValue: 'Permission',
  rolePermissionChooseApi: 'Choose an API',
  rolePermissionChooseValue: 'Choose a permission',
  rolePermissionApiRequired: 'Choose an API.',
  rolePermissionValueRequired: 'Choose a permission.',
  rolePermissionNoApis: 'No API has permissions yet.',
  rolePermissionGoToApis: 'Go to APIs',
  rolePermissionAllHeld: 'This role already has every permission your APIs define.',
  rolePermissionApisFailed: "Couldn't load the APIs.",
  rolePermissionTaken: 'This role already has that permission.',
  rolePermissionUnknown: 'That permission no longer exists. Choose another.',
  rolePermissionBuiltIn: "The Gatekeep Management API's permissions can't be added to a role.",
  rolePermissionLimit: 'This role already has 100 permissions. Remove one first.',
  rolePermissionAdded: 'Permission added',
  rolePermissionRemove: 'Remove',
  rolePermissionRemoveLabel: 'Remove {value} of {api}',
  rolePermissionRemoved: 'Permission removed',
  rolePermissionFailed: "Couldn't change the permissions.",
  roleActions: 'Actions',
  roleDelete: 'Delete role',
  roleDeleteTitle: 'Delete {name}?',
  roleDeleteBody: 'Users with this role lose its permissions. This cannot be undone.',
  roleDeleteConfirm: 'Delete role',
  roleDeleted: 'Role deleted',
  roleDeleteFailed: "Couldn't delete the role.",
  userTabRoles: 'Roles & permissions',
  userRolesTitle: 'Roles',
  userRolesColumnRole: 'Role',
  userRolesColumnActions: 'Actions',
  userRolesEmpty: 'No roles assigned',
  userRolesLoadFailed: "Couldn't load the user's roles.",
  userRoleAssign: 'Assign',
  userRoleAssignTitle: 'Assign role',
  userRoleAssignRole: 'Role',
  userRoleAssignChoose: 'Choose a role',
  userRoleAssignRequired: 'Choose a role.',
  userRoleAssignNone: 'No roles to assign.',
  userRoleAssignGoToRoles: 'Go to Roles',
  userRoleAssignRolesFailed: "Couldn't load the roles.",
  userRoleAssignTaken: 'This user already has that role.',
  userRoleAssignUnknown: 'That role no longer exists. Choose another.',
  userRoleAssignLimit: 'This user already has 50 roles. Remove one first.',
  userRoleAssigned: 'Role assigned',
  userRoleAssignFailed: "Couldn't assign the role.",
  userRoleRemove: 'Remove',
  userRoleRemoveLabel: 'Remove {role}',
  userRoleRemoveTitle: 'Remove {role}?',
  userRoleRemoveBody: "{email} loses this role's permissions from their next token.",
  userRoleRemoveConfirm: 'Remove role',
  userRoleRemoved: 'Role removed',
  userRoleRemoveFailed: "Couldn't remove the role.",
  userPermissionsTitle: 'Effective permissions',
  userPermissionsColumnPermission: 'Permission',
  userPermissionsColumnApi: 'API',
  userPermissionsEmpty: 'No permissions',
  userPermissionsRbacOff: 'RBAC is off for this API',
  navRbac: 'RBAC',
  rbacTitle: 'Role-based access control',
  rbacDescription: "Which roles hold each of an API's permissions.",
  rbacApi: 'API',
  rbacNoApis: 'No API has permissions yet.',
  rbacGoToApis: 'Go to APIs',
  rbacApisFailed: "Couldn't load the APIs.",
  rbacMatrixCaption: 'Permissions by role',
  rbacColumnPermission: 'Permission',
  rbacHeld: '✓',
  rbacNotHeld: '—',
  rbacNoRoles: 'No role holds these permissions yet.',
  rbacStatusOn: 'RBAC is on for this API.',
  rbacStatusOff: 'RBAC is off for this API: its tokens carry no permissions.',
  rbacApiSettings: 'API settings',
  userTabHistory: 'History',
  userHistoryCaption: "The user's events",
  userHistoryEmpty: 'No events yet',
});

/**
 * Fills a catalogue template's {name} placeholders. A placeholder with no value stays as
 * written, so a translation's mistake shows rather than vanishing.
 */
export function formatMessage(template: string, values: Readonly<Record<string, string | number>>): string {
  return template.replace(/\{(\w+)\}/g, (match, name: string) => (Object.hasOwn(values, name) ? String(values[name]) : match));
}

const MessagesContext = createContext<Readonly<Messages>>(defaultMessages);

export interface MessagesProviderProps {
  messages: Partial<Messages>;
  children?: ReactNode;
}

/**
 * Overrides some or all of the built-in strings for the controls inside it. A key left out
 * or set to undefined keeps the outer value. Keep `messages` stable (a module constant or a
 * memoised object): a new object each render re-renders every control inside.
 */
export function MessagesProvider({ messages, children }: MessagesProviderProps) {
  const outer = useContext(MessagesContext);
  const value = useMemo(() => {
    const merged: Messages = { ...outer };
    for (const key of Object.keys(messages) as (keyof Messages)[]) {
      const text = messages[key];
      if (text !== undefined) merged[key] = text;
    }
    return merged;
  }, [outer, messages]);
  return <MessagesContext.Provider value={value}>{children}</MessagesContext.Provider>;
}

/** The strings in force where a control renders. */
export function useMessages(): Readonly<Messages> {
  return useContext(MessagesContext);
}
