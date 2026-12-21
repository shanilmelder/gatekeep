// @gatekeep/hosted-screens: the Hosted Login screens, one props-only component each (Story
// 1.18). A screen shows only what its props and the @gatekeep/ui message catalogue give it:
// no fetch, router, storage or global state, and every callback and href comes in as a prop.
// Serving the steps is Story 4.1's. Pages wrap a screen in HostedPage; screens leave it out,
// so the theme preview (Story 15.2) can place them in a frame of its own. Its runtime
// dependencies are React and @gatekeep/ui's hosted entry only, which
// packages/ui/scripts/check-dependencies.mjs enforces.

export { GenericErrorScreen, type GenericErrorScreenProps } from './GenericErrorScreen';
export { LoginScreen, type LoginScreenProps } from './LoginScreen';
// Story 4.7: sign-up and email verification.
export { EmailVerifiedScreen, type EmailVerifiedScreenProps } from './EmailVerifiedScreen';
export { LinkExpiredScreen, type LinkExpiredScreenProps } from './LinkExpiredScreen';
export { LinkSentScreen, type LinkSentScreenProps } from './LinkSentScreen';
export { SignupScreen, type SignupScreenProps } from './SignupScreen';
export { VerifyEmailScreen, type VerifyEmailScreenProps } from './VerifyEmailScreen';
// Story 4.9: password sign-in.
export { PasswordScreen, type PasswordScreenProps } from './PasswordScreen';
// Story 4.11: password reset.
export { ForgotPasswordScreen, type ForgotPasswordScreenProps } from './ForgotPasswordScreen';
export { PasswordChangedScreen, type PasswordChangedScreenProps } from './PasswordChangedScreen';
export { ResetPasswordScreen, type ResetPasswordScreenProps } from './ResetPasswordScreen';
// Story 4.13: logout.
export { LoggedOutScreen, type LoggedOutScreenProps } from './LoggedOutScreen';
export { LogoutScreen, type LogoutScreenProps } from './LogoutScreen';
export { StillSignedInScreen, type StillSignedInScreenProps } from './StillSignedInScreen';
// Story 5.4: an Admin blocked the User.
export { BlockedAccountScreen, type BlockedAccountScreenProps } from './BlockedAccountScreen';
// Story 6.1: the Passkey offer after a verified email.
export { PasskeyOfferScreen, type PasskeyOfferScreenProps } from './PasskeyOfferScreen';
// Story 6.2: the Recovery Codes a first Passkey issued.
export { RecoveryCodesScreen, type RecoveryCodesScreenProps } from './RecoveryCodesScreen';
// Story 6.5a: the enrolment email check and the Factor choice under an Always MFA policy.
export { EnrolmentChoiceScreen, type EnrolmentChoiceScreenProps, type EnrolmentMethod } from './EnrolmentChoiceScreen';
export { EnrolmentCodeScreen, type EnrolmentCodeScreenProps } from './EnrolmentCodeScreen';
// Story 6.5b: "Scan with your app", an authenticator app's enrolment.
export { EnrolmentTotpScreen, type EnrolmentTotpScreenProps, type TotpSetupView } from './EnrolmentTotpScreen';
// Story 6.6: "Use your security key", a security key's enrolment.
export { EnrolmentSecurityKeyScreen, type EnrolmentSecurityKeyScreenProps } from './EnrolmentSecurityKeyScreen';
// Story 6.7a: "Enter your code", the authenticator app challenge after the password.
export { MfaTotpScreen, type MfaTotpScreenProps } from './MfaTotpScreen';
// Story 6.7b: the security key and Passkey challenges, and "Choose another method".
export { MfaSecurityKeyScreen, type MfaSecurityKeyScreenProps } from './MfaSecurityKeyScreen';
export { MfaPasskeyScreen, type MfaPasskeyScreenProps } from './MfaPasskeyScreen';
export { MfaChoiceScreen, type MfaChoiceScreenProps, type MfaMethod } from './MfaChoiceScreen';
// Story 6.8a: "Use a recovery code" at the MFA challenge.
export { MfaRecoveryCodeScreen, type MfaRecoveryCodeScreenProps } from './MfaRecoveryCodeScreen';
// Story 6.8b: "Use a recovery code" at Login, for a Passkey-only account.
export { RecoveryLoginScreen, type RecoveryLoginScreenProps } from './RecoveryLoginScreen';
// Story 6.9b: email recovery for a Passkey-only account: the offer, cancel and enrol link pages and their answers.
export { EmailRecoveryOfferScreen, type EmailRecoveryOfferScreenProps } from './EmailRecoveryOfferScreen';
export { EmailRecoveryWaitingScreen, type EmailRecoveryWaitingScreenProps } from './EmailRecoveryWaitingScreen';
export { EmailRecoveryCancelScreen, type EmailRecoveryCancelScreenProps } from './EmailRecoveryCancelScreen';
export { EmailRecoveryCancelledScreen, type EmailRecoveryCancelledScreenProps } from './EmailRecoveryCancelledScreen';
export { EmailRecoveryEnrolScreen, type EmailRecoveryEnrolScreenProps } from './EmailRecoveryEnrolScreen';
export { EmailRecoveryDoneScreen, type EmailRecoveryDoneScreenProps } from './EmailRecoveryDoneScreen';
