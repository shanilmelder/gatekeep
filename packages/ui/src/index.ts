// The components both surfaces share. @gatekeep/ui/hosted exports exactly these, and
// @gatekeep/ui/admin exports these same modules plus the Admin-only data display: one
// component serves both surfaces, and data-gk-surface picks the sizing (AD-22). Nothing here
// depends on anything but React.

// Form and action controls (Story 1.14).
export { Button, ButtonLink, type ButtonLinkProps, type ButtonProps, type ButtonVariant } from './components/Button';
export { Checkbox, Radio, RadioGroup, type CheckboxProps, type RadioGroupProps, type RadioProps } from './components/Choice';
export { Field, useFieldControl, type FieldProps, type Validate } from './components/Field';
export { Input, Select, Textarea, type InputProps, type SelectProps, type TextareaProps } from './components/Input';
export { PasswordField, type PasswordFieldProps } from './components/PasswordField';
export { Segmented, type SegmentedOption, type SegmentedProps } from './components/Segmented';
export { Toggle, type ToggleProps } from './components/Toggle';

// The data display Hosted Login needs too (Story 1.15): badges, Copy and the code block.
export {
  CodeBadge,
  DraftBadge,
  EnvironmentBadge,
  ProtocolBadge,
  StatusBadge,
  type BadgeStatus,
  type CodeBadgeProps,
  type DraftBadgeProps,
  type Environment,
  type EnvironmentBadgeProps,
  type ProtocolBadgeProps,
  type StatusBadgeProps,
} from './components/Badge';
export { CodeBlock, type CodeBlockProps } from './components/CodeBlock';
export { COPIED_MS, CopyButton, type CopyButtonProps } from './components/CopyButton';

// The feedback the Account Portal uses too (Story 1.16): toast and banner.
export { Banner, type BannerAction, type BannerProps, type BannerTone } from './components/Banner';
export { TOAST_MS, ToastProvider, useToast, type Toast, type ToastProviderProps } from './components/Toast';

// The Hosted building blocks (Story 1.18): the page frame, the card, its status icon, the
// social row, an error's code and trace ID, and the alert dialog. They're shared, so the
// Admin pre-session pages and the theme preview render the very same cards.
export { AlertDialog, type AlertDialogProps } from './components/AlertDialog';
export { ErrorReference, type ErrorReferenceProps } from './components/ErrorReference';
export { HostedCard, type HostedCardProps, type HostedTenant } from './components/HostedCard';
export { HostedPage, type HostedPageProps, type HostedScheme } from './components/HostedPage';
export { SOCIAL_MAX, SocialButtons, type SocialButtonsProps, type SocialProvider } from './components/SocialButtons';
export { StatusIcon, type StatusIconProps, type StatusIconStatus } from './components/StatusIcon';
// Story 6.1: the Passkey offer's ticks.
export { TickList, type TickListProps } from './components/TickList';
// Story 6.2: a User's Recovery Codes.
export { RecoveryCodeList, type RecoveryCodeListProps } from './components/RecoveryCodeList';
// Story 6.3: Login's divider before "Sign in with a passkey".
export { OrDivider, type OrDividerProps } from './components/OrDivider';
// Story 6.5a: the enrolment email check's code field, and the Factor choice's rows.
export { CodeInput, type CodeInputProps } from './components/CodeInput';
export { MethodRow, type MethodRowProps } from './components/MethodRow';
// Story 6.5b: an authenticator app's setup QR, drawn from the server's path, dark on white in every theme, and its setup key.
export { QrCode, type QrCodeProps } from './qr/qr-code';
export { SETUP_KEY_GROUP, SetupKey, type SetupKeyProps } from './components/SetupKey';
// Story 6.6: "Use your security key"'s key icon.
export { SecurityKeyIcon, type SecurityKeyIconProps } from './components/SecurityKeyIcon';

// Sign-up (Story 4.7): the inline link-styled action, the password strength meter, "Resend email" with its countdown,
// and the password rules a browser can check, which the Admin Dashboard's policy preview lists too.
export { LinkButton, type LinkButtonProps } from './components/LinkButton';
export { RESEND_COOLDOWN_SECONDS, ResendAction, type ResendActionProps } from './components/ResendAction';
export { STRENGTH_ANNOUNCE_MS, StrengthMeter, type StrengthMeterProps } from './components/StrengthMeter';
// Story 4.8: Signup's terms checkbox and link.
export { TermsAgreement, type TermsAgreementProps } from './components/TermsAgreement';
// Story 4.9: the Password step's identifier chip.
export { IdentifierChip, type IdentifierChipProps } from './components/IdentifierChip';
export {
  PASSWORD_MAX_LENGTH,
  STRENGTH_SEGMENTS,
  characterClasses,
  filledSegments,
  hasLongRun,
  passwordRules,
  type PasswordRule,
  type PasswordStrengthLevel,
} from './passwordRules';

export {
  MessagesProvider,
  defaultMessages,
  formatMessage,
  useMessages,
  type Messages,
  type MessagesProviderProps,
} from './messages';
export type { Surface } from './util';
