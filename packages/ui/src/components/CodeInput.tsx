import type { ReactNode } from 'react';
import { useMessages } from '../messages';
import { cx } from '../util';
import styles from './CodeInput.module.css';
import { Field } from './Field';
import { Input, type InputProps } from './Input';

export interface CodeInputProps
  extends Omit<InputProps, 'type' | 'code' | 'inputMode' | 'autoComplete' | 'value' | 'defaultValue' | 'onChange' | 'maxLength'> {
  /** The visible label: "Verification code" by default. */
  label?: ReactNode;
  /** The code as the caller holds it, with no whitespace. */
  value: string;
  /** Each change, typed or pasted, with every space (and any other whitespace) taken out. */
  onValueChange: (value: string) => void;
  /** Text under the field. An error replaces it. */
  helper?: ReactNode;
  /** The error to show under the field, such as "That code is incorrect. 2 attempts left.". */
  error?: ReactNode;
}

/** `value` with all its whitespace removed, as `code-input` strips spaces from what is typed or pasted. */
export function stripCodeWhitespace(value: string): string {
  return value.replace(/\s+/gu, '');
}

/**
 * `code-input` (Story 6.5a, EXPERIENCE.md, DESIGN.md): a one-time code in a Field, labelled "Verification code", in Geist
 * Mono with wide letter spacing. `inputmode="numeric"` and `autocomplete="one-time-code"`, so phones offer the digit pad and
 * the code from a message. Paste is accepted, and spaces are stripped from whatever is typed or pasted. It never submits by
 * itself: each try spends a limited attempt, so only its form's button or Enter submits.
 */
export function CodeInput({ label, value, onValueChange, helper, error, id, surface, className, ...rest }: CodeInputProps) {
  const messages = useMessages();
  return (
    <Field label={label ?? messages.verificationCodeLabel} helper={helper} error={error} id={id} surface={surface} className={styles.field}>
      <Input
        name="one-time-code"
        spellCheck={false}
        autoCapitalize="off"
        autoCorrect="off"
        {...rest}
        type="text"
        inputMode="numeric"
        autoComplete="one-time-code"
        value={value}
        onChange={(event) => onValueChange(stripCodeWhitespace(event.currentTarget.value))}
        className={cx(styles.input, className)}
      />
    </Field>
  );
}
