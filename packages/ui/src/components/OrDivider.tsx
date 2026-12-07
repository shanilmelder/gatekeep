import { cx } from '../util';
import styles from './OrDivider.module.css';

export interface OrDividerProps {
  /** The divider's word, such as "OR", from the catalogue. */
  label: string;
  className?: string;
  'data-testid'?: string;
}

/**
 * A rule with a word at its centre between two ways in on a Hosted card (Story 6.3: Login's email form and "Sign in with a
 * passkey"). The rules are decorative; the word is read as a separator between the two.
 */
export function OrDivider({ label, className, 'data-testid': testId }: OrDividerProps) {
  return (
    <div role="separator" aria-label={label} className={cx(styles.divider, className)} data-testid={testId}>
      <span className={styles.label} aria-hidden="true">
        {label}
      </span>
    </div>
  );
}
