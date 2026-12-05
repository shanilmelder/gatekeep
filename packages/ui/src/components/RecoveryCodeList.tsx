import { cx } from '../util';
import styles from './RecoveryCodeList.module.css';

export interface RecoveryCodeListProps {
  /** The codes, in the order they are read. */
  codes: readonly string[];
  /** The list's accessible name, such as "Recovery codes". */
  label: string;
  className?: string;
  'data-testid'?: string;
}

/**
 * Story 6.2: a User's Recovery Codes as a real ordered list in two columns of mono text, in the dashed well of
 * `recovery-code-block` (DESIGN.md). It shows only what it is given and keeps nothing.
 */
export function RecoveryCodeList({ codes, label, className, 'data-testid': testId }: RecoveryCodeListProps) {
  return (
    <ol className={cx(styles.list, className)} aria-label={label} data-testid={testId}>
      {codes.map((code) => (
        <li key={code} className={styles.code} translate="no">
          {code}
        </li>
      ))}
    </ol>
  );
}
