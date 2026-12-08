import { useId } from 'react';
import { cx } from '../util';
import { CopyButton } from './CopyButton';
import styles from './SetupKey.module.css';

/** The size of each group a setup key is shown in, for reading it out or typing it. */
export const SETUP_KEY_GROUP = 4;

export interface SetupKeyProps {
  /** The setup key, unspaced, as Copy copies it. */
  value: string;
  /** The visible label, such as "Setup key". It also names the key. */
  label: string;
  /** What Copy copies, as its name says: "Copy setup key". */
  what: string;
  /** The `otpauth` URI an authenticator app on this device opens, and the link's text; on narrow viewports only. */
  openHref?: string;
  openLabel?: string;
  className?: string;
  'data-testid'?: string;
}

/**
 * Story 6.5b: an authenticator app's setup key, under its visible label, in mono groups of 4 that wrap, with Copy, which
 * copies it unspaced. On a narrow viewport, such as a phone, the scanner may be the device itself, so "Open in authenticator
 * app" links to the `otpauth` URI. It shows only what it is given and keeps nothing.
 */
export function SetupKey({ value, label, what, openHref, openLabel, className, 'data-testid': testId }: SetupKeyProps) {
  const labelId = useId();
  const groups = value.match(new RegExp(`.{1,${SETUP_KEY_GROUP}}`, 'g')) ?? [];
  return (
    <div className={cx(styles.setupKey, className)} role="group" aria-labelledby={labelId} data-testid={testId}>
      <span id={labelId} className={styles.label}>
        {label}
      </span>
      <div className={styles.row}>
        <code className={styles.key} translate="no" data-testid={testId ? `${testId}-value` : undefined}>
          {groups.join(' ')}
        </code>
        <CopyButton variant="secondary" value={value} what={what} className={styles.copy} data-testid={testId ? `${testId}-copy` : undefined} />
      </div>
      {openHref && openLabel ? (
        <a className={styles.open} href={openHref} data-testid={testId ? `${testId}-open` : undefined}>
          {openLabel}
        </a>
      ) : undefined}
    </div>
  );
}
