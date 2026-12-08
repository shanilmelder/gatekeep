import { cx } from '../util';
import styles from './SecurityKeyIcon.module.css';

export interface SecurityKeyIconProps {
  className?: string;
  'data-testid'?: string;
}

/**
 * "Use your security key"'s key icon (Story 6.6, EXPERIENCE.md): a key in the status icon's circle, drawn in the current
 * colour so it follows the theme. It's decorative and hidden from assistive technology, because the card's heading carries
 * the meaning.
 */
export function SecurityKeyIcon({ className, 'data-testid': testId }: SecurityKeyIconProps) {
  return (
    <span className={cx(styles.icon, className)} aria-hidden="true" data-testid={testId}>
      <svg className={styles.glyph} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" focusable="false">
        <circle cx="7.5" cy="15.5" r="4.5" />
        <path d="M10.7 12.3 20 3" />
        <path d="m16 7 3 3" />
        <path d="m18.5 4.5 2 2" />
      </svg>
    </span>
  );
}
