import { cx } from '../util';
import styles from './TickList.module.css';

export interface TickListProps {
  /** Each item's text, in order. */
  items: readonly string[];
  className?: string;
  'data-testid'?: string;
}

/**
 * A short list of benefits, each after a tick (Story 6.1, the Passkey offer). The tick is hidden from assistive
 * technology: the list and its items carry the meaning.
 */
export function TickList({ items, className, 'data-testid': testId }: TickListProps) {
  return (
    <ul className={cx(styles.list, className)} data-testid={testId}>
      {items.map((item) => (
        <li key={item} className={styles.item}>
          <span className={styles.tick} aria-hidden="true">
            ✓
          </span>
          <span>{item}</span>
        </li>
      ))}
    </ul>
  );
}
