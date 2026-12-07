import { useId, type ButtonHTMLAttributes, type MouseEvent, type Ref } from 'react';
import { cx } from '../util';
import styles from './MethodRow.module.css';

export interface MethodRowProps extends Omit<ButtonHTMLAttributes<HTMLButtonElement>, 'type' | 'title' | 'children'> {
  /** The method's name, such as "Passkey": the row's accessible name. */
  title: string;
  /** A line under it, such as "Recommended · phishing-resistant": the row's description. */
  subtitle?: string;
  /** A request for this row, or another, is under way: the row is drawn as busy and ignores clicks, keeping focus. */
  pending?: boolean;
  ref?: Ref<HTMLButtonElement>;
}

/**
 * `method-row` (Story 6.5a, EXPERIENCE.md, DESIGN.md): one sign-in method to choose. The whole row is one `type="button"`,
 * with the title, the subtitle under it in tx2, and a chevron at the end, hidden from assistive technology. The title names
 * the button and the subtitle describes it. While pending it is `aria-disabled`, so focus stays on it.
 */
export function MethodRow({ title, subtitle, pending = false, className, onClick, ref, ...rest }: MethodRowProps) {
  const id = useId();
  const titleId = `${id}-title`;
  const subtitleId = `${id}-subtitle`;
  const inert = pending || rest['aria-disabled'] === true || rest['aria-disabled'] === 'true';

  function handleClick(event: MouseEvent<HTMLButtonElement>) {
    if (inert) {
      event.preventDefault();
      return;
    }
    onClick?.(event);
  }

  return (
    <button
      aria-labelledby={titleId}
      aria-describedby={subtitle ? subtitleId : undefined}
      {...rest}
      ref={ref}
      type="button"
      className={cx(styles.row, className)}
      aria-disabled={inert || undefined}
      aria-busy={pending || undefined}
      onClick={handleClick}
    >
      <span className={styles.text}>
        <span id={titleId} className={styles.title}>
          {title}
        </span>
        {subtitle ? (
          <span id={subtitleId} className={styles.subtitle}>
            {subtitle}
          </span>
        ) : undefined}
      </span>
      <span className={styles.chevron} aria-hidden="true">
        ›
      </span>
    </button>
  );
}
