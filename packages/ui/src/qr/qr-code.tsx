import { cx } from '../util';
import styles from './qr-code.module.css';

/** The QR's light background and dark modules: fixed in every theme and colour scheme, so scanners read it (DESIGN.md). */
const LIGHT = '#fff';
const DARK = '#000';

export interface QrCodeProps {
  /** The side of the QR's square `viewBox`, in modules, the quiet zone included, as the server rendered it. */
  size: number;
  /** One SVG path `d` of every dark module, as the server rendered it. */
  path: string;
  /** The QR's text alternative, such as "QR code for your authenticator app. Can't scan it? Use the setup key below." */
  label: string;
  className?: string;
  'data-testid'?: string;
}

/**
 * `qr-code` (Story 6.5b, DESIGN.md, review R-8): a QR the server encoded, drawn as given: one SVG path of dark modules on
 * `#fff`, in every theme and colour scheme, so scanners work. There's no encoder here; Hosted Login's bundle takes none. It is
 * `role="img"` with its text alternative, and scales crisply with its container. It's the one file raw colours may appear in.
 */
export function QrCode({ size, path, label, className, 'data-testid': testId }: QrCodeProps) {
  return (
    <svg
      role="img"
      aria-label={label}
      viewBox={`0 0 ${size} ${size}`}
      shapeRendering="crispEdges"
      className={cx(styles.qr, className)}
      data-testid={testId}
    >
      <rect width={size} height={size} fill={LIGHT} />
      <path d={path} fill={DARK} />
    </svg>
  );
}
