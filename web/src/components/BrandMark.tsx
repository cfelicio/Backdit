import { useId } from 'react';

interface BrandMarkProps {
  className?: string;
  size?: number;
}

/**
 * Geometric Backdit Shard-Shield mark (4x4 partitioned shield with 14 steel-blue tiles
 * and 2 intentional dark cutouts at (row 2, col 2) and (row 3, col 3)).
 */
export function BrandMark({ className = 'w-7 h-7', size }: BrandMarkProps) {
  const clipId = `backdit-shield-${useId().replace(/:/g, '')}`;

  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 64 64"
      width={size}
      height={size}
      fill="none"
      role="img"
      aria-label="Backdit"
      className={size ? 'shrink-0' : className}
    >
      <defs>
        <clipPath id={clipId}>
          <path d="M32 4 L56 12 V30 C56 46 46 56 32 60 C18 56 8 46 8 30 V12 Z" />
        </clipPath>
      </defs>
      <g clipPath={`url(#${clipId})`}>
        <rect x="8" y="4" width="48" height="56" fill="#111317" />

        <rect x="8" y="4" width="10.5" height="12.5" fill="#4F8FF7" />
        <rect x="20.5" y="4" width="10.5" height="12.5" fill="#67A1F9" />
        <rect x="33" y="4" width="10.5" height="12.5" fill="#4F8FF7" />
        <rect x="45.5" y="4" width="10.5" height="12.5" fill="#3D75D6" />

        <rect x="8" y="18.5" width="10.5" height="12.5" fill="#67A1F9" />
        <rect x="33" y="18.5" width="10.5" height="12.5" fill="#67A1F9" />
        <rect x="45.5" y="18.5" width="10.5" height="12.5" fill="#4F8FF7" />

        <rect x="8" y="33" width="10.5" height="12.5" fill="#3D75D6" />
        <rect x="20.5" y="33" width="10.5" height="12.5" fill="#4F8FF7" />
        <rect x="45.5" y="33" width="10.5" height="12.5" fill="#67A1F9" />

        <rect x="8" y="47.5" width="10.5" height="12.5" fill="#4F8FF7" />
        <rect x="20.5" y="47.5" width="10.5" height="12.5" fill="#3D75D6" />
        <rect x="33" y="47.5" width="10.5" height="12.5" fill="#4F8FF7" />
        <rect x="45.5" y="47.5" width="10.5" height="12.5" fill="#3D75D6" />
      </g>
    </svg>
  );
}
