export function BrandLogo({ size = 28 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      aria-hidden="true"
      className="shrink-0"
    >
      <path
        d="M32 7L53 15.5V31C53 44 43.8 53.5 32 57.5C20.2 53.5 11 44 11 31V15.5L32 7Z"
        fill="var(--bs-bg-panel)"
        stroke="var(--bs-accent)"
        strokeWidth="3.2"
      />
      <path
        d="M19 33H26L29.8 25L34.4 40L38 31H45"
        stroke="var(--bs-secondary)"
        strokeWidth="3"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <circle cx="32" cy="16.5" r="2.6" fill="var(--bs-accent)" />
    </svg>
  );
}
