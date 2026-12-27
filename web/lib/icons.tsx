import type { Category } from "./api";

const PATHS = {
  overview: "M12 2.500l8 4.600v9.800l-8 4.600-8-4.600V7.100zM4 7.100l8 4.600 8-4.600M12 11.700v9.800",
  repositories: "M5 4h11a3 3 0 0 1 3 3v13H8a3 3 0 0 1-3-3zM5 17a3 3 0 0 1 3-3h11M9 8h6",
  findings: "M12 3l9.500 17h-19zM12 10v4M12 17v.1",
  settings: "M4 7h9M17 7h3M4 17h3M11 17h9M15 4.500v5M9 14.500v5",
  vulnerability: "M8 7l-5 5 5 5M16 7l5 5-5 5M13.500 5l-3 14",
  secret: "M14.500 9.500a4.500 4.500 0 1 0-4.200 4.500L12 15.700h2.300V18h2.200v2.500H20V17l-5.600-5.600a4.500 4.500 0 0 0 .1-1.900zM8.500 8v.1",
  malware: "M8 9a4 4 0 0 1 8 0v6a4 4 0 0 1-8 0zM8 12H3M21 12h-5M8 8L4.500 5M16 8l3.500-3M8 16l-3.500 3M16 16l3.500 3M12 9v9",
  dependency: "M12 3l4 2.300v4.600L12 12.200 8 9.900V5.300zM7 12l4 2.300v4.600L7 21.200l-4-2.300v-4.600zM17 12l4 2.300v4.600l-4 2.300-4-2.300v-4.600z",
  iac: "M4 4h16v6H4zM4 14h16v6H4zM8 7v.1M8 17v.1M12 7h4M12 17h4",
  crypto: "M6 11h12v9H6zM8.500 11V8a3.500 3.500 0 0 1 7 0v3M12 14.500v2",
  quality: "M4 19V9M10 19V5M16 19v-7M21 19H3",
  sun: "M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 2.500v2M12 19.500v2M2.500 12h2M19.500 12h2M5.300 5.300l1.400 1.400M17.300 17.300l1.400 1.400M18.700 5.300l-1.400 1.400M6.700 17.300l-1.400 1.400",
  exit: "M14 4h5v16h-5M4 12h10M10.500 8.500L14 12l-3.500 3.500",
  play: "M8 5l11 7-11 7z", check: "M4 12.500l5 5L20 6.500", cross: "M6 6l12 12M18 6L6 18",
} satisfies Record<string, string>;

export type IconName = keyof typeof PATHS | Category;
export function Icon({ name, size = 20, color }: { name: IconName; size?: number; color?: string }) {
  return (
    <svg className="icon" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke={color ?? "currentColor"} strokeWidth="1.800" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={PATHS[name]} />
    </svg>
  );
}
