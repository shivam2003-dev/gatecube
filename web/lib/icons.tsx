import type { Category } from "./api";

const PATHS = {
  overview: "M12 2.500l8 4.600v9.800l-8 4.600-8-4.600V7.100zM4 7.100l8 4.600 8-4.600M12 11.700v9.800",
  repositories: "M5 4h11a3 3 0 0 1 3 3v13H8a3 3 0 0 1-3-3zM5 17a3 3 0 0 1 3-3h11M9 8h6",
  findings: "M12 3l9.500 17h-19zM12 10v4M12 17v.1",
  portfolios: "M3.500 8.500h17v11h-17zM8.500 8.500V5.500h7v3M3.500 13h17M12 12v2.500",
  standards: "M12 3l7.500 3v5.500c0 4.600-3.100 7.900-7.500 9.500-4.400-1.600-7.500-4.900-7.500-9.500V6zM8.500 12l2.500 2.500 4.500-5",
  search: "M10.500 4a6.500 6.500 0 1 0 0 13 6.500 6.500 0 0 0 0-13zM15.300 15.300L20.500 20.500",
  image: "M3 13h18c-.5 4-3.500 6.500-8.500 6.500S4 17.500 3 13zM6 13V9.500h3.500V13M9.500 13V9.500H13V13M13 13V9.500h3.500V13M9.500 9.500V6H13v3.500",
  book: "M12 6c-2-1.500-5-2-8-2v14c3 0 6 .5 8 2 2-1.500 5-2 8-2V4c-3 0-6 .5-8 2zM12 6v14", pull: "M6 8.500v7M6 3.500a2.500 2.500 0 1 0 0 5 2.500 2.500 0 0 0 0-5zM6 15.500a2.500 2.500 0 1 0 0 5 2.500 2.500 0 0 0 0-5zM18 15.500a2.500 2.500 0 1 0 0 5 2.500 2.500 0 0 0 0-5zM18 15.500V9a3 3 0 0 0-3-3h-3m2.500-2.500L12 6l2.500 2.500", policy: "M12 4v16M7 20h10M5 7h14M5 7l-2.500 6a3 3 0 0 0 5 0zM19 7l-2.500 6a3 3 0 0 0 5 0z", copy: "M9 9h11v11H9zM5 15H4V4h11v1", back: "M15 5.500L8.500 12l6.500 6.500", chevron: "M9 5.500l6.500 6.500L9 18.500", plus: "M12 5v14M5 12h14", warn: "M12 4l9 16H3zM12 10v4.500M12 17.200v.1", dash: "M6 12h12",
  settings: "M4 7h9M17 7h3M4 17h3M11 17h9M15 4.500v5M9 14.500v5",
  vulnerability: "M8 7l-5 5 5 5M16 7l5 5-5 5M13.500 5l-3 14",
  secret: "M14.500 9.500a4.500 4.500 0 1 0-4.200 4.500L12 15.700h2.300V18h2.200v2.500H20V17l-5.600-5.600a4.500 4.500 0 0 0 .1-1.900zM8.500 8v.1",
  malware: "M8 9a4 4 0 0 1 8 0v6a4 4 0 0 1-8 0zM8 12H3M21 12h-5M8 8L4.500 5M16 8l3.500-3M8 16l-3.500 3M16 16l3.500 3M12 9v9",
  dependency: "M12 3l4 2.300v4.600L12 12.200 8 9.900V5.300zM7 12l4 2.300v4.600L7 21.200l-4-2.300v-4.600zM17 12l4 2.300v4.600l-4 2.300-4-2.300v-4.600z",
  iac: "M4 4h16v6H4zM4 14h16v6H4zM8 7v.1M8 17v.1M12 7h4M12 17h4",
  crypto: "M6 11h12v9H6zM8.500 11V8a3.500 3.500 0 0 1 7 0v3M12 14.500v2",
  ai: "M11 3.500l1.900 5.600 5.600 1.900-5.600 1.900L11 18.500l-1.900-5.600L3.500 11l5.600-1.900zM18.500 15.500l.9 2.600 2.600.9-2.600.9-.9 2.600-.9-2.600-2.600-.9 2.600-.9z",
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
