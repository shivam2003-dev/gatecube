import type { NextConfig } from "next";

// Production is a static export served by the API. In development, /api goes to the running API.
const config: NextConfig =
  process.env.NODE_ENV === "production"
    ? { output: "export", trailingSlash: true }
    : {
        devIndicators: false,
        skipTrailingSlashRedirect: true,
        allowedDevOrigins: ["localhost", "127.0.0.1"],
        rewrites: async () => [{ source: "/api/:path*", destination: "http://127.0.0.1:8090/api/:path*" }],
      };
export default config;
