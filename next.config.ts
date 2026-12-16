import type { NextConfig } from "next";

// Для GitHub Pages: PAGES_BUILD=1 bun run build
// (репо: ilyastar9999/ctf-learning, экспорт в ./out)
const isPages = process.env.PAGES_BUILD === "1";

const nextConfig: NextConfig = {
  ...(isPages
    ? {
        output: "export" as const,
        basePath: "/ctf-learning",
        assetPrefix: "/ctf-learning/",
        trailingSlash: true,
        images: { unoptimized: true },
      }
    : { output: "standalone" as const }),
  typescript: {
    ignoreBuildErrors: true,
  },
  reactStrictMode: false,
};

export default nextConfig;
