import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // The Python pipeline is not part of the web bundle; it runs inside Vercel Sandbox.
  outputFileTracingExcludes: { "*": ["pipeline/**"] },
};

export default nextConfig;
