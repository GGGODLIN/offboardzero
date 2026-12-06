import type { NextConfig } from 'next';

const nextConfig: NextConfig = {
  outputFileTracingRoot: process.cwd(),
  serverExternalPackages: ['@concordium/web-sdk', '@grpc/grpc-js', '@x402/concordium', '@x402/core', '@aauth/agent'],
};

export default nextConfig;
