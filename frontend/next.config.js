/** @type {import('next').NextConfig} */
const internalApiBaseUrl =
  process.env.API_INTERNAL_URL || 'http://127.0.0.1:8000';

const nextConfig = {
  reactStrictMode: true,
  experimental: {
    // Next buffers proxied request bodies and silently truncates them at 10MB,
    // which makes larger uploads hang and fail with a 500. Keep this above the
    // API's mobile upload limit (250MB) so the API enforces the size itself.
    proxyClientMaxBodySize: '260mb',
    optimizePackageImports: ['lucide-react', '@react-three/fiber', '@react-three/drei'],
  },
  webpack: (config, { isServer }) => {
    // Enable WebGL/Canvas support
    if (!isServer) {
      config.resolve.fallback = {
        ...config.resolve.fallback,
        fs: false,
        path: false,
        crypto: false,
      };
    }
    return config;
  },
  images: {
    domains: [],
    formats: ['image/avif', 'image/webp'],
  },
  // Standalone bundle for production Node hosting (optional)
  ...(process.env.NODE_ENV === 'production' && { output: 'standalone' }),
  async rewrites() {
    return [
      {
        source: '/api/:path*',
        destination: `${internalApiBaseUrl}/api/:path*`,
      },
    ];
  },
  // Production proxy timeout settings
  ...(process.env.NODE_ENV === 'production' && {
    async headers() {
      return [
        {
          source: '/api/:path*',
          headers: [
            {
              key: 'X-Forwarded-For',
              value: 'api',
            },
          ],
        },
      ];
    },
  }),
};

module.exports = nextConfig;
