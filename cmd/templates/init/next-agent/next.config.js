/** @type {import('next').NextConfig} */
module.exports = {
  reactStrictMode: true,
  // The agent SDK reads the agent's key with node:fs: it runs as it is, on the server only.
  serverExternalPackages: ['@lumoauth/agent'],
  // No other site may show this application in a frame and lead a person to click in it.
  headers: async () => [
    {
      source: '/:path*',
      headers: [
        { key: 'Content-Security-Policy', value: "frame-ancestors 'none'" },
        { key: 'X-Content-Type-Options', value: 'nosniff' },
        { key: 'Referrer-Policy', value: 'same-origin' },
      ],
    },
  ],
};
