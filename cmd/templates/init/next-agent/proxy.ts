import { lumoAuthMiddleware } from '@lumoauth/nextjs/server';

// Replaces an access token of the person that is about to expire, before a page
// or a route runs. It protects nothing: the chat route checks the person itself
// (lib/session.ts).
export default lumoAuthMiddleware();

export const config = {
  matcher: ['/((?!_next/|api/auth/|auth/callback|favicon.ico).*)'],
};
