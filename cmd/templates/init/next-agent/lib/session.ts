import 'server-only';
import { auth, currentUser, resolveConfig } from '@lumoauth/nextjs/server';

/** The person who is signed in to this application, from the server-side session. */
export interface Person {
  id: string;
  email?: string;
}

const refuse = (status: number, error: string) => Response.json({ error }, { status });

/**
 * Call this first in every route that does something for a person. It returns
 * the signed-in person, or the answer to send when the request is refused:
 *
 * - 403 `forbidden_origin` when the request does not come from a page of this
 *   application. The browser adds the session cookie by itself, so the cookie
 *   alone does not prove that the person wanted the request (CSRF).
 * - 401 `sign_in_required` without a session, or when LumoAuth does not accept
 *   the session any more: the person signed out elsewhere or was blocked.
 */
export async function requirePerson(request: Request): Promise<Person | Response> {
  const { redirectUri } = resolveConfig();
  // The address of this application comes from the settings, not from the
  // request: a client can send any Host or X-Forwarded-Host header.
  if (!redirectUri) throw new Error('Set NEXT_PUBLIC_LUMOAUTH_REDIRECT_URI, for example http://localhost:3000/auth/callback');
  if (request.headers.get('origin') !== new URL(redirectUri).origin) {
    return refuse(403, 'forbidden_origin');
  }

  if (!(await auth()).getToken()) return refuse(401, 'sign_in_required');
  const user = await currentUser();
  if (!user) return refuse(401, 'sign_in_required');

  return { id: user.sub, email: user.email };
}
