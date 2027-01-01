import { authRoutes } from '@/lib/auth';

// LumoAuth sends the person back here after the sign-in. The Starter App of an
// organization allows http://localhost:3000/auth/callback, which is the value
// of NEXT_PUBLIC_LUMOAUTH_REDIRECT_URI.
export const GET = authRoutes.callback;
