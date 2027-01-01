import { currentUser } from '@lumoauth/nextjs/server';
import { agent } from '@/lib/lumoauth';
import { chatModel } from '@/lib/model';
import { Chat } from './chat';

// The page depends on the session and on the stored agent, so it is made for each request.
export const dynamic = 'force-dynamic';

/**
 * A server component: it reads the session on the server, so the browser gets
 * the name of the person and no token. The links are plain <a> elements,
 * because the sign-in and the sign-out leave the application.
 */
export default async function Home() {
  // `npx lumoauth init` registers the agent and writes .env.local.
  const registered = agent.enrollment;
  if (registered === null || !process.env.NEXT_PUBLIC_LUMOAUTH_CLIENT_ID || !process.env.LUMOAUTH_SECRET) {
    return (
      <main>
        <h1>Agent starter</h1>
        <p className="lead">This project has no agent in LumoAuth yet. Run one command in the project folder:</p>
        <pre className="command">npx lumoauth init</pre>
        <p className="hint">Then start the application again.</p>
      </main>
    );
  }

  const user = await currentUser();
  const { scripted } = chatModel();

  return (
    <main>
      <h1>Agent starter</h1>
      <p className="lead">
        The agent has three tools. Before a tool runs, LumoAuth Guard asks LumoAuth what this agent may do. The page shows the
        answer for each call.
      </p>

      {!user ? (
        <p>
          <a className="button" href="/api/auth/login">
            Sign in
          </a>
        </p>
      ) : (
        <>
          <p className="bar">
            <span>
              Signed in as <strong>{user.email ?? user.sub}</strong>
            </span>
            <a href="/api/auth/logout">Sign out</a>
          </p>
          <p className="hint">
            Agent {registered.agent_url ? <a href={registered.agent_url}>{registered.agent_id}</a> : registered.agent_id} holds{' '}
            {registered.capabilities.length > 0 ? registered.capabilities.join(', ') : 'no capability'}.{' '}
            {scripted
              ? 'No model key is set, so a scripted model calls the three tools.'
              : 'A model key is set, so a real model chooses the tool calls.'}
          </p>
          <Chat scripted={scripted} />
        </>
      )}
    </main>
  );
}
