import 'server-only';
import { LumoAgent } from '@lumoauth/agent';
import { Guard } from '@lumoauth/agent/guard';

// The agent signs in with the key that `npx lumoauth init` stored in .lumoauth/.
// LUMOAUTH_URL, LUMOAUTH_ORG_ID and LUMOAUTH_HOME of .env.local say where.
// No token and no secret of the agent is in an environment file.
export const agent = new LumoAgent();

// The Guard checks each tool call against what LumoAuth grants this agent:
// - a call that is granted runs;
// - a call that deletes or administers and is not granted is blocked;
// - every other call that is not granted asks a person: the owner of the
//   agent answers in LumoAuth, in the web inbox.
// receipts: the Guard reports each decision to LumoAuth, without arguments and results.
export const guard = new Guard({
  agent,
  approvals: 'lumoauth',
  blockUngranted: ['destructive', 'admin'],
  receipts: true,
});
