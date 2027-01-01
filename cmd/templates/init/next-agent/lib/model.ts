import 'server-only';
import type { LanguageModel } from 'ai';
import { scriptedModel } from './scripted-model';

/**
 * The model of the agent. Without a key, a scripted model calls the three
 * tools. With AI_GATEWAY_API_KEY in the environment, the AI SDK sends the
 * conversation to the model that AGENT_MODEL names, through the Vercel AI
 * Gateway. To use the package of one provider, return its model here.
 */
export function chatModel(): { model: LanguageModel; scripted: boolean } {
  if (process.env.AI_GATEWAY_API_KEY) {
    return { model: process.env.AGENT_MODEL || 'anthropic/claude-sonnet-5.5', scripted: false };
  }
  return { model: scriptedModel(), scripted: true };
}
