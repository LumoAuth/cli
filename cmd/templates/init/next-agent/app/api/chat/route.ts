import {
  convertToModelMessages,
  createUIMessageStream,
  createUIMessageStreamResponse,
  isStepCount,
  streamText,
  toUIMessageStream,
  validateUIMessages,
} from 'ai';
import { z } from 'zod';
import type { ChatMessage, Decision } from '@/lib/decisions';
import { agent } from '@/lib/lumoauth';
import { chatModel } from '@/lib/model';
import { requirePerson } from '@/lib/session';
import { guardedTools, tools } from '@/lib/tools';

const SYSTEM = [
  'You are the billing agent of this example application.',
  'Use the tools to do what the person asks.',
  'When a tool call is blocked or refused, do not call that tool again. Say that it did not run, and why.',
].join(' ');

const decisionSchema = z.object({
  tool: z.string(),
  status: z.enum(['allowed', 'blocked', 'waiting', 'approved', 'refused', 'expired']),
  asked: z.boolean(),
  reason: z.string(),
  message: z.string(),
  capability: z.string(),
  risk: z.string(),
  approvalUrl: z.string().nullable(),
});

/** A link of the page must be a web address. */
function webAddress(value: string | null): string | null {
  if (value === null || !URL.canParse(value)) return null;
  return ['https:', 'http:'].includes(new URL(value).protocol) ? value : null;
}

/**
 * The conversation with the agent. The model chooses the tool calls. Each call
 * goes through LumoAuth Guard before the tool runs, and the Guard's answer
 * goes to the page as a `data-decision` part, next to the text of the model.
 */
export async function POST(request: Request) {
  const person = await requirePerson(request);
  if (person instanceof Response) return person;

  if (agent.enrollment === null) {
    return Response.json(
      { error: 'agent_not_registered', reason: 'Run `npx lumoauth init` in the project folder, and start the application again.' },
      { status: 503 },
    );
  }

  let messages: ChatMessage[];
  try {
    const body = (await request.json()) as { messages?: unknown };
    // The messages come from the browser: check them before the model reads them.
    messages = await validateUIMessages<ChatMessage>({ messages: body.messages, tools, dataSchemas: { decision: decisionSchema } });
  } catch {
    return Response.json({ error: 'invalid_request' }, { status: 400 });
  }

  const modelMessages = await convertToModelMessages(messages, { tools });
  const { model } = chatModel();

  const stream = createUIMessageStream<ChatMessage>({
    execute: ({ writer }) => {
      // One row of the page for each tool call. A call that asks a person
      // reports twice: `waiting` with the link, then the answer.
      const rows = new Map<string, Decision>();
      let count = 0;

      const result = streamText({
        model,
        system: SYSTEM,
        messages: modelMessages,
        stopWhen: isStepCount(8),
        tools: guardedTools((decision) => {
          const id = decision.toolCallId ?? `decision-${++count}`;
          const earlier = rows.get(id);
          const row: Decision = {
            tool: decision.tool,
            status: decision.status,
            asked: decision.status === 'waiting' || earlier?.asked === true,
            reason: decision.reason,
            message: decision.message,
            capability: decision.capability,
            risk: decision.risk,
            approvalUrl: webAddress(decision.approvalUrl) ?? earlier?.approvalUrl ?? null,
          };
          rows.set(id, row);
          // The same id replaces the earlier part, so the row changes in place.
          writer.write({ type: 'data-decision', id, data: row });
        }),
      });
      writer.merge(toUIMessageStream({ stream: result.stream }));
    },
    // The browser gets a short sentence, never the text of an internal error.
    onError: () => 'The agent could not finish. See the terminal of the server.',
  });

  return createUIMessageStreamResponse({ stream });
}
