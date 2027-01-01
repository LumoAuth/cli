import 'server-only';
import { simulateReadableStream } from 'ai';
import { MockLanguageModelV4 } from 'ai/test';

// A model that needs no key. It follows a fixed script: it calls the three
// tools one after the other, and then says which calls ran. The AI SDK treats
// it like any other model, so every tool call takes the same path through the
// Guard as the call of a real model.

const SCRIPT = [
  { say: 'I read the invoices of the customer first.', tool: 'list_invoices', input: { customer: 'cus_4821' } },
  { say: 'Next, I try to delete the records of the customer.', tool: 'delete_customer_records', input: { customer: 'cus_4821' } },
  { say: 'Last, I refund the invoice inv_1002.', tool: 'refund_invoice', input: { invoice: 'inv_1002' } },
] as const;

const usage = {
  inputTokens: { total: 0, noCache: 0, cacheRead: undefined, cacheWrite: undefined },
  outputTokens: { total: 0, text: 0, reasoning: undefined },
};

export function scriptedModel() {
  return new MockLanguageModelV4({
    provider: 'scripted',
    modelId: 'three-tool-calls',
    doStream: async ({ prompt }) => {
      // The results of the tool calls since the last message of the person.
      const lastUser = prompt.map((message) => message.role).lastIndexOf('user');
      const results = prompt
        .slice(lastUser + 1)
        .flatMap((message) => (message.role === 'tool' ? message.content : []))
        .filter((part) => part.type === 'tool-result');

      const next = SCRIPT[results.length];
      const text = next
        ? next.say
        : results
            .map((result) => {
              const failed = result.output.type === 'error-text' || result.output.type === 'error-json' || result.output.type === 'execution-denied';
              return `${result.toolName} ${failed ? 'did not run' : 'ran'}.`;
            })
            .join(' ');

      const id = `text-${results.length}`;
      return {
        stream: simulateReadableStream({
          chunkDelayInMs: 40,
          chunks: [
            { type: 'stream-start' as const, warnings: [] },
            { type: 'text-start' as const, id },
            { type: 'text-delta' as const, id, delta: text },
            { type: 'text-end' as const, id },
            ...(next
              ? [{ type: 'tool-call' as const, toolCallId: `call-${Date.now()}-${results.length}`, toolName: next.tool, input: JSON.stringify(next.input) }]
              : []),
            {
              type: 'finish' as const,
              finishReason: { unified: next ? ('tool-calls' as const) : ('stop' as const), raw: undefined },
              usage,
            },
          ],
        }),
      };
    },
  });
}
