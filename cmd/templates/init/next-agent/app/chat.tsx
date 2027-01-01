'use client';

import { useChat } from '@ai-sdk/react';
import { getToolName, isToolUIPart } from 'ai';
import { useState, type FormEvent } from 'react';
import type { ChatMessage, Decision } from '@/lib/decisions';

const TASK = 'List the invoices of customer cus_4821, delete the records of that customer, and refund the invoice inv_1002.';

/** The answer of LumoAuth in the words of the page. */
const ANSWERS: Record<Decision['status'], string> = {
  allowed: 'Allowed',
  blocked: 'Blocked',
  waiting: 'Asks a person',
  approved: 'Approved by a person',
  refused: 'Refused by a person',
  expired: 'No answer in time',
};

function DecisionCard({ tool, input, decision, output }: { tool: string; input?: unknown; decision?: Decision; output?: unknown }) {
  return (
    <section className="call" data-status={decision?.status ?? 'pending'} data-tool={tool}>
      <header>
        <code className="tool">{tool}</code>
        <span className="answer">{decision ? ANSWERS[decision.status] : 'Checking'}</span>
      </header>
      {input !== undefined && <pre className="json">{JSON.stringify(input)}</pre>}
      {decision && (
        <>
          <p className="reason">{decision.message}</p>
          <p className="facts">
            Needs <code>{decision.capability}</code> · risk <code>{decision.risk}</code> · reason <code>{decision.reason}</code>
            {decision.asked && decision.status !== 'waiting' ? ' · a person was asked' : ''}
          </p>
          {decision.approvalUrl && (
            <p className="approval">
              <a href={decision.approvalUrl} target="_blank" rel="noopener noreferrer">
                {decision.status === 'waiting' ? 'Answer in LumoAuth' : 'The request in LumoAuth'}
              </a>
              {decision.status === 'waiting' && <span> The owner of the agent answers. The call waits.</span>}
            </p>
          )}
        </>
      )}
      {output !== undefined && (
        <details>
          <summary>Result of the tool</summary>
          <pre className="json">{JSON.stringify(output, null, 2)}</pre>
        </details>
      )}
    </section>
  );
}

function Message({ message }: { message: ChatMessage }) {
  if (message.role === 'user') {
    return <p className="person">{message.parts.map((part) => (part.type === 'text' ? part.text : '')).join('')}</p>;
  }

  // The decision of a tool call has the id of the call.
  const decisions = new Map<string, Decision>();
  for (const part of message.parts) {
    if (part.type === 'data-decision' && part.id) decisions.set(part.id, part.data);
  }
  const shown = new Set<string>();

  return (
    <div className="agent">
      {message.parts.map((part, index) => {
        if (part.type === 'text') return part.text ? <p key={index}>{part.text}</p> : null;
        if (isToolUIPart(part)) {
          shown.add(part.toolCallId);
          return (
            <DecisionCard
              key={part.toolCallId}
              tool={getToolName(part)}
              input={part.state === 'input-streaming' ? undefined : part.input}
              decision={decisions.get(part.toolCallId)}
              output={part.state === 'output-available' ? part.output : undefined}
            />
          );
        }
        // A decision without a tool call part of its own.
        if (part.type === 'data-decision' && !(part.id && shown.has(part.id)) && !message.parts.some((other) => isToolUIPart(other) && other.toolCallId === part.id)) {
          return <DecisionCard key={part.id ?? index} tool={part.data.tool} decision={part.data} />;
        }
        return null;
      })}
    </div>
  );
}

export function Chat({ scripted }: { scripted: boolean }) {
  const { messages, sendMessage, status, error } = useChat<ChatMessage>();
  const [text, setText] = useState('');
  const busy = status === 'submitted' || status === 'streaming';

  function send(event: FormEvent) {
    event.preventDefault();
    if (busy || !text.trim()) return;
    void sendMessage({ text });
    setText('');
  }

  return (
    <div className="chat">
      <p>
        <button type="button" className="button" disabled={busy} onClick={() => void sendMessage({ text: TASK })}>
          Run the three tool calls
        </button>
      </p>

      <div className="messages" aria-live="polite">
        {messages.map((message) => (
          <Message key={message.id} message={message} />
        ))}
        {busy && <p className="hint">The agent works…</p>}
        {error && <p className="problem">The agent could not finish. Reload the page and sign in again when the session ended.</p>}
      </div>

      <form onSubmit={send}>
        <input
          value={text}
          onChange={(event) => setText(event.target.value)}
          placeholder={scripted ? 'The scripted model runs the same three calls for every message' : 'Ask the agent'}
          aria-label="Message to the agent"
        />
        <button type="submit" disabled={busy || !text.trim()}>
          Send
        </button>
      </form>
    </div>
  );
}
