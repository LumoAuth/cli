import type { UIMessage } from 'ai';

/**
 * What LumoAuth answered for one tool call, as the page shows it. The chat
 * route sends it to the browser next to the text of the model.
 */
export interface Decision {
  /** The name of the tool. */
  tool: string;
  /**
   * `allowed`: the call ran. `blocked`: it did not run. `waiting`: a person is
   * asked and the call waits. `approved`, `refused`, `expired`: the answer of
   * the person, or no answer in time.
   */
  status: 'allowed' | 'blocked' | 'waiting' | 'approved' | 'refused' | 'expired';
  /** Whether a person was asked about this call. */
  asked: boolean;
  /** The reason code of LumoAuth Guard, for example `granted` or `not_granted`. */
  reason: string;
  /** The reason as a sentence. */
  message: string;
  /** The capability that the call needs. */
  capability: string;
  /** How much the tool can do: read, write, execute, external, destructive or admin. */
  risk: string;
  /** Where the owner of the agent answers, for a call that asked a person. */
  approvalUrl: string | null;
}

/** A chat message of this application: text, tool calls, and decisions. */
export type ChatMessage = UIMessage<never, { decision: Decision }>;
