import 'server-only';
import { tool } from 'ai';
import { z } from 'zod';
import { invoices } from './data';

/** Reads data. The agent holds `invoices:read`, so LumoAuth allows the call. */
export const listInvoices = tool({
  description: 'List the invoices of a customer.',
  inputSchema: z.object({ customer: z.string().describe('The ID of the customer, for example cus_4821') }),
  execute: async ({ customer }) => invoices.filter((invoice) => invoice.customer === customer),
});

/** The capability that the agent needs for the tool, and how much the tool can do. */
export const listInvoicesLabel = { capability: 'invoices:read', risk: 'read' } as const;
