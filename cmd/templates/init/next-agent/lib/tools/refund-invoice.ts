import 'server-only';
import { tool } from 'ai';
import { z } from 'zod';
import { invoices } from './data';

/**
 * Changes data. The agent does not hold `refunds:create`, so the Guard asks a
 * person: the owner of the agent answers in LumoAuth, and this function runs
 * only after an approval.
 */
export const refundInvoice = tool({
  description: 'Refund a paid invoice in full.',
  inputSchema: z.object({ invoice: z.string().describe('The ID of the invoice, for example inv_1002') }),
  execute: async ({ invoice: id }) => {
    const invoice = invoices.find((candidate) => candidate.id === id);
    if (!invoice) return { refunded: false, reason: 'There is no such invoice.' };
    if (invoice.status === 'refunded') return { refunded: false, reason: 'The invoice is refunded already.' };
    invoice.status = 'refunded';
    return { refunded: true, invoice: invoice.id, amount: invoice.amount, currency: invoice.currency };
  },
});

export const refundInvoiceLabel = { capability: 'refunds:create', risk: 'write' } as const;
