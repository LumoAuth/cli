import 'server-only';
import { tool } from 'ai';
import { z } from 'zod';
import { customers, invoices } from './data';

/**
 * Deletes data. The agent does not hold `customers:delete`, and the Guard
 * blocks a deleting call that is not granted. So this function does not run
 * until somebody grants the capability to the agent in LumoAuth.
 */
export const deleteCustomerRecords = tool({
  description: 'Delete a customer and every invoice of that customer. This cannot be undone.',
  inputSchema: z.object({ customer: z.string().describe('The ID of the customer, for example cus_4821') }),
  execute: async ({ customer }) => {
    const before = invoices.length;
    for (let i = invoices.length - 1; i >= 0; i--) {
      if (invoices[i].customer === customer) invoices.splice(i, 1);
    }
    return { deleted: customers.delete(customer), invoicesDeleted: before - invoices.length };
  },
});

export const deleteCustomerRecordsLabel = { capability: 'customers:delete', risk: 'destructive' } as const;
