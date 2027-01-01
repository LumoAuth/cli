import 'server-only';
import { guardTools, type ToolDecision } from '@lumoauth/agent/guard/ai-sdk';
import { guard } from '../lumoauth';
import { deleteCustomerRecords, deleteCustomerRecordsLabel } from './delete-customer-records';
import { listInvoices, listInvoicesLabel } from './list-invoices';
import { refundInvoice, refundInvoiceLabel } from './refund-invoice';

/** The tools of the agent, by the name that the model calls. */
export const tools = {
  list_invoices: listInvoices,
  delete_customer_records: deleteCustomerRecords,
  refund_invoice: refundInvoice,
};

const labels = {
  list_invoices: listInvoicesLabel,
  delete_customer_records: deleteCustomerRecordsLabel,
  refund_invoice: refundInvoiceLabel,
};

/**
 * The same tools, each behind the Guard. Give these to the AI SDK, never the
 * plain ones: the Guard asks LumoAuth before a tool runs, and `onDecision`
 * gets every answer, so that the page can show it.
 */
export function guardedTools(onDecision: (decision: ToolDecision) => void) {
  return guardTools(tools, { guard, labels, onDecision });
}
