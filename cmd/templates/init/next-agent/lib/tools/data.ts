import 'server-only';

// Sample data in the memory of the server, in place of your billing system.
// A restart of the server brings it back.

export interface Invoice {
  id: string;
  customer: string;
  amount: number;
  currency: string;
  status: 'paid' | 'refunded';
}

export const invoices: Invoice[] = [
  { id: 'inv_1001', customer: 'cus_4821', amount: 120, currency: 'USD', status: 'paid' },
  { id: 'inv_1002', customer: 'cus_4821', amount: 40, currency: 'USD', status: 'paid' },
  { id: 'inv_1003', customer: 'cus_7310', amount: 310, currency: 'USD', status: 'paid' },
];

export const customers = new Set(['cus_4821', 'cus_7310']);
