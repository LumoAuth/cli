import type { ReactNode } from 'react';
import './globals.css';

export const metadata = {
  title: 'Agent starter · LumoAuth',
  description: 'An agent whose tool calls LumoAuth allows, blocks, or sends to a person.',
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
