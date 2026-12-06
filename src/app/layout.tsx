import type { Metadata } from 'next';
import { IBM_Plex_Mono, Space_Grotesk } from 'next/font/google';
import './globals.css';

const spaceGrotesk = Space_Grotesk({
  subsets: ['latin'],
  variable: '--font-sans',
  weight: ['400', '500', '600', '700'],
});

const ibmPlexMono = IBM_Plex_Mono({
  subsets: ['latin'],
  variable: '--font-mono',
  weight: ['400', '500', '600'],
});

export const metadata: Metadata = {
  title: 'OffboardZero — Concordium Trusted Agent Revocation & Ownership Handover Control Plane',
  description:
    'Full-layer Concordium CIS-8 + CIS-8004 + AAuth + x402 V1 sponsored-settlement circuit breaker proving immediate revocation and safe ownership transfer on Testnet.',
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" className={`${spaceGrotesk.variable} ${ibmPlexMono.variable}`}>
      <body className="font-sans grid-backdrop min-h-screen text-slate-100">{children}</body>
    </html>
  );
}
