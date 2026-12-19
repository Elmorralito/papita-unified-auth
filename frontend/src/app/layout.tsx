import type { Metadata } from "next";
import type { ReactNode } from "react";
import { headers } from "next/headers";

import "@papita/web-core/tokens.css";
import "@papita/ui/ui.css";

export const metadata: Metadata = {
  title: "Papita Unified Auth",
  description: "Unified SSO broker, network-zone channel governor, and contract-driven authorization hub",
};

export default async function RootLayout({ children }: { children: ReactNode }) {
  // Reading the headers makes every page dynamic, so each response carries its own CSP nonce.
  await headers();
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
