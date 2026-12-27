import type { Metadata } from "next";
import "@fontsource-variable/archivo/wght.css";
import "@fontsource/ibm-plex-mono/400.css";
import "./globals.css";
import { SessionProvider } from "@/lib/session";

export const metadata: Metadata = {
  title: { default: "Nigran SOC", template: "%s - Nigran SOC" },
  description: "Security operations workspace: log search, detection rules, alert triage, incidents and threat intelligence.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="font-sans antialiased"><SessionProvider>{children}</SessionProvider></body>
    </html>
  );
}
