import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "AI hub red team",
  description: "Capped red team runs against the AI hub staging environment",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <header className="top">
          <a href="/" className="brand">AI hub red team</a>
          <span className="scope">Scope: staging environment only · max 100 hub requests per run</span>
        </header>
        <main>{children}</main>
      </body>
    </html>
  );
}
