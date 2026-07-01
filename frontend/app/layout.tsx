import type { Metadata } from "next";
import Link from "next/link";
import "./globals.css";

export const metadata: Metadata = {
  title: "SOC Triage Console",
  description: "Agentic SOC alert triage with a human-approval gate on every containment action.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <div className="mx-auto max-w-6xl px-6 py-6">
          <header className="mb-8 flex items-center justify-between border-b border-edge pb-4">
            <Link href="/" className="flex items-center gap-2">
              <span className="text-lg font-semibold text-white">SOC Triage</span>
              <span className="pill bg-slate-800 text-slate-400">agentic · human-gated</span>
            </Link>
            <a
              href="https://github.com/tahasiddiquii/soc-triage-agent"
              className="text-sm text-slate-400 hover:text-white"
            >
              source
            </a>
          </header>
          {children}
        </div>
      </body>
    </html>
  );
}
