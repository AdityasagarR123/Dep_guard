import type { Metadata } from "next";
import { IBM_Plex_Mono, Plus_Jakarta_Sans } from "next/font/google";
import "./globals.css";

const plusJakarta = Plus_Jakarta_Sans({
  subsets: ["latin"],
  variable: "--font-jakarta",
  weight: ["400", "500", "600", "700"],
  display: "swap",
});

const ibmPlexMono = IBM_Plex_Mono({
  subsets: ["latin"],
  variable: "--font-plex-mono",
  weight: ["400", "500", "600"],
  display: "swap",
});

export const metadata: Metadata = {
  title: "DepGuard | Multi-Model Supply-Chain Forensics",
  description:
    "Dependency threat graph, blast radius analysis, and ArangoDB hybrid typosquat detection for PyPI and npm.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html
      lang="en"
      className={`${plusJakarta.variable} ${ibmPlexMono.variable}`}
      suppressHydrationWarning
    >
      <body className="font-sans bg-[#F6F6F3] text-[#0B1220] dark:bg-[#0E1522] dark:text-white antialiased selection:bg-[#5B4BFF]/20">
        {children}
      </body>
    </html>
  );
}
