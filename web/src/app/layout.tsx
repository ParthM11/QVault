import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "QVault — Local-first post-quantum encryption",
  description:
    "Encrypt and sign files with NIST-standardized post-quantum algorithms. All cryptography runs locally in your browser — plaintext and private keys never leave your device.",
};

export default function RootLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-background font-sans antialiased">
        {children}
      </body>
    </html>
  );
}
