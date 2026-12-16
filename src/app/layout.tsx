import type { Metadata } from "next";
import { Inter, JetBrains_Mono } from "next/font/google";
import "./globals.css";
import { Toaster } from "@/components/ui/toaster";
import { ThemeProvider } from "@/components/dojo/theme-provider";

const inter = Inter({
  variable: "--font-inter",
  subsets: ["latin", "cyrillic"],
});

const jetbrains = JetBrains_Mono({
  variable: "--font-jetbrains",
  subsets: ["latin", "cyrillic"],
});

export const metadata: Metadata = {
  title: "CTF Learning Club — Windows Forensics, RE & Crypto",
  description:
    "Интерактивное додзё: Windows-форензика и реверс (WinAPI, Sysmon, память, AD) + криптография для CTF: кодировки, классика, симметрика, DH, RSA, Web — с живыми задачами.",
  keywords: [
    "Windows forensics",
    "reverse engineering",
    "DFIR",
    "cryptography CTF",
    "RSA",
    "Diffie-Hellman",
    "JWT",
  ],
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="ru" suppressHydrationWarning>
      <body
        className={`${inter.variable} ${jetbrains.variable} antialiased bg-background text-foreground`}
      >
        <ThemeProvider attribute="class" defaultTheme="dark" enableSystem={false}>
          {children}
        </ThemeProvider>
        <Toaster />
      </body>
    </html>
  );
}
