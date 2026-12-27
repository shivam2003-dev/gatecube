import type { Metadata } from "next";
import { Red_Hat_Display, Red_Hat_Text } from "next/font/google";
import "./globals.css";
import Shell from "@/lib/shell";

const text = Red_Hat_Text({ subsets: ["latin"], display: "swap" });
const display = Red_Hat_Display({ subsets: ["latin"], display: "swap", variable: "--display" });
export const metadata: Metadata = { title: "Gatecube", description: "Code security and quality for every repository" };

export default function Layout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={display.variable} suppressHydrationWarning>
      <head><script dangerouslySetInnerHTML={{ __html: `try{if(localStorage.theme==="light")document.documentElement.dataset.theme="light"}catch{}` }} /></head>
      <body className={text.className}><Shell>{children}</Shell></body>
    </html>
  );
}
