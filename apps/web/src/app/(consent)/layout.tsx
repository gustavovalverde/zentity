import { StandaloneLayout } from "@/components/chrome/standalone-layout";

/**
 * Shared layout for decision UIs: CIBA approval, MCP interactive auth, OAuth
 * consent. All three render outside the dashboard chrome.
 */
export default function ConsentLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return <StandaloneLayout>{children}</StandaloneLayout>;
}
