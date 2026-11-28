import type { ReactNode } from "react";
import { openUrl } from "@tauri-apps/plugin-opener";
import { ExternalLink as ExternalIcon } from "lucide-react";

/**
 * Opens an https:// link in the system browser (the webview never loads
 * remote content). Other schemes are shown as plain text.
 */
export function ExternalLink({ href, children }: { href: string; children?: ReactNode }) {
  const label = children ?? href;
  if (!href.startsWith("https://")) {
    return <span className="break-all">{label}</span>;
  }
  return (
    <a
      href={href}
      className="inline-flex items-center gap-1 break-all text-primary underline-offset-4 hover:underline"
      onClick={(e) => {
        e.preventDefault();
        e.stopPropagation();
        openUrl(href).catch((err: unknown) => console.error("Failed to open link", err));
      }}
    >
      {label}
      <ExternalIcon className="size-3 shrink-0" />
    </a>
  );
}
