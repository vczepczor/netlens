import type { CaptureStatus } from "@/lib/bindings";

/** Anchor of the extended mode card in Settings (the header badge links to it). */
export const EXTENDED_MODE_ANCHOR = "extended-mode";

export type HintKey =
  | "windowsNpcap"
  | "windowsPermission"
  | "linuxLibrary"
  | "linuxPermission"
  | "macosLibrary"
  | "macosPermission"
  | "noInterface"
  | "failed";

/** Which instructions to show for an OS and capture state (null when nothing is missing). */
export function hintKey(os: string, capture: CaptureStatus): HintKey | null {
  const platform = os === "windows" ? "windows" : os === "macos" ? "macos" : "linux";
  switch (capture.state) {
    case "available":
      return null;
    case "libraryMissing":
      return platform === "windows" ? "windowsNpcap" : platform === "macos" ? "macosLibrary" : "linuxLibrary";
    case "permissionDenied":
      return platform === "windows" ? "windowsPermission" : platform === "macos" ? "macosPermission" : "linuxPermission";
    case "noInterface":
      return "noInterface";
    case "failed":
      return "failed";
  }
}
