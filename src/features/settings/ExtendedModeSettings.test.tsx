import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ExtendedModeSettings } from "@/features/settings/ExtendedModeSettings";
import i18n from "@/i18n";
import { commands, type PrivilegeStatus } from "@/lib/bindings";
import { canOfferRestart, hintKey } from "@/lib/privilege";

vi.mock("@tauri-apps/plugin-opener", () => ({ openUrl: vi.fn().mockResolvedValue(undefined) }));
vi.mock("@/lib/bindings", () => ({
  commands: {
    getPrivilegeStatus: vi.fn(),
    getAppInfo: vi.fn(),
    restartElevated: vi.fn(),
  },
}));

const MISSING: PrivilegeStatus = {
  mode: "standard",
  elevated: false,
  capture: { state: "libraryMissing", detail: "wpcap.dll not found" },
  canRestartElevated: false,
  os: "windows",
  executable: null,
};

const AVAILABLE: PrivilegeStatus = {
  ...MISSING,
  mode: "extended",
  elevated: true,
  capture: { state: "available", library: "Npcap version 1.80", interface: "Wi-Fi" },
};

function renderCard() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <ExtendedModeSettings />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("ExtendedModeSettings", () => {
  beforeEach(async () => {
    await i18n.changeLanguage("en");
    vi.mocked(commands.getPrivilegeStatus).mockReset();
  });

  it("explains how to get Npcap on Windows", async () => {
    vi.mocked(commands.getPrivilegeStatus).mockResolvedValue(MISSING);
    renderCard();
    expect(await screen.findByText("Npcap is not installed")).toBeInTheDocument();
    expect(screen.getByText("Inactive")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Download Npcap/ })).toHaveAttribute("href", "https://npcap.com/#download");
    expect(commands.getPrivilegeStatus).toHaveBeenCalledWith(false);
  });

  it("re-checks and shows the active mode", async () => {
    vi.mocked(commands.getPrivilegeStatus).mockResolvedValueOnce(MISSING).mockResolvedValueOnce(AVAILABLE);
    const user = userEvent.setup();
    renderCard();
    await user.click(await screen.findByRole("button", { name: "Check again" }));
    expect(await screen.findByText("Working – Wi-Fi")).toBeInTheDocument();
    expect(screen.getByText("Active")).toBeInTheDocument();
    expect(commands.getPrivilegeStatus).toHaveBeenLastCalledWith(true);
    expect(screen.queryByRole("link", { name: /Download Npcap/ })).not.toBeInTheDocument();
  });

  it("shows the setcap command with the real path on Linux", async () => {
    vi.mocked(commands.getPrivilegeStatus).mockResolvedValue({
      ...MISSING,
      os: "linux",
      capture: { state: "permissionDenied", library: "libpcap version 1.10.4", detail: "Operation not permitted" },
      executable: "/usr/bin/netscope",
    });
    renderCard();
    expect(await screen.findByText('sudo setcap cap_net_raw,cap_net_admin=eip "/usr/bin/netscope"')).toBeInTheDocument();
  });

  it("picks a hint per OS and reason", () => {
    expect(hintKey("windows", { state: "permissionDenied", library: "Npcap", detail: "" })).toBe("windowsPermission");
    expect(hintKey("macos", { state: "libraryMissing", detail: "" })).toBe("macosLibrary");
    expect(hintKey("linux", { state: "noInterface", library: "libpcap" })).toBe("noInterface");
    expect(hintKey("linux", AVAILABLE.capture)).toBeNull();
  });
});

describe("restart as administrator", () => {
  beforeEach(async () => {
    await i18n.changeLanguage("en");
    vi.mocked(commands.getPrivilegeStatus).mockReset();
  });

  it("asks for confirmation and shows a cancelled UAC prompt as an error", async () => {
    vi.mocked(commands.getPrivilegeStatus).mockResolvedValue({
      ...MISSING,
      canRestartElevated: true,
      capture: { state: "permissionDenied", library: "Npcap version 1.80", detail: "" },
    });
    vi.mocked(commands.restartElevated).mockRejectedValue({
      code: "privilege.elevation_cancelled",
      message: "the administrator prompt was cancelled",
    });
    const user = userEvent.setup();
    renderCard();
    await user.click(await screen.findByRole("button", { name: "Restart as administrator" }));
    expect(screen.getByText("Scans that are running now will stop.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Restart" }));
    expect(await screen.findByText("Starting as administrator was cancelled.")).toBeInTheDocument();
    expect(commands.restartElevated).toHaveBeenCalledTimes(1);
  });

  it("is not offered without Npcap or when already elevated", () => {
    expect(canOfferRestart({ ...MISSING, canRestartElevated: true })).toBe(false);
    expect(canOfferRestart({ ...AVAILABLE, canRestartElevated: false })).toBe(false);
    expect(
      canOfferRestart({
        ...MISSING,
        canRestartElevated: true,
        capture: { state: "permissionDenied", library: "Npcap", detail: "" },
      }),
    ).toBe(true);
  });
});
