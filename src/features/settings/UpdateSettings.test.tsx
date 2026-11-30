import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { UpdateBadge } from "@/app/layout/UpdateBadge";
import { UpdateSettings } from "@/features/settings/UpdateSettings";
import i18n from "@/i18n";
import { commands, type UpdateInfo, type UpdateProgress } from "@/lib/bindings";
import { DEFAULT_SETTINGS, loadSettings, saveSetting } from "@/lib/settings";
import { availableUpdate, progressPercent } from "@/lib/update";
import type { FakeChannel } from "@/test/tauri-mocks";

vi.mock("@tauri-apps/api/core", async () => ({
  Channel: (await import("@/test/tauri-mocks")).FakeChannel,
}));
vi.mock("@/lib/bindings", () => ({
  commands: {
    getAppInfo: vi.fn(),
    updateCheck: vi.fn(),
    updatePending: vi.fn(),
    updateRunningOperations: vi.fn(),
    updateInstall: vi.fn(),
  },
  events: {},
}));
vi.mock("@/lib/settings", async (original) => ({
  ...(await original<typeof import("@/lib/settings")>()),
  loadSettings: vi.fn(),
  saveSetting: vi.fn().mockResolvedValue(undefined),
}));

const UPDATE: UpdateInfo = {
  current: "0.1.0",
  version: "0.2.0",
  dateMs: null,
  notes: "Faster scans\n<b>not html</b>",
};

function renderWithProviders(node: React.ReactNode) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>{node}</MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("UpdateSettings", () => {
  beforeEach(async () => {
    await i18n.changeLanguage("en");
    vi.mocked(commands.getAppInfo).mockResolvedValue({ version: "0.1.0", os: "windows", privilegeMode: "standard" });
    vi.mocked(commands.updatePending).mockResolvedValue(null);
    vi.mocked(commands.updateCheck).mockReset();
    vi.mocked(commands.updateInstall).mockReset();
    vi.mocked(commands.updateRunningOperations).mockResolvedValue(0);
    vi.mocked(loadSettings).mockResolvedValue({ ...DEFAULT_SETTINGS });
    vi.mocked(saveSetting).mockClear();
  });

  it("shows the installed version and saves the automatic-check switch", async () => {
    const user = userEvent.setup();
    renderWithProviders(<UpdateSettings />);
    expect(await screen.findByText("0.1.0")).toBeInTheDocument();
    const toggle = screen.getByRole("checkbox", { name: "Check for updates automatically" });
    await vi.waitFor(() => expect(toggle).toBeEnabled());
    expect(toggle).toBeChecked();
    await user.click(toggle);
    expect(saveSetting).toHaveBeenCalledWith("autoUpdateCheck", false);
  });

  it("reports an up-to-date installation", async () => {
    vi.mocked(commands.updateCheck).mockResolvedValue({ state: "upToDate", current: "0.1.0" });
    const user = userEvent.setup();
    renderWithProviders(<UpdateSettings />);
    await user.click(await screen.findByRole("button", { name: "Check now" }));
    expect(await screen.findByText("You have the latest version.")).toBeInTheDocument();
  });

  it("explains that development builds do not update", async () => {
    vi.mocked(commands.updateCheck).mockResolvedValue({ state: "disabled", current: "0.1.0" });
    const user = userEvent.setup();
    renderWithProviders(<UpdateSettings />);
    await user.click(await screen.findByRole("button", { name: "Check now" }));
    expect(await screen.findByText("Updates are switched off in development builds.")).toBeInTheDocument();
  });

  it("shows a translated error when GitHub cannot be reached", async () => {
    vi.mocked(commands.updateCheck).mockRejectedValue({ code: "update.offline", message: "dns error" });
    const user = userEvent.setup();
    renderWithProviders(<UpdateSettings />);
    await user.click(await screen.findByRole("button", { name: "Check now" }));
    expect(await screen.findByText(/Could not reach GitHub/)).toBeInTheDocument();
  });

  it("offers a found update with its notes as plain text", async () => {
    vi.mocked(commands.updateCheck).mockResolvedValue({ state: "available", ...UPDATE });
    const user = userEvent.setup();
    renderWithProviders(<UpdateSettings />);
    await user.click(await screen.findByRole("button", { name: "Check now" }));
    expect(await screen.findByText("Version 0.2.0 is available")).toBeInTheDocument();
    expect(screen.getByText(/<b>not html<\/b>/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Download and install" })).toBeInTheDocument();
  });

  it("warns about running scans and streams the download progress", async () => {
    vi.mocked(commands.updatePending).mockResolvedValue(UPDATE);
    vi.mocked(commands.updateRunningOperations).mockResolvedValue(2);
    let channel: FakeChannel<UpdateProgress> | undefined;
    vi.mocked(commands.updateInstall).mockImplementation((ch) => {
      channel = ch as unknown as FakeChannel<UpdateProgress>;
      return new Promise(() => {}); // NetScope restarts: never resolves
    });
    const user = userEvent.setup();
    renderWithProviders(<UpdateSettings />);
    await user.click(await screen.findByRole("button", { name: "Download and install" }));
    expect(await screen.findByText(/2 scans or diagnostics are running/)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Install and restart" }));
    await vi.waitFor(() => expect(channel).toBeDefined());
    channel?.emit({ event: "started", total: 1000 });
    channel?.emit({ event: "progress", downloaded: 250 });
    expect(await screen.findByText("Downloading… 25 %")).toBeInTheDocument();
    channel?.emit({ event: "installing" });
    expect(await screen.findByText(/Signature verified/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Cancel" })).toBeDisabled();
  });
});

describe("UpdateBadge", () => {
  beforeEach(async () => {
    await i18n.changeLanguage("en");
  });

  it("is hidden without a pending update", async () => {
    vi.mocked(commands.updatePending).mockResolvedValue(null);
    renderWithProviders(<UpdateBadge />);
    await vi.waitFor(() => expect(commands.updatePending).toHaveBeenCalled());
    expect(screen.queryByRole("link")).not.toBeInTheDocument();
  });

  it("links to the updates card when a version is available", async () => {
    vi.mocked(commands.updatePending).mockResolvedValue(UPDATE);
    renderWithProviders(<UpdateBadge />);
    expect(await screen.findByRole("link", { name: /New version 0.2.0/ })).toHaveAttribute(
      "href",
      "/settings#updates",
    );
  });
});

describe("update helpers", () => {
  it("extracts the update from a check result", () => {
    expect(availableUpdate({ state: "upToDate", current: "0.1.0" })).toBeNull();
    expect(availableUpdate({ state: "available", ...UPDATE })).toEqual(UPDATE);
  });

  it("computes the download percentage", () => {
    expect(progressPercent(50, null)).toBeNull();
    expect(progressPercent(50, 0)).toBeNull();
    expect(progressPercent(333, 1000)).toBe(33);
    expect(progressPercent(2000, 1000)).toBe(100);
  });
});
