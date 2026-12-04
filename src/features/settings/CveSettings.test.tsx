import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { CveSettings } from "@/features/settings/CveSettings";
import i18n from "@/i18n";
import { loadSettings, saveSetting } from "@/lib/settings";

vi.mock("@tauri-apps/plugin-opener", () => ({ openUrl: vi.fn().mockResolvedValue(undefined) }));
vi.mock("@/lib/settings", () => ({
  loadSettings: vi.fn(),
  saveSetting: vi.fn().mockResolvedValue(undefined),
}));

function renderCard() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <CveSettings />
    </QueryClientProvider>,
  );
}

describe("CveSettings", () => {
  beforeEach(async () => {
    await i18n.changeLanguage("en");
    vi.mocked(saveSetting).mockClear();
    vi.mocked(loadSettings).mockResolvedValue({
      language: "en",
      theme: "system",
      disclaimerAccepted: true,
      cveOnlineLookup: true,
      nvdApiKey: "",
      hideOnClose: true,
      autoUpdateCheck: true,
      alerts: { enabled: true, newDevices: true, newPorts: true, findings: true, failures: true },
    });
  });

  it("turns the automatic online lookup off", async () => {
    const user = userEvent.setup();
    renderCard();
    const toggle = await screen.findByRole("checkbox", { name: /Look up vulnerabilities online/ });
    await vi.waitFor(() => expect(toggle).toBeEnabled());
    expect(toggle).toBeChecked();
    await user.click(toggle);
    expect(saveSetting).toHaveBeenCalledWith("cveOnlineLookup", false);
  });

  it("saves a trimmed API key as a password field", async () => {
    const user = userEvent.setup();
    renderCard();
    const input = await screen.findByLabelText("NVD API key (optional)");
    expect(input).toHaveAttribute("type", "password");
    await vi.waitFor(() => expect(input).toBeEnabled());
    await user.type(input, "  my-key  ");
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(saveSetting).toHaveBeenCalledWith("nvdApiKey", "my-key");
    expect(await screen.findByText("Saved.")).toBeInTheDocument();
  });

  it("names the NVD in the attribution", async () => {
    renderCard();
    expect(await screen.findByText(/not endorsed or certified by the NVD/)).toBeInTheDocument();
  });
});
