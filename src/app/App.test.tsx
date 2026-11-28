import { QueryClient } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { createMemoryRouter } from "react-router";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { App } from "@/app/App";
import { routes } from "@/app/routes";
import { useUiStore } from "@/app/ui-store";
import i18n from "@/i18n";
import { saveSetting } from "@/lib/settings";

// The real modules talk to the Tauri backend, which does not exist in jsdom.
vi.mock("@/lib/bindings", () => ({
  commands: {
    getAppInfo: vi.fn().mockResolvedValue({
      version: "0.1.0",
      os: "windows",
      privilegeMode: "standard",
    }),
    listInterfaces: vi.fn().mockResolvedValue([]),
    listScans: vi.fn().mockResolvedValue([]),
  },
}));

vi.mock("@/lib/settings", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/settings")>()),
  loadSettings: vi.fn().mockResolvedValue({ language: "cs", disclaimerAccepted: false }),
  saveSetting: vi.fn().mockResolvedValue(undefined),
}));

function renderApp(path = "/") {
  const router = createMemoryRouter(routes, { initialEntries: [path] });
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<App router={router} queryClient={queryClient} />);
}

describe("App", () => {
  beforeEach(async () => {
    vi.mocked(saveSetting).mockClear();
    useUiStore.setState({ language: "cs", disclaimerAccepted: null });
    await i18n.changeLanguage("cs");
  });

  it("shows the first-run notice and records acceptance", async () => {
    const user = userEvent.setup();
    renderApp();

    const accept = await screen.findByRole("button", { name: "Rozumím" });
    await user.click(accept);

    expect(saveSetting).toHaveBeenCalledWith("disclaimerAccepted", true);
    expect(screen.queryByRole("button", { name: "Rozumím" })).not.toBeInTheDocument();
  });

  it("renders Czech navigation and the My network screen", async () => {
    const user = userEvent.setup();
    renderApp();
    // The modal notice hides the rest of the page from assistive tech until accepted.
    await user.click(await screen.findByRole("button", { name: "Rozumím" }));

    expect(await screen.findByRole("heading", { name: "Moje síť" })).toBeInTheDocument();
    expect(await screen.findByTestId("app-footer")).toHaveTextContent("NetScope 0.1.0");
    expect(screen.getByRole("link", { name: "Zařízení" })).toBeInTheDocument();
  });

  it("switches the UI to English and persists the choice", async () => {
    const user = userEvent.setup();
    renderApp();
    await user.click(await screen.findByRole("button", { name: "Rozumím" }));

    await user.click(screen.getAllByRole("button", { name: "EN" })[0]);

    expect(await screen.findByRole("heading", { name: "My network" })).toBeInTheDocument();
    expect(saveSetting).toHaveBeenCalledWith("language", "en");
  });

  it("shows the Reports screen with a hint when nothing was scanned yet", async () => {
    renderApp("/reports");

    expect(await screen.findByRole("heading", { name: "Reporty" })).toBeInTheDocument();
    expect(await screen.findByText("Zatím není z čeho vytvořit report")).toBeInTheDocument();
  });
});
