import React from "react";
import ReactDOM from "react-dom/client";

import "@/i18n";
import "./index.css";

import { App } from "@/app/App";
import { applyCachedTheme } from "@/lib/theme";

// Before the first render, so a dark window does not flash light while settings load.
applyCachedTheme();

const root = document.getElementById("root");
if (!root) {
  throw new Error("Root element #root not found");
}

ReactDOM.createRoot(root).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
