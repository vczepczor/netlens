import "i18next";

import type cs from "./cs.json";

// Type-check translation keys against the Czech (primary) resource file.
declare module "i18next" {
  interface CustomTypeOptions {
    defaultNS: "translation";
    resources: {
      translation: typeof cs;
    };
  }
}
