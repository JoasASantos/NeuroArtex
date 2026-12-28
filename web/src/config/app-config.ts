import { t } from "@/i18n";

import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "NeuroArtex",
  version: packageJson.version,
  copyright: `© ${currentYear}, NeuroArtex.`,
  meta: {
    title: t("NeuroArtex — Autonomous Red Team & Penetration Testing Console"),
    description: t("Next-gen autonomous red team platform with C2 integration, mobile pentest, worker orchestration, and multi-agent AI"),
  },
};
