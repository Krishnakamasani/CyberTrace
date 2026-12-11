# ThreatNexus Frontend — Architecture & Engineering Decisions

## 1. Resolved Package Versions (`package.json`)

Installed cleanly via `npm install` (no `--force` flags):

- `react`: `^19.3.1`
- `react-dom`: `^19.3.1`
- `vite`: `^8.4.2`
- `@vitejs/plugin-react`: `^6.3.1`
- `tailwindcss`: `^4.3.5`
- `@tailwindcss/vite`: `^4.3.5`
- `react-router-dom`: `^7.18.7`
- `axios`: `^1.22.0`
- `recharts`: `^3.11.3`
- `@xyflow/react`: `^13.1.0`
- `lucide-react`: `^1.90.0`
- `jspdf`: `^4.2.1`
- `jspdf-autotable`: `^5.0.9`
- `vitest`: `^5.1.2`
- `@testing-library/react`: `^16.3.3`
- `@testing-library/jest-dom`: `^8.0.0`
- `@testing-library/dom`: `^10.0.0`
- `jsdom`: `^31.2.0`
- `eslint`: `^10.16.0`
- `@eslint/js`: `^10.0.1`
- `eslint-plugin-react-hooks`: `^7.1.1`

## 2. Key Technical Decisions

1. **Tailwind CSS v4 Token Architecture (`@theme inline` + CSS variables):**
   - Configured `@tailwindcss/vite` in `vite.config.js` and defined all design tokens in `src/index.css` under `:root[data-theme="dark"]` and `:root[data-theme="dim"]` mapped through `@theme inline`.
   - Components reference semantic utility classes (`bg-bg-card`, `text-text-primary`, `border-border`) and CSS variables (`var(--tn-accent-primary)`) rather than raw hex values, enabling instant `dark` / `dim` / `system` theme switching.
2. **Mock-First Service Layer (`services/index.js`):**
   - Pages import exclusively from `src/services` (never from `src/data`).
   - `mockServices.js` simulates async network latency (250–650 ms), supports a persistent `?mockError=1` / Settings error-simulation toggle, and mirrors the future FastAPI + PostgreSQL DTOs.
3. **Deterministic PRNG (`mulberry32`) & Canonical Scenario (`data/scenario.js`):**
   - All time-series charts and supporting records are seeded deterministically so reloads produce identical numbers, and `185.234.72.19` (`87 CRITICAL`), `INC-2026-0042`, `FINANCE-WKS-07`, `analyst01`, `T1071.001`, and `network_capture.pcap` remain consistent across every route.
4. **Tunable `[ASSUMPTION]` Defaults:**
   - All tunable scoring parameters (`HALF_LIFE_DAYS.url`, `HALF_LIFE_DAYS.email`, `ASSET.alpha`, `ASSET.hostsRef`, `EWMA.beta`, `EWMA.tauZ`, `GRAPH.gamma`) are centralized in `src/config/scoringConfig.js`.
5. **Cleanup of Legacy Empty Stubs:**
   - Removed the repository's initial 68-byte placeholder files in the flat `src/components/`, `src/hooks/`, `src/services/`, `src/styles/`, and `src/utils/` folders in favor of the modular v2 directory layout (`components/{layout,common,badges,charts,graphs}`, `utils/{scoring,ioc,crypto,pdf}`, `routes/`, `config/`, `data/`).
