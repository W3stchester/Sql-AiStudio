# Deploying SQL-Sniffer to Vercel

The repository now ships a zero-configuration Vercel setup: the React dashboard
is built to static assets and the detection API runs as a Python (Flask) serverless
function that loads the **real** trained model from `ml/artifacts/`.

## What was added

| File | Purpose |
| --- | --- |
| `main.py` | Flask entrypoint for Vercel. Replicates every endpoint of `backend/app.py` (health, model, scan, events, stats, reset) without the filesystem database. |
| `vercel.json` | Flask framework preset + build command (frontend → `public/`) + bundles `ml/artifacts/**` into the function. |
| `frontend/src/dashboard.css` | Dashboard scaled up ~18% (all sizes), design tokens unchanged. |
| `frontend/src/App.tsx` | Adds the Threat response section, attack-type filter chips and CSV export. |
| `frontend/src/components/Threat.tsx` | Security-posture gauge, live threat timeline, response playbook. |

`backend/` keeps working exactly as before for local use (`python backend/app.py`).

## Deploy (one click)

1. Open <https://vercel.com/new/clone?repository-url=https://github.com/W3stchester/SQL-Injection>
2. Pick a project name and press **Deploy**. Vercel detects the Flask preset,
   installs `requirements.txt`, builds the frontend and deploys.

## Deploy (CLI)

```bash
npm i -g vercel
vercel          # preview
vercel --prod   # production
```

## Serverless behaviour and limits

- **Browser history.** On Vercel, the detector returns a result to its caller
  without writing it to a function instance. The dashboard stores scans per
  browser and site, and calculates the log and charts from that same history.
  History survives reloads and page navigation. It is not shared between
  devices or browsers. The local Flask backend continues to use SQLite.
- **Real model, live inference.** `/api/scan` runs the actual logistic-regression
  model + vectorizer (`ml/artifacts/`), so risk scores match local runs.
- **Email alerts are disabled** in the serverless build. IP geolocation uses the
  datasets downloaded during each build and can supplement country with Vercel's
  city and region headers for the address Vercel observed.
- **Public dashboard URLs** always serve a fresh HTML entry point. Fingerprinted
  entry asset requests from an older page recover without a release parameter.
- **Model metrics** (`/api/model`, `/api/stats`) come from
  `ml/artifacts/metrics.json`, identical to the local deployment.

## Dashboard changes

- The dashboard and event log live at `/`, threat response and sources at
  `/threats/`, and model performance and preferences at `/settings/`.

- ~18% larger scale across the whole UI; colors, spacing rhythm and layout are
  untouched.
- New **Threat response** section: posture score (0-100 from flagged share,
  alerts and 6-hour surge), timeline of the latest suspicious events, and a
  per-attack-type response playbook.
- Event log gains attack-type filter chips and a **CSV export** button that
  downloads the currently filtered rows.

> Note: the committed `frontend/dist/` may lag behind the sources after this
> change. Vercel always builds fresh assets from source. For local serving via
> `backend/app.py`, run `cd frontend && npm install && npm run build` once.
