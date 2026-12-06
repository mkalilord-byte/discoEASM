# discoEASM frontend

React + TypeScript + Vite dashboard.

```bash
cd discoEASM/frontend
npm install
VITE_API_URL=http://127.0.0.1:8000/api npm run dev
npm run build
```

Authentication uses short-lived bearer tokens held in application memory (not localStorage). Configure the API URL for the environment. The UI currently covers account registration/login, asset inventory and scan history; finding detail views and administrative user management are follow-up work.
