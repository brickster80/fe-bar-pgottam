// Exposes the signed-in Databricks Apps user via the platform-injected headers.
// Used by the Genie panel to show who is signed in and to disclose that Genie
// queries run as the app's service principal (no user_api_scopes wired).

import { Application } from 'express';

interface AppKitWithServer {
  server: { extend(fn: (app: Application) => void): void };
}

export function setupWhoamiRoutes(appkit: AppKitWithServer) {
  appkit.server.extend((app) => {
    app.get('/api/whoami', (req, res) => {
      const email =
        (req.headers['x-forwarded-email'] as string) ||
        (req.headers['x-forwarded-user'] as string) ||
        null;
      res.json({ email, executionIdentity: 'service_principal' });
    });
  });
}
