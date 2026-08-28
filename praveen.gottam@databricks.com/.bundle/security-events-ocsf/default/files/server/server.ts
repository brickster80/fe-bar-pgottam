import { createApp, genie, lakebase, server } from '@databricks/appkit';
import { setupDashboardRoutes } from './routes/lakebase/dashboard-routes';
import { setupWhoamiRoutes } from './routes/whoami-routes';

createApp({
  plugins: [
    // Genie space "Security Events - OCSF & CrowdStrike" registered under the
    // `security` alias (must match the alias used by <GenieChat> on the client).
    genie({
      spaces: {
        security: process.env.DATABRICKS_GENIE_SPACE_ID ?? '',
      },
    }),
    lakebase(),
    server(),
  ],
  onPluginsReady(appkit) {
    setupDashboardRoutes(appkit);
    setupWhoamiRoutes(appkit);
  },
}).catch(console.error);
