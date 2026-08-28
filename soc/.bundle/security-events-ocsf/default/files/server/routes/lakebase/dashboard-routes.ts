// Read-only dashboard API over the Lakebase `events` schema (OCSF / CrowdStrike).
//
// The four synced tables live in schema `events`:
//   ocsf_dns_activity_synced, ocsf_file_activity_synced,
//   ocsf_network_activity_synced, ocsf_process_activity_synced
//
// These are Lakebase synced tables owned by the project owner. The app's
// service principal is granted SELECT on them at deploy time (see README).
// All routes are strictly read-only.

import { Application, Request } from 'express';

interface AppKitWithLakebase {
  lakebase: {
    query(text: string, params?: unknown[]): Promise<{ rows: Record<string, unknown>[] }>;
  };
  server: {
    extend(fn: (app: Application) => void): void;
  };
}

// Whitelisted event classes → their table. Guards against SQL injection on the
// :class path segment; only these fixed identifiers are ever interpolated.
const CLASS_TABLES: Record<string, string> = {
  dns: 'events.ocsf_dns_activity_synced',
  file: 'events.ocsf_file_activity_synced',
  network: 'events.ocsf_network_activity_synced',
  process: 'events.ocsf_process_activity_synced',
};

// Columns safe to expose per class for the row explorer (also fixed identifiers).
const CLASS_COLUMNS: Record<string, string[]> = {
  dns: ['time', 'activity_name', 'severity', 'query_hostname', 'query_class', 'src_endpoint_ip', 'device_os_name', 'device_agent_id'],
  file: ['time', 'activity_name', 'severity', 'file_name', 'file_type', 'file_hash_sha256', 'device_ip', 'device_os_name', '"Mitre_mapping"'],
  network: ['time', 'activity_name', 'severity', 'src_endpoint_ip', 'src_endpoint_port', 'dst_endpoint_ip', 'dst_endpoint_port', 'device_os_name'],
  process: ['time', 'activity_name', 'severity', 'process_file_path', 'process_cmd_line', 'parent_process_name', 'process_user_uid', 'device_os_name', '"Mitre_mapping"'],
};

// Express query params can be string | string[] | ParsedQs | ParsedQs[].
// Coerce to a plain string (first element of arrays), else the fallback.
function queryString(value: unknown, fallback: string): string {
  if (typeof value === 'string') return value;
  if (Array.isArray(value) && typeof value[0] === 'string') return value[0];
  return fallback;
}

function isReady(appkit: AppKitWithLakebase): Promise<boolean> {
  return appkit.lakebase
    .query(`SELECT 1 FROM information_schema.tables WHERE table_schema = 'events' LIMIT 1`)
    .then((r) => r.rows.length > 0)
    .catch(() => false);
}

export function setupDashboardRoutes(appkit: AppKitWithLakebase) {
  appkit.server.extend((app) => {
    // ---- Health / readiness -------------------------------------------------
    app.get('/api/dashboard/health', async (_req, res) => {
      try {
        const ready = await isReady(appkit);
        res.json({ ready });
      } catch (err) {
        res.status(500).json({ ready: false, error: (err as Error).message });
      }
    });

    // ---- Top-line KPIs ------------------------------------------------------
    app.get('/api/dashboard/summary', async (_req, res) => {
      try {
        const totals = await appkit.lakebase.query(`
          SELECT 'dns'     AS event_class, COUNT(*)::int AS events, COUNT(DISTINCT device_agent_id)::int AS devices FROM events.ocsf_dns_activity_synced
          UNION ALL
          SELECT 'file',    COUNT(*)::int, COUNT(DISTINCT device_agent_id)::int FROM events.ocsf_file_activity_synced
          UNION ALL
          SELECT 'network', COUNT(*)::int, COUNT(DISTINCT device_agent_id)::int FROM events.ocsf_network_activity_synced
          UNION ALL
          SELECT 'process', COUNT(*)::int, COUNT(DISTINCT device_agent_id)::int FROM events.ocsf_process_activity_synced
        `);

        // MITRE techniques observed (process + file tables carry the mapping).
        const mitre = await appkit.lakebase.query(`
          SELECT COUNT(DISTINCT technique)::int AS techniques FROM (
            SELECT "Mitre_mapping" AS technique FROM events.ocsf_process_activity_synced
            UNION
            SELECT "Mitre_mapping" FROM events.ocsf_file_activity_synced
          ) t
          WHERE technique IS NOT NULL AND technique <> '' AND technique <> 'Unclassified'
        `);

        // Distinct devices across all classes, and overall time window.
        const devices = await appkit.lakebase.query(`
          SELECT COUNT(DISTINCT device_agent_id)::int AS devices FROM (
            SELECT device_agent_id FROM events.ocsf_dns_activity_synced
            UNION SELECT device_agent_id FROM events.ocsf_file_activity_synced
            UNION SELECT device_agent_id FROM events.ocsf_network_activity_synced
            UNION SELECT device_agent_id FROM events.ocsf_process_activity_synced
          ) d WHERE device_agent_id IS NOT NULL
        `);

        const window = await appkit.lakebase.query(`
          SELECT MIN(t) AS first_seen, MAX(t) AS last_seen FROM (
            SELECT time AS t FROM events.ocsf_dns_activity_synced
            UNION ALL SELECT time FROM events.ocsf_file_activity_synced
            UNION ALL SELECT time FROM events.ocsf_network_activity_synced
            UNION ALL SELECT time FROM events.ocsf_process_activity_synced
          ) w WHERE t IS NOT NULL
        `);

        const byClass = totals.rows;
        const totalEvents = byClass.reduce((s, r) => s + Number(r.events ?? 0), 0);

        res.json({
          totalEvents,
          byClass,
          devices: Number(devices.rows[0]?.devices ?? 0),
          mitreTechniques: Number(mitre.rows[0]?.techniques ?? 0),
          window: window.rows[0] ?? { first_seen: null, last_seen: null },
        });
      } catch (err) {
        console.error('[dashboard] summary failed:', err);
        res.status(500).json({ error: 'Failed to load summary' });
      }
    });

    // ---- Events per day (timeline), all classes stacked --------------------
    app.get('/api/dashboard/timeline', async (_req, res) => {
      try {
        const result = await appkit.lakebase.query(`
          SELECT day::text AS day,
                 SUM(CASE WHEN event_class = 'dns'     THEN c ELSE 0 END)::int AS dns,
                 SUM(CASE WHEN event_class = 'file'    THEN c ELSE 0 END)::int AS file,
                 SUM(CASE WHEN event_class = 'network' THEN c ELSE 0 END)::int AS network,
                 SUM(CASE WHEN event_class = 'process' THEN c ELSE 0 END)::int AS process
          FROM (
            SELECT 'dns'     AS event_class, LEFT(time, 10) AS day, COUNT(*) AS c FROM events.ocsf_dns_activity_synced     WHERE time IS NOT NULL GROUP BY LEFT(time, 10)
            UNION ALL
            SELECT 'file',    LEFT(time, 10), COUNT(*) FROM events.ocsf_file_activity_synced    WHERE time IS NOT NULL GROUP BY LEFT(time, 10)
            UNION ALL
            SELECT 'network', LEFT(time, 10), COUNT(*) FROM events.ocsf_network_activity_synced WHERE time IS NOT NULL GROUP BY LEFT(time, 10)
            UNION ALL
            SELECT 'process', LEFT(time, 10), COUNT(*) FROM events.ocsf_process_activity_synced WHERE time IS NOT NULL GROUP BY LEFT(time, 10)
          ) t
          GROUP BY day
          ORDER BY day
        `);
        res.json(result.rows);
      } catch (err) {
        console.error('[dashboard] timeline failed:', err);
        res.status(500).json({ error: 'Failed to load timeline' });
      }
    });

    // ---- Top MITRE ATT&CK techniques ---------------------------------------
    app.get('/api/dashboard/mitre', async (_req, res) => {
      try {
        const result = await appkit.lakebase.query(`
          SELECT technique, COUNT(*)::int AS events FROM (
            SELECT "Mitre_mapping" AS technique FROM events.ocsf_process_activity_synced
            UNION ALL
            SELECT "Mitre_mapping" FROM events.ocsf_file_activity_synced
          ) t
          WHERE technique IS NOT NULL AND technique <> '' AND technique <> 'Unclassified'
          GROUP BY technique
          ORDER BY events DESC
          LIMIT 10
        `);
        res.json(result.rows);
      } catch (err) {
        console.error('[dashboard] mitre failed:', err);
        res.status(500).json({ error: 'Failed to load MITRE breakdown' });
      }
    });

    // ---- Endpoint / OS distribution ----------------------------------------
    app.get('/api/dashboard/devices', async (_req, res) => {
      try {
        const os = await appkit.lakebase.query(`
          SELECT COALESCE(NULLIF(device_os_name, ''), 'Unknown') AS os, COUNT(*)::int AS events FROM (
            SELECT device_os_name FROM events.ocsf_process_activity_synced
            UNION ALL SELECT device_os_name FROM events.ocsf_network_activity_synced
            UNION ALL SELECT device_os_name FROM events.ocsf_file_activity_synced
            UNION ALL SELECT device_os_name FROM events.ocsf_dns_activity_synced
          ) t
          GROUP BY 1 ORDER BY events DESC
        `);
        const parents = await appkit.lakebase.query(`
          SELECT COALESCE(NULLIF(parent_process_name, ''), '(none)') AS parent, COUNT(*)::int AS events
          FROM events.ocsf_process_activity_synced
          GROUP BY 1 ORDER BY events DESC LIMIT 8
        `);
        res.json({ os: os.rows, parents: parents.rows });
      } catch (err) {
        console.error('[dashboard] devices failed:', err);
        res.status(500).json({ error: 'Failed to load device breakdown' });
      }
    });

    // ---- Paginated row explorer per class ----------------------------------
    app.get('/api/dashboard/events/:class', async (req: Request, res) => {
      const cls = String(req.params.class);
      const table = CLASS_TABLES[cls];
      const cols = CLASS_COLUMNS[cls];
      if (!table || !cols) {
        res.status(404).json({ error: 'Unknown event class' });
        return;
      }
      // Parse + clamp pagination from the (untrusted) query string.
      const limit = Math.min(Math.max(parseInt(queryString(req.query.limit, '25'), 10) || 25, 1), 200);
      const offset = Math.max(parseInt(queryString(req.query.offset, '0'), 10) || 0, 0);
      const search = queryString(req.query.search, '').trim();

      try {
        const selectList = cols.join(', ');
        const params: unknown[] = [];
        let where = '';
        if (search) {
          // Search the free-text columns available on this class.
          const searchable = cols.filter((c) => !['time', 'severity'].includes(c.replace(/"/g, '')));
          const clauses = searchable.map((c) => {
            params.push(`%${search}%`);
            return `CAST(${c} AS TEXT) ILIKE $${params.length}`;
          });
          if (clauses.length) where = `WHERE ${clauses.join(' OR ')}`;
        }

        const countRes = await appkit.lakebase.query(`SELECT COUNT(*)::int AS total FROM ${table} ${where}`, params);
        const total = Number(countRes.rows[0]?.total ?? 0);

        params.push(limit, offset);
        const rows = await appkit.lakebase.query(
          `SELECT ${selectList} FROM ${table} ${where} ORDER BY time DESC NULLS LAST LIMIT $${params.length - 1} OFFSET $${params.length}`,
          params,
        );
        res.json({ total, limit, offset, rows: rows.rows });
      } catch (err) {
        console.error(`[dashboard] events/${cls} failed:`, err);
        res.status(500).json({ error: 'Failed to load events' });
      }
    });
  });
}
