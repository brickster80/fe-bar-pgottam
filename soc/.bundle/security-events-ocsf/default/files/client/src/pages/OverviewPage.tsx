import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  CardDescription,
  Skeleton,
  Alert,
  AlertTitle,
  AlertDescription,
  Empty,
  EmptyHeader,
  EmptyTitle,
  EmptyDescription,
  BarChart,
  LineChart,
  PieChart,
  Badge,
} from '@databricks/appkit-ui/react';
import { AlertCircle, Activity, MonitorSmartphone, ShieldAlert, Database } from 'lucide-react';
import {
  useApi,
  fmtInt,
  CLASS_LABELS,
  type Summary,
  type TimelinePoint,
  type MitreRow,
  type DeviceBreakdown,
} from '../lib/api';

function KpiCard({
  label,
  value,
  sub,
  icon,
  loading,
}: {
  label: string;
  value: string;
  sub?: string;
  icon: React.ReactNode;
  loading?: boolean;
}) {
  return (
    <Card>
      <CardContent className="pt-6">
        <div className="flex items-start justify-between">
          <div>
            <p className="text-sm font-medium text-muted-foreground">{label}</p>
            {loading ? (
              <Skeleton className="h-8 w-24 mt-2" />
            ) : (
              <p className="text-3xl font-bold text-foreground mt-1 tabular-nums">{value}</p>
            )}
            {sub && !loading && <p className="text-xs text-muted-foreground mt-1">{sub}</p>}
          </div>
          <div className="text-muted-foreground">{icon}</div>
        </div>
      </CardContent>
    </Card>
  );
}

function SectionError({ message }: { message: string }) {
  return (
    <Alert variant="destructive">
      <AlertCircle className="h-4 w-4" />
      <AlertTitle>Couldn&apos;t load this panel</AlertTitle>
      <AlertDescription>{message}</AlertDescription>
    </Alert>
  );
}

export function OverviewPage() {
  const summary = useApi<Summary>('/api/dashboard/summary');
  const timeline = useApi<TimelinePoint[]>('/api/dashboard/timeline');
  const mitre = useApi<MitreRow[]>('/api/dashboard/mitre');
  const devices = useApi<DeviceBreakdown>('/api/dashboard/devices');

  const s = summary.data;
  const win = s?.window;

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      {/* Header + freshness / source */}
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-2xl font-bold text-foreground">Security Events Overview</h2>
          <p className="text-sm text-muted-foreground mt-1">
            OCSF-normalized telemetry from CrowdStrike, served from Lakebase Postgres.
          </p>
        </div>
        <div className="flex flex-col items-end gap-1">
          <Badge variant="outline" className="gap-1">
            <Database className="h-3 w-3" /> Lakebase · events schema
          </Badge>
          {win?.first_seen && win?.last_seen && (
            <span className="text-xs text-muted-foreground">
              Window: {win.first_seen} → {win.last_seen}
            </span>
          )}
        </div>
      </div>

      {summary.error && <SectionError message={summary.error} />}

      {/* KPI row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <KpiCard
          label="Total events"
          value={fmtInt(s?.totalEvents)}
          sub="across 4 OCSF classes"
          icon={<Activity className="h-5 w-5" />}
          loading={summary.loading}
        />
        <KpiCard
          label="Endpoints observed"
          value={fmtInt(s?.devices)}
          sub="distinct device agents"
          icon={<MonitorSmartphone className="h-5 w-5" />}
          loading={summary.loading}
        />
        <KpiCard
          label="MITRE techniques"
          value={fmtInt(s?.mitreTechniques)}
          sub="distinct ATT&CK techniques"
          icon={<ShieldAlert className="h-5 w-5" />}
          loading={summary.loading}
        />
        <KpiCard
          label="Process events"
          value={fmtInt(s?.byClass.find((c) => c.event_class === 'process')?.events)}
          sub="largest event class"
          icon={<Activity className="h-5 w-5" />}
          loading={summary.loading}
        />
      </div>

      {/* Timeline + class distribution */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Event volume over time</CardTitle>
            <CardDescription>Daily events by OCSF class</CardDescription>
          </CardHeader>
          <CardContent>
            {timeline.loading ? (
              <Skeleton className="h-[300px] w-full" />
            ) : timeline.error ? (
              <SectionError message={timeline.error} />
            ) : !timeline.data || timeline.data.length === 0 ? (
              <Empty>
                <EmptyHeader>
                  <EmptyTitle>No time-series data</EmptyTitle>
                  <EmptyDescription>No timestamped events were found.</EmptyDescription>
                </EmptyHeader>
              </Empty>
            ) : (
              <LineChart
                data={timeline.data}
                xKey="day"
                yKey={['process', 'network', 'dns', 'file']}
                colorPalette="categorical"
                showLegend
                height={300}
                ariaLabel="Daily event volume by OCSF class"
              />
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Events by class</CardTitle>
            <CardDescription>Share of total volume</CardDescription>
          </CardHeader>
          <CardContent>
            {summary.loading ? (
              <Skeleton className="h-[300px] w-full" />
            ) : !s || s.byClass.length === 0 ? (
              <Empty>
                <EmptyHeader>
                  <EmptyTitle>No events</EmptyTitle>
                </EmptyHeader>
              </Empty>
            ) : (
              <PieChart
                data={s.byClass.map((c) => ({
                  name: CLASS_LABELS[c.event_class] ?? c.event_class,
                  value: c.events,
                }))}
                xKey="name"
                yKey="value"
                colorPalette="categorical"
                innerRadius={55}
                showLegend
                height={300}
                ariaLabel="Events by OCSF class"
              />
            )}
          </CardContent>
        </Card>
      </div>

      {/* MITRE + OS/parent process */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Card>
          <CardHeader>
            <CardTitle>Top MITRE ATT&amp;CK techniques</CardTitle>
            <CardDescription>By mapped event count (process &amp; file)</CardDescription>
          </CardHeader>
          <CardContent>
            {mitre.loading ? (
              <Skeleton className="h-[320px] w-full" />
            ) : mitre.error ? (
              <SectionError message={mitre.error} />
            ) : !mitre.data || mitre.data.length === 0 ? (
              <Empty>
                <EmptyHeader>
                  <EmptyTitle>No MITRE mappings</EmptyTitle>
                  <EmptyDescription>No classified techniques were found.</EmptyDescription>
                </EmptyHeader>
              </Empty>
            ) : (
              <BarChart
                data={mitre.data}
                xKey="technique"
                yKey="events"
                orientation="horizontal"
                colorPalette="sequential"
                height={320}
                ariaLabel="Top MITRE techniques by event count"
              />
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Top parent processes</CardTitle>
            <CardDescription>Process-activity events by parent</CardDescription>
          </CardHeader>
          <CardContent>
            {devices.loading ? (
              <Skeleton className="h-[320px] w-full" />
            ) : devices.error ? (
              <SectionError message={devices.error} />
            ) : !devices.data || devices.data.parents.length === 0 ? (
              <Empty>
                <EmptyHeader>
                  <EmptyTitle>No process data</EmptyTitle>
                </EmptyHeader>
              </Empty>
            ) : (
              <BarChart
                data={devices.data.parents}
                xKey="parent"
                yKey="events"
                orientation="horizontal"
                colorPalette="categorical"
                height={320}
                ariaLabel="Top parent processes by event count"
              />
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
