import { useEffect, useMemo, useState } from 'react';
import {
  Card,
  CardContent,
  Tabs,
  TabsList,
  TabsTrigger,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  Input,
  Button,
  Skeleton,
  Alert,
  AlertTitle,
  AlertDescription,
  Empty,
  EmptyHeader,
  EmptyTitle,
  EmptyDescription,
  Badge,
} from '@databricks/appkit-ui/react';
import { AlertCircle, ChevronLeft, ChevronRight, Search } from 'lucide-react';
import { CLASS_LABELS, fmtInt, fetchJson, type EventsPage as EventsPageResult } from '../lib/api';

const CLASSES = ['process', 'network', 'dns', 'file'] as const;
type EventClass = (typeof CLASSES)[number];
const PAGE_SIZE = 25;
const SKELETON_ROWS = ['s0', 's1', 's2', 's3', 's4', 's5', 's6', 's7'];

// Human column labels; falls back to the raw key when unmapped.
const COLUMN_LABELS: Record<string, string> = {
  time: 'Time',
  activity_name: 'Activity',
  severity: 'Severity',
  query_hostname: 'Query host',
  query_class: 'Query class',
  src_endpoint_ip: 'Source IP',
  src_endpoint_port: 'Src port',
  dst_endpoint_ip: 'Dest IP',
  dst_endpoint_port: 'Dst port',
  device_os_name: 'OS',
  device_agent_id: 'Agent',
  device_ip: 'Device IP',
  file_name: 'File',
  file_type: 'File type',
  file_hash_sha256: 'SHA-256',
  process_file_path: 'Process path',
  process_cmd_line: 'Command line',
  parent_process_name: 'Parent',
  process_user_uid: 'User',
  Mitre_mapping: 'MITRE',
};

function cellText(v: unknown): string {
  if (v == null) return '—';
  let s: string;
  if (typeof v === 'object') s = JSON.stringify(v);
  else if (typeof v === 'string') s = v;
  else if (typeof v === 'number' || typeof v === 'boolean') s = String(v);
  else s = JSON.stringify(v);
  return s.length === 0 ? '—' : s;
}

export function EventsPage() {
  const [cls, setCls] = useState<EventClass>('process');
  const [search, setSearch] = useState('');
  const [debounced, setDebounced] = useState('');
  const [offset, setOffset] = useState(0);
  const [result, setResult] = useState<EventsPageResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Debounce the search box.
  useEffect(() => {
    const t = setTimeout(() => setDebounced(search.trim()), 350);
    return () => clearTimeout(t);
  }, [search]);

  // Reset paging when the class or search term changes.
  useEffect(() => {
    setOffset(0);
  }, [cls, debounced]);

  useEffect(() => {
    const controller = new AbortController();
    const params = new URLSearchParams({ limit: String(PAGE_SIZE), offset: String(offset) });
    if (debounced) params.set('search', debounced);
    const run = async () => {
      setLoading(true);
      setError(null);
      try {
        const json = await fetchJson<EventsPageResult>(
          `/api/dashboard/events/${cls}?${params.toString()}`,
          controller.signal,
        );
        if (!controller.signal.aborted) setResult(json);
      } catch (err) {
        if (!controller.signal.aborted) setError((err as Error).message);
      } finally {
        if (!controller.signal.aborted) setLoading(false);
      }
    };
    void run();
    return () => controller.abort();
  }, [cls, debounced, offset]);

  const columns = useMemo(() => (result?.rows[0] ? Object.keys(result.rows[0]) : []), [result]);
  const total = result?.total ?? 0;
  const from = total === 0 ? 0 : offset + 1;
  const to = Math.min(offset + PAGE_SIZE, total);

  return (
    <div className="space-y-4 max-w-7xl mx-auto">
      <div>
        <h2 className="text-2xl font-bold text-foreground">Events Explorer</h2>
        <p className="text-sm text-muted-foreground mt-1">
          Browse raw OCSF events per class. Search filters the free-text fields; newest first.
        </p>
      </div>

      <Tabs value={cls} onValueChange={(v) => setCls(v as EventClass)}>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <TabsList>
            {CLASSES.map((c) => (
              <TabsTrigger key={c} value={c}>
                {CLASS_LABELS[c]}
              </TabsTrigger>
            ))}
          </TabsList>
          <div className="relative w-full sm:w-72">
            <Search className="absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={`Search ${CLASS_LABELS[cls].toLowerCase()}…`}
              className="pl-8"
            />
          </div>
        </div>
      </Tabs>

      <Card>
        <CardContent className="pt-6">
          {error ? (
            <Alert variant="destructive">
              <AlertCircle className="h-4 w-4" />
              <AlertTitle>Couldn&apos;t load events</AlertTitle>
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          ) : loading && !result ? (
            <div className="space-y-2">
              {SKELETON_ROWS.map((k) => (
                <Skeleton key={k} className="h-9 w-full" />
              ))}
            </div>
          ) : total === 0 ? (
            <Empty>
              <EmptyHeader>
                <EmptyTitle>No matching events</EmptyTitle>
                <EmptyDescription>
                  {debounced ? 'Try a different search term.' : 'This class has no events.'}
                </EmptyDescription>
              </EmptyHeader>
            </Empty>
          ) : (
            <>
              <div className="overflow-x-auto">
                <Table>
                  <TableHeader>
                    <TableRow>
                      {columns.map((col) => (
                        <TableHead key={col} className="whitespace-nowrap">
                          {COLUMN_LABELS[col] ?? col}
                        </TableHead>
                      ))}
                    </TableRow>
                  </TableHeader>
                  <TableBody className={loading ? 'opacity-50 transition-opacity' : ''}>
                    {result?.rows.map((row) => (
                      <TableRow key={`${offset}-${columns.map((c) => cellText(row[c])).join('|')}`}>
                        {columns.map((col) => {
                          const text = cellText(row[col]);
                          if (col === 'severity') {
                            return (
                              <TableCell key={col}>
                                <Badge variant="secondary">{text}</Badge>
                              </TableCell>
                            );
                          }
                          return (
                            <TableCell key={col} className="max-w-[280px] truncate" title={text}>
                              {text}
                            </TableCell>
                          );
                        })}
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>

              <div className="flex items-center justify-between pt-4">
                <p className="text-sm text-muted-foreground tabular-nums">
                  {fmtInt(from)}–{fmtInt(to)} of {fmtInt(total)}
                </p>
                <div className="flex gap-2">
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={offset === 0 || loading}
                    onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
                  >
                    <ChevronLeft className="h-4 w-4" /> Prev
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={to >= total || loading}
                    onClick={() => setOffset(offset + PAGE_SIZE)}
                  >
                    Next <ChevronRight className="h-4 w-4" />
                  </Button>
                </div>
              </div>
            </>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
