import { useEffect, useState } from 'react'
import { ChevronLeft, ChevronRight, RefreshCw } from 'lucide-react'
import { getSecurityLogs } from '../services/api'

const PAGE_SIZE = 50

const SEVERITY_COLORS = {
  INFO: '#93c5fd',
  WARNING: '#fbbf24',
  ERROR: '#fb923c',
  CRITICAL: '#f87171'
}

function formatTimestamp(value) {
  if (!value) return 'Unknown time'
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString()
}

function formatEndpoint(ip, port) {
  if (!ip) return 'Unknown'
  return port ? `${ip}:${port}` : ip
}

function SecurityLogsPage() {
  const [page, setPage] = useState({ items: [], total: 0, limit: PAGE_SIZE, offset: 0 })
  const [searchText, setSearchText] = useState('')
  const [search, setSearch] = useState('')
  const [eventType, setEventType] = useState('')
  const [severity, setSeverity] = useState('')
  const [offset, setOffset] = useState(0)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [refreshKey, setRefreshKey] = useState(0)

  useEffect(() => {
    const timeout = setTimeout(() => {
      setSearch(searchText.trim())
      setOffset(0)
    }, 250)
    return () => clearTimeout(timeout)
  }, [searchText])

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    setError('')

    getSecurityLogs({ search, eventType, severity, limit: PAGE_SIZE, offset })
      .then((result) => {
        if (!cancelled) {
          setPage(result)
        }
      })
      .catch((loadError) => {
        if (!cancelled) setError(loadError.message)
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })

    return () => {
      cancelled = true
    }
  }, [search, eventType, severity, offset, refreshKey])

  const firstItem = page.total === 0 ? 0 : offset + 1
  const lastItem = Math.min(offset + page.items.length, page.total)

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <header style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'flex-end', gap: 12 }}>
        <div>
          <h1 style={{ color: '#fff', fontSize: '1.5rem', fontWeight: 700, margin: '0 0 6px' }}>Security Logs</h1>
          <span style={{ color: 'hsl(var(--text-secondary))', fontSize: '0.85rem' }}>
            Search stored events and inspect their linked alerts.
          </span>
        </div>
        <button
          type="button"
          className="grid-refresh-btn"
          onClick={() => setRefreshKey((current) => current + 1)}
          disabled={loading}
          style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}
        >
          <RefreshCw size={14} />
          Refresh
        </button>
      </header>

      <section className="glass-panel" style={{ padding: 16 }}>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10, alignItems: 'center' }}>
          <input
            type="search"
            className="search-input"
            aria-label="Search security logs"
            placeholder="Search message, payload, IP, or user"
            value={searchText}
            onChange={(event) => setSearchText(event.target.value)}
            style={{ flex: '1 1 260px', minWidth: 220 }}
          />
          <select
            aria-label="Filter by event type"
            value={eventType}
            onChange={(event) => {
              setEventType(event.target.value)
              setOffset(0)
            }}
            className="search-input"
            style={{ flex: '0 1 160px' }}
          >
            <option value="">All event types</option>
            <option value="auth">Authentication</option>
            <option value="firewall">Firewall</option>
            <option value="web">Web</option>
            <option value="system">System</option>
          </select>
          <select
            aria-label="Filter by log severity"
            value={severity}
            onChange={(event) => {
              setSeverity(event.target.value)
              setOffset(0)
            }}
            className="search-input"
            style={{ flex: '0 1 150px' }}
          >
            <option value="">All severities</option>
            <option value="INFO">Info</option>
            <option value="WARNING">Warning</option>
            <option value="ERROR">Error</option>
            <option value="CRITICAL">Critical</option>
          </select>
        </div>
      </section>

      {error && (
        <div role="alert" className="glass-panel" style={{ padding: 14, color: '#f87171' }}>
          Could not load security logs: {error}
        </div>
      )}

      <section className="glass-panel" style={{ padding: 0, overflow: 'hidden' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, padding: '14px 16px', borderBottom: '1px solid rgba(255,255,255,0.07)' }}>
          <span style={{ color: 'hsl(var(--text-secondary))', fontSize: '0.8rem' }}>
            {loading ? 'Loading logs…' : `Showing ${firstItem}–${lastItem} of ${page.total}`}
          </span>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <button
              type="button"
              className="grid-refresh-btn"
              aria-label="Previous logs page"
              disabled={loading || offset === 0}
              onClick={() => setOffset((current) => Math.max(0, current - PAGE_SIZE))}
              style={{ display: 'inline-flex', alignItems: 'center' }}
            >
              <ChevronLeft size={16} />
            </button>
            <button
              type="button"
              className="grid-refresh-btn"
              aria-label="Next logs page"
              disabled={loading || offset + PAGE_SIZE >= page.total}
              onClick={() => setOffset((current) => current + PAGE_SIZE)}
              style={{ display: 'inline-flex', alignItems: 'center' }}
            >
              <ChevronRight size={16} />
            </button>
          </div>
        </div>

        <div style={{ overflowX: 'auto' }}>
          <table style={{ width: '100%', minWidth: 760, borderCollapse: 'collapse', textAlign: 'left' }}>
            <thead>
              <tr style={{ color: 'hsl(var(--text-muted))', fontSize: '0.7rem', textTransform: 'uppercase' }}>
                {['Time', 'Severity', 'Type', 'Event', 'Source → Destination', 'Alerts'].map((heading) => (
                  <th key={heading} scope="col" style={{ padding: '12px 14px', borderBottom: '1px solid rgba(255,255,255,0.07)', whiteSpace: 'nowrap' }}>
                    {heading}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {!loading && !error && page.items.length === 0 && (
                <tr>
                  <td colSpan={6} style={{ padding: 28, textAlign: 'center', color: 'hsl(var(--text-secondary))' }}>
                    No stored logs match these filters.
                  </td>
                </tr>
              )}
              {page.items.map((log) => (
                <tr key={log.id} style={{ borderBottom: '1px solid rgba(255,255,255,0.05)', color: 'hsl(var(--text-secondary))', fontSize: '0.78rem' }}>
                  <td style={{ padding: '12px 14px', whiteSpace: 'nowrap' }}>{formatTimestamp(log.timestamp)}</td>
                  <td style={{ padding: '12px 14px', whiteSpace: 'nowrap', color: SEVERITY_COLORS[log.severity] || '#fff', fontWeight: 700 }}>
                    {log.severity}
                  </td>
                  <td style={{ padding: '12px 14px', whiteSpace: 'nowrap' }}>{log.event_type}</td>
                  <td style={{ padding: '12px 14px', color: '#fff', minWidth: 260, overflowWrap: 'anywhere' }}>{log.message}</td>
                  <td style={{ padding: '12px 14px', whiteSpace: 'nowrap' }}>
                    {formatEndpoint(log.source_ip, log.source_port)} → {formatEndpoint(log.destination_ip, log.destination_port)}
                  </td>
                  <td style={{ padding: '12px 14px', whiteSpace: 'nowrap' }}>
                    {log.alerts?.length ? `${log.alerts.length} linked` : 'None'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  )
}

export default SecurityLogsPage
