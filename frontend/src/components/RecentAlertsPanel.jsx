import React, { useCallback, useEffect, useState } from 'react'
import { ArrowUpRight, Bell, Clock3, RefreshCw } from 'lucide-react'
import { API_BASE_URL } from '../services/api'

function formatTimestamp(value) {
  if (!value) return 'Unknown time'
  const date = new Date(value)
  return Number.isNaN(date.getTime())
    ? 'Unknown time'
    : date.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' })
}

function RecentAlertsPanel({ onViewAll }) {
  const [alerts, setAlerts] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const loadRecentAlerts = useCallback(async () => {
    try {
      const response = await fetch(`${API_BASE_URL}/alerts?_t=${Date.now()}`)
      if (!response.ok) {
        throw new Error(`Could not load alerts (${response.status} ${response.statusText})`)
      }
      const data = await response.json()
      if (!Array.isArray(data)) {
        throw new Error('The alerts endpoint returned an unexpected response.')
      }
      setAlerts(data.slice(0, 6))
      setError('')
    } catch (loadError) {
      console.error('Failed to load dashboard alerts:', loadError)
      setError(loadError.message || 'Could not load recent alerts.')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadRecentAlerts()
    const interval = setInterval(loadRecentAlerts, 20000)
    return () => clearInterval(interval)
  }, [loadRecentAlerts])

  return (
    <section className="soc-recent-alerts">
      <div className="soc-panel-heading">
        <div className="soc-panel-title">
          <div className="soc-panel-icon"><Bell size={16} /></div>
          <div>
            <h2>Recent alerts</h2>
            <p>Latest detections from your security data</p>
          </div>
        </div>
        <button className="soc-view-all" onClick={onViewAll}>
          Open alert queue <ArrowUpRight size={15} />
        </button>
      </div>

      {loading ? (
        <div className="soc-alerts-message"><RefreshCw size={15} className="soc-spin" /> Loading recent alerts…</div>
      ) : error ? (
        <div className="soc-alerts-message soc-alerts-error">{error}</div>
      ) : alerts.length === 0 ? (
        <div className="soc-alerts-message">No alerts have been generated yet. Ingest events or run a simulator scenario to see detections here.</div>
      ) : (
        <div className="soc-alerts-table-wrap">
          <table className="soc-alerts-table">
            <thead>
              <tr>
                <th>DETECTION</th>
                <th>SEVERITY</th>
                <th>STATUS</th>
                <th>SOURCE IP</th>
                <th>TIME</th>
              </tr>
            </thead>
            <tbody>
              {alerts.map((alert) => (
                <tr key={alert.id}>
                  <td>
                    <span className="soc-alert-title">{alert.title || 'Untitled detection'}</span>
                    <span className="soc-alert-rule">{alert.rule_id || 'Detection rule'}</span>
                  </td>
                  <td>
                    <span className={`soc-severity-badge severity-${String(alert.severity || 'medium').toLowerCase()}`}>
                      {alert.severity || 'MEDIUM'}
                    </span>
                  </td>
                  <td><span className={`soc-alert-state state-${String(alert.status || 'new').toLowerCase()}`}>{alert.status || 'NEW'}</span></td>
                  <td className="soc-mono">{alert.trigger_log?.source_ip || '—'}</td>
                  <td><span className="soc-alert-time"><Clock3 size={13} />{formatTimestamp(alert.timestamp)}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}

export default RecentAlertsPanel
