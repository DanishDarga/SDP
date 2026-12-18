import React from 'react'
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  Cell
} from 'recharts'

function ThreatIntelligencePanel({ stats }) {
  const sourceActivity = stats?.source_activity || []
  const targetedPorts = stats?.targeted_ports || []

  return (
    <div className="threat-intelligence-container" style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      <div className="threat-intelligence-grid-row">
        <div className="sources-card glass-panel threat-sources-container">
          <div className="card-title-header">
            <h3>Observed Source Activity</h3>
          </div>

          <div className="table-responsive" style={{ maxHeight: '280px', overflowY: 'auto' }}>
            <table className="sources-table">
              <thead>
                <tr>
                  <th>Recorded source IP</th>
                  <th>Events</th>
                  <th>Linked alerts</th>
                  <th>Highest alert severity</th>
                </tr>
              </thead>
              <tbody>
                {sourceActivity.map((source, idx) => (
                  <tr key={`${source.ip}-${idx}`}>
                    <td className="ip-cell">{source.ip}</td>
                    <td className="event-count-cell">{source.events}</td>
                    <td>{source.alert_count}</td>
                    <td>{source.highest_alert_severity ? (
                      <span className={`severity-tag label-${source.highest_alert_severity.toLowerCase()}`}>
                        {source.highest_alert_severity}
                      </span>
                    ) : 'No linked alert'}</td>
                  </tr>
                ))}
                {sourceActivity.length === 0 && (
                  <tr>
                    <td colSpan="4" style={{ textAlign: 'center', color: 'hsl(var(--text-muted))', padding: '20px' }}>
                      No source IPs have been recorded in the selected interval.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <div className="threat-intelligence-grid-row">
        <div className="chart-container glass-panel" style={{ flex: 1, padding: '20px', minHeight: '300px' }}>
          <div className="card-title-header" style={{ marginBottom: '16px' }}>
            <h3>Observed Destination Ports</h3>
          </div>
          <div style={{ width: '100%', height: '220px' }}>
            {targetedPorts.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={targetedPorts} layout="vertical" margin={{ left: 10, right: 10, top: 10, bottom: 10 }}>
                  <XAxis type="number" stroke="rgba(255,255,255,0.4)" fontSize={10} />
                  <YAxis dataKey="name" type="category" stroke="rgba(255,255,255,0.4)" fontSize={10} width={80} />
                  <Tooltip
                    contentStyle={{ backgroundColor: 'rgba(15, 19, 34, 0.95)', borderColor: 'rgba(34, 42, 76, 0.8)', color: '#fff' }}
                    itemStyle={{ color: '#fff' }}
                  />
                  <Bar dataKey="value" radius={[0, 4, 4, 0]} barSize={12}>
                    {targetedPorts.map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={entry.color} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', height: '100%', color: 'hsl(var(--text-muted))' }}>
                No targeted port activity recorded.
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}

export default ThreatIntelligencePanel
