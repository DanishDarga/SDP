import React, { useEffect, useState } from 'react'
import { Users, Server } from 'lucide-react'
import { getDashboardStats } from '../services/api'

function UEBA() {
  const [stats, setStats] = useState(null)

  useEffect(() => {
    async function loadStats() {
      const data = await getDashboardStats()
      if (data) {
        setStats(data)
      }
    }
    loadStats()
    
    const interval = setInterval(loadStats, 5000)
    return () => clearInterval(interval)
  }, [])

  const userRiskProfiles = stats && stats.user_risk_profiles ? stats.user_risk_profiles : []
  const riskyResources = stats && stats.risky_resources ? stats.risky_resources : []

  return (
    <div className="ueba-layout" style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
      {/* Header */}
      <div style={{ marginBottom: '10px' }}>
        <h1 style={{ fontSize: '1.5rem', fontWeight: '700', color: '#fff', fontFamily: "'Outfit', sans-serif" }}>
          User & Entity Behavior Analytics (UEBA)
        </h1>
        <span style={{ fontSize: '0.85rem', color: 'hsl(var(--text-secondary))' }}>
          Review user accounts and systems associated with security alerts.
        </span>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr', gap: '20px', alignItems: 'start' }}>
        <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
          
          {/* User Risk Indexes */}
          <div className="glass-panel simulator-card" style={{ padding: '20px' }}>
            <h3 className="card-title" style={{ margin: 0, marginBottom: '16px' }}>
              <Users size={18} className="card-icon" /> User Risk Indexes
            </h3>
            
            <div className="table-responsive">
              <table className="sources-table">
                <thead>
                  <tr>
                    <th>Identity</th>
                    <th>Group / Dept</th>
                    <th>Risk Index</th>
                    <th style={{ textAlign: 'right' }}>Security Status</th>
                  </tr>
                </thead>
                <tbody>
                  {userRiskProfiles.map((profile) => (
                    <tr key={profile.id} className="alert-row">
                      <td className="ip-cell" style={{ color: '#fff' }}>{profile.id}</td>
                      <td className="source-cell">{profile.department}</td>
                      <td>
                        <span className={`severity-tag label-${profile.severity}`} style={{ fontWeight: '700' }}>
                          Score: {profile.riskScore}%
                        </span>
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        <span style={{ 
                          fontSize: '0.75rem', 
                          fontWeight: '600', 
                          color: profile.severity === 'critical' ? 'hsl(var(--sev-critical))' : 
                                 profile.severity === 'high' ? 'hsl(var(--sev-high))' : 
                                 profile.severity === 'medium' ? 'hsl(var(--sev-medium))' : 'hsl(var(--sev-low))'
                        }}>
                          {profile.status}
                        </span>
                      </td>
                    </tr>
                  ))}
                  {userRiskProfiles.length === 0 && (
                    <tr>
                      <td colSpan="4" style={{ textAlign: 'center', color: 'hsl(var(--text-muted))', padding: '20px' }}>
                        No user credential risks identified.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Highly Compromised Assets / Entities */}
          <div className="glass-panel simulator-card" style={{ padding: '20px' }}>
            <h3 className="card-title" style={{ margin: 0, marginBottom: '16px' }}>
              <Server size={18} className="card-icon" /> Highly Compromised Assets / Entities
            </h3>
            
            <div className="table-responsive">
              <table className="sources-table">
                <thead>
                  <tr>
                    <th>Asset Name</th>
                    <th>Identified Anomaly</th>
                    <th>Risk Index</th>
                    <th style={{ textAlign: 'right' }}>Owner</th>
                  </tr>
                </thead>
                <tbody>
                  {riskyResources.map((resource, idx) => (
                    <tr key={idx} className="alert-row">
                      <td className="ip-cell" style={{ color: '#fff', fontFamily: 'monospace' }}>{resource.host}</td>
                      <td className="source-cell">{resource.anomaly}</td>
                      <td>
                        <span className={`severity-tag label-${resource.severity}`} style={{ fontWeight: '700' }}>
                          Score: {resource.score}%
                        </span>
                      </td>
                      <td style={{ textAlign: 'right', color: 'hsl(var(--text-secondary))' }}>
                        {resource.owner}
                      </td>
                    </tr>
                  ))}
                  {riskyResources.length === 0 && (
                    <tr>
                      <td colSpan="4" style={{ textAlign: 'center', color: 'hsl(var(--text-muted))', padding: '20px' }}>
                        No assets flagged as compromised.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

        </div>
      </div>
    </div>
  )
}

export default UEBA
