import React, { useEffect, useState } from 'react'
import { AlertTriangle, ArrowLeft, Check, Sparkles } from 'lucide-react'
import {
  analyzeAlert,
  createCase,
  deleteCase,
  getAlertDetails,
  getCaseById,
  linkAlertToCase,
  updateAlertStatus,
  updateCase
} from '../services/api'
import LogEvidenceCard from './LogEvidenceCard'

const ASSIGNEES = [
  'Unassigned',
  'alice.smith',
  'john.doe',
  'bob.johnson',
  'charlie.brown',
  'david.miller'
]

const STATUS_OPTIONS = [
  { value: 'NEW', label: 'Open' },
  { value: 'ACKNOWLEDGED', label: 'Acknowledged' },
  { value: 'RESOLVED', label: 'Resolved' },
  { value: 'FALSE_POSITIVE', label: 'False Positive' }
]

function AlertDetailField({ label, value }) {
  return (
    <div>
      <div style={{ color: 'hsl(var(--text-muted))', fontSize: '0.68rem', marginBottom: 3 }}>{label}</div>
      <div style={{ color: '#fff', fontSize: '0.78rem', overflowWrap: 'anywhere' }}>{value}</div>
    </div>
  )
}

function AlertDetailsPage({ alertId, onBack, integrationStates, onAlertUpdated }) {
  const [alertData, setAlertData] = useState(null)
  const [incidentCase, setIncidentCase] = useState(null)
  const [assignee, setAssignee] = useState('Unassigned')
  const [loading, setLoading] = useState(true)
  const [savingStatus, setSavingStatus] = useState(false)
  const [savingAssignment, setSavingAssignment] = useState(false)
  const [askingAI, setAskingAI] = useState(false)
  const [playbook, setPlaybook] = useState(null)
  const [error, setError] = useState('')
  const [caseError, setCaseError] = useState('')

  useEffect(() => {
    let cancelled = false

    const loadDetails = async () => {
      setLoading(true)
      setError('')
      setCaseError('')
      try {
        const details = await getAlertDetails(alertId)
        if (cancelled) return
        setAlertData(details)

        if (details.case_id) {
          try {
            const linkedCase = await getCaseById(details.case_id)
            if (!cancelled) {
              setIncidentCase(linkedCase)
              setAssignee(linkedCase.assigned_to || 'Unassigned')
            }
          } catch (caseLoadError) {
            if (!cancelled) setCaseError(caseLoadError.message)
          }
        } else {
          setIncidentCase(null)
          setAssignee('Unassigned')
        }
      } catch (loadError) {
        if (!cancelled) setError(loadError.message)
      } finally {
        if (!cancelled) setLoading(false)
      }
    }

    loadDetails()
    return () => {
      cancelled = true
    }
  }, [alertId])

  const handleStatusChange = async (newStatus) => {
    setSavingStatus(true)
    setError('')
    try {
      const updated = await updateAlertStatus(alertId, newStatus)
      if (!updated) throw new Error('The alert status could not be updated.')
      setAlertData((current) => ({ ...current, ...updated }))
      onAlertUpdated?.(updated)
    } catch (statusError) {
      setError(statusError.message)
    } finally {
      setSavingStatus(false)
    }
  }

  const handleAskAI = async () => {
    if (integrationStates?.gemini === false) {
      setError('AI analysis is disabled. Re-enable the Gemini integration to use Ask AI.')
      return
    }

    setAskingAI(true)
    setError('')
    try {
      const result = await analyzeAlert(alertId)
      setAlertData((current) => ({ ...current, ...result }))
      onAlertUpdated?.(result)
      setPlaybook(result.ai_playbook ? JSON.parse(result.ai_playbook) : null)
    } catch (analysisError) {
      setError(analysisError.message)
    } finally {
      setAskingAI(false)
    }
  }

  const handleSaveAssignment = async () => {
    if (integrationStates?.cases === false) {
      setCaseError('Case assignment is disabled. Re-enable case sync in Integrations.')
      return
    }

    setSavingAssignment(true)
    setCaseError('')
    try {
      if (alertData.case_id && !incidentCase) {
        throw new Error('The linked case could not be loaded. Close and reopen this alert before assigning it.')
      }

      if (incidentCase) {
        const updatedCase = await updateCase(incidentCase.id, { assigned_to: assignee })
        if (!updatedCase) throw new Error('The case assignment could not be saved.')
        setIncidentCase(updatedCase)
        return
      }

      const createdCase = await createCase({
        title: `Incident: ${alertData.title || `Alert ${alertId}`}`,
        severity: (alertData.severity || 'MEDIUM').toUpperCase(),
        assigned_to: assignee
      })
      if (!createdCase) throw new Error('The incident case could not be created.')

      const linkedCase = await linkAlertToCase(createdCase.id, alertId)
      if (!linkedCase) {
        const cleanedUp = await deleteCase(createdCase.id)
        throw new Error(
          cleanedUp
            ? 'The case was created but could not be linked to this alert.'
            : `Case #${createdCase.id} was created but could not be linked or cleaned up.`
        )
      }

      setAlertData((current) => ({ ...current, case_id: createdCase.id }))
      setIncidentCase(linkedCase)
    } catch (assignmentError) {
      setCaseError(assignmentError.message)
    } finally {
      setSavingAssignment(false)
    }
  }

  const formatTimestamp = (value) => {
    if (!value) return 'Unknown time'
    const date = new Date(value)
    return Number.isNaN(date.getTime()) ? value : date.toLocaleString()
  }

  const relatedLogsById = new Map()
  if (alertData?.trigger_log) relatedLogsById.set(alertData.trigger_log.id, alertData.trigger_log)
  for (const log of alertData?.related_logs || []) {
    relatedLogsById.set(log.id, log)
  }
  const relatedLogs = [...relatedLogsById.values()].sort(
    (first, second) => new Date(first.timestamp) - new Date(second.timestamp)
  )
  const alertDescription = alertData?.description?.replace(/\.\s*Pattern found:[\s\S]*$/, '.')

  return (
    <div style={{ width: '100%', display: 'flex', flexDirection: 'column', gap: 20 }}>
      <header style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        <button
          type="button"
          className="grid-refresh-btn"
          onClick={onBack}
          style={{ display: 'inline-flex', alignItems: 'center', gap: 8, alignSelf: 'flex-start' }}
        >
          <ArrowLeft size={16} />
          Back to Alerts
        </button>
        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
          <AlertTriangle size={24} className="ai-glow-icon" />
          <div>
            <h1 style={{ color: '#fff', fontSize: '1.5rem', fontWeight: 700, margin: 0 }}>Alert Details</h1>
            <span style={{ color: 'hsl(var(--text-secondary))', fontSize: '0.85rem' }}>
              Review why the alert fired, inspect its evidence, and follow the event sequence.
            </span>
          </div>
        </div>
      </header>

      <div className="glass-panel" style={{ width: '100%', padding: 24, boxSizing: 'border-box' }}>
          {loading ? (
            <div className="drawer-loader-container" style={{ minHeight: 280 }}>
              <div className="glowing-spinner" />
              <span className="loader-text">Loading alert and related logs...</span>
            </div>
          ) : error && !alertData ? (
            <div className="drawer-error-state">
              <AlertTriangle size={36} className="error-icon" />
              <h4>Could not load alert</h4>
              <p>{error}</p>
            </div>
          ) : alertData ? (
            <div className="playbook-content">
              <section className="playbook-section">
                <h3 className="section-title">Alert Summary</h3>
                <h2 style={{ color: '#fff', fontSize: '1.05rem', margin: 0 }}>{alertData.title || 'Untitled alert'}</h2>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                  <span className={`severity-tag label-${(alertData.severity || 'medium').toLowerCase()}`}>
                    {alertData.severity}
                  </span>
                  <span className={`status-select status-${(alertData.status || 'new').toLowerCase()}`}>
                    {STATUS_OPTIONS.find((option) => option.value === alertData.status)?.label || alertData.status}
                  </span>
                  <span style={{ color: 'hsl(var(--text-secondary))', fontSize: '0.8rem', alignSelf: 'center' }}>
                    Alert #{alertData.id}
                  </span>
                </div>
                <p style={{ color: 'hsl(var(--text-secondary))', fontSize: '0.85rem', margin: 0 }}>
                  <strong style={{ color: '#fff' }}>Why it was raised:</strong>{' '}
                  {alertDescription || 'The detection rule matched this event. Review the evidence below.'}
                </p>
                <div style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))',
                  gap: 10,
                  padding: 12,
                  borderRadius: 8,
                  background: 'rgba(7, 10, 19, 0.45)'
                }}>
                  <AlertDetailField label="Detection rule" value={alertData.detection_rule?.name || alertData.rule_id || 'Unavailable'} />
                  <AlertDetailField label="Rule ID" value={alertData.detection_rule?.id || alertData.rule_id || 'Unavailable'} />
                  <AlertDetailField label="Detected at" value={formatTimestamp(alertData.timestamp)} />
                  <AlertDetailField label="Evidence events" value={String(relatedLogs.length)} />
                </div>
              </section>

              <section className="playbook-section">
                <h3 className="section-title">Detection Rule</h3>
                <p style={{ color: 'hsl(var(--text-secondary))', fontSize: '0.85rem', margin: 0 }}>
                  {alertData.detection_rule?.description || 'Rule description is unavailable.'}
                </p>
                <div style={{ color: 'hsl(var(--text-muted))', fontSize: '0.75rem' }}>
                  Rule severity: {alertData.detection_rule?.severity || alertData.severity || 'Unknown'}
                  {' · '}
                  {alertData.detection_rule
                    ? (alertData.detection_rule.is_active ? 'Rule currently enabled' : 'Rule currently disabled')
                    : 'Rule status unavailable'}
                </div>
              </section>

              <section className="playbook-section">
                <h3 className="section-title">Status and Triage</h3>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                  {STATUS_OPTIONS.map((option) => (
                    <button
                      key={option.value}
                      type="button"
                      className={alertData.status === option.value ? 'ai-gradient-btn' : 'grid-refresh-btn'}
                      disabled={savingStatus || alertData.status === option.value}
                      onClick={() => handleStatusChange(option.value)}
                      style={{ padding: '7px 10px', fontSize: '0.75rem' }}
                    >
                      {option.value === 'FALSE_POSITIVE' ? 'Mark False Positive' : option.label}
                    </button>
                  ))}
                </div>
              </section>

              <section className="playbook-section">
                <h3 className="section-title">Event Evidence ({relatedLogs.length})</h3>
                {relatedLogs.length ? relatedLogs.map((log) => (
                  <div key={log.id} style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                    <span style={{ color: 'hsl(var(--text-muted))', fontSize: '0.72rem' }}>
                      {log.id === alertData.trigger_log_id ? 'Triggering event' : 'Correlated event'}
                    </span>
                    <LogEvidenceCard log={log} formatTimestamp={formatTimestamp} />
                  </div>
                )) : (
                  <p style={{ color: 'hsl(var(--text-secondary))', fontSize: '0.82rem' }}>No event evidence is available for this alert.</p>
                )}
              </section>

              <section className="playbook-section">
                <h3 className="section-title">Incident Assignment</h3>
                {incidentCase && (
                  <p style={{ color: 'hsl(var(--text-secondary))', fontSize: '0.8rem', margin: 0 }}>
                    Linked case #{incidentCase.id} · {incidentCase.status}
                  </p>
                )}
                <div style={{ display: 'flex', gap: 8 }}>
                  <select
                    value={assignee}
                    onChange={(event) => setAssignee(event.target.value)}
                    disabled={integrationStates?.cases === false}
                    style={{
                      flex: 1,
                      minWidth: 0,
                      background: 'rgba(7, 10, 19, 0.8)',
                      color: '#fff',
                      border: '1px solid hsl(var(--border-color))',
                      borderRadius: 6,
                      padding: '8px'
                    }}
                  >
                    {ASSIGNEES.map((name) => <option key={name} value={name}>{name}</option>)}
                  </select>
                  <button
                    type="button"
                    className="ai-gradient-btn"
                    onClick={handleSaveAssignment}
                    disabled={savingAssignment || integrationStates?.cases === false || Boolean(alertData.case_id && !incidentCase)}
                    style={{ padding: '8px 10px', fontSize: '0.75rem', display: 'inline-flex', gap: 6, alignItems: 'center' }}
                  >
                    <Check size={14} />
                    {savingAssignment ? 'Saving...' : incidentCase ? 'Save Assignee' : 'Create & Assign'}
                  </button>
                </div>
                {caseError && <p role="alert" style={{ color: '#f87171', fontSize: '0.78rem', margin: 0 }}>{caseError}</p>}
              </section>

              <section className="playbook-section">
                <h3 className="section-title">AI Analysis</h3>
                <button
                  type="button"
                  className="ai-gradient-btn"
                  onClick={handleAskAI}
                  disabled={askingAI || integrationStates?.gemini === false}
                  style={{ padding: '9px 12px', display: 'inline-flex', alignItems: 'center', gap: 8, alignSelf: 'flex-start' }}
                >
                  <Sparkles size={16} />
                  {askingAI ? 'Analyzing...' : 'Ask AI'}
                </button>
                {askingAI && <span className="loader-text">Gemini is analyzing the alert and related log context...</span>}
                {playbook && (
                  <div className="playbook-content">
                    <div className="summary-box">
                      <p>{playbook.analysis_summary}</p>
                    </div>
                    <ul className="remediation-list">
                      {playbook.remediation_steps?.map((step, index) => <li key={index}>{step}</li>)}
                    </ul>
                    {playbook.suggested_firewall_rule && playbook.suggested_firewall_rule !== 'N/A' && (
                      <pre className="code-block-content"><code>{playbook.suggested_firewall_rule}</code></pre>
                    )}
                  </div>
                )}
              </section>
              {error && <p role="alert" style={{ color: '#f87171', fontSize: '0.78rem', margin: 0 }}>{error}</p>}
            </div>
          ) : null}
      </div>
    </div>
  )
}

export default AlertDetailsPage
