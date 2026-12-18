function parseHttpPayload(rawPayload) {
  if (!rawPayload) return null

  const sections = rawPayload.split(/\r?\n\r?\n/)
  const lines = sections.shift().split(/\r?\n/)
  const requestLine = lines[0]?.match(/^([A-Z]+)\s+(.+?)\s+(HTTP\/\d(?:\.\d)?)$/i)
  if (!requestLine) return null

  const headers = lines.slice(1).flatMap((line) => {
    const separator = line.indexOf(':')
    return separator > 0
      ? [{ name: line.slice(0, separator).trim(), value: line.slice(separator + 1).trim() }]
      : []
  })
  const [path, queryString = ''] = requestLine[2].split('?', 2)

  return {
    method: requestLine[1],
    path,
    queryParams: Array.from(new URLSearchParams(queryString), ([name, value]) => ({ name, value })),
    headers,
    body: sections.join('\n\n').trim()
  }
}

function getPayloadBodyFields(body) {
  if (!body) return []

  try {
    const parsedBody = JSON.parse(body)
    if (parsedBody && typeof parsedBody === 'object' && !Array.isArray(parsedBody)) {
      return Object.entries(parsedBody).map(([name, value]) => ({
        name,
        value: typeof value === 'string' ? value : JSON.stringify(value)
      }))
    }
  } catch {
    // Non-JSON request bodies are shown as plain text below.
  }

  return [{ name: 'Request body', value: body }]
}

function LogEvidenceCard({ log, formatTimestamp }) {
  const request = parseHttpPayload(log.raw_payload)
  const bodyFields = getPayloadBodyFields(request?.body)
  const source = log.source_ip
    ? `${log.source_ip}${log.source_port ? `:${log.source_port}` : ''}`
    : 'Unknown'
  const destination = log.destination_ip
    ? `${log.destination_ip}${log.destination_port ? `:${log.destination_port}` : ''}`
    : 'Unknown'
  return (
    <article style={{
      background: 'rgba(255,255,255,0.03)',
      border: '1px solid rgba(255,255,255,0.08)',
      borderRadius: 8,
      padding: 12,
      display: 'flex',
      flexDirection: 'column',
      gap: 10
    }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, color: 'hsl(var(--text-muted))', fontSize: '0.72rem' }}>
        <span>Log #{log.id} · {log.event_type} event · {log.severity}</span>
        <span>{formatTimestamp(log.timestamp)}</span>
      </div>

      <div>
        <div style={{ color: 'hsl(var(--text-muted))', fontSize: '0.68rem', marginBottom: 4 }}>What happened</div>
        <div style={{ color: '#fff', fontSize: '0.82rem', overflowWrap: 'anywhere' }}>{log.message}</div>
      </div>

      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px 18px', color: 'hsl(var(--text-secondary))', fontSize: '0.75rem' }}>
        <span><strong>Source:</strong> {source}</span>
        <span><strong>Destination:</strong> {destination}</span>
        {log.user_id && <span><strong>User:</strong> {log.user_id}</span>}
        {log.user_agent && <span><strong>Client:</strong> {log.user_agent}</span>}
      </div>

      {log.alerts?.length > 0 && (
        <section>
          <div style={{ color: 'hsl(var(--text-muted))', fontSize: '0.68rem', marginBottom: 6 }}>
            Linked alerts ({log.alerts.length})
          </div>
          <div style={{ display: 'grid', gap: 8 }}>
            {log.alerts.map((alert) => (
              <div key={alert.id} style={{
                padding: 9,
                borderRadius: 6,
                background: 'rgba(7, 10, 19, 0.45)',
                color: 'hsl(var(--text-secondary))',
                fontSize: '0.75rem'
              }}>
                <strong style={{ color: '#fff' }}>#{alert.id} · {alert.title}</strong>
                <span> · {alert.severity} · {alert.status}</span>
                {alert.rule_id && <div>Rule: {alert.rule_id}</div>}
                <div style={{ marginTop: 4 }}>{alert.description}</div>
              </div>
            ))}
          </div>
        </section>
      )}

      {request && (
        <div style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
          gap: 10,
          padding: 10,
          borderRadius: 6,
          background: 'rgba(7, 10, 19, 0.45)'
        }}>
          <div>
            <div style={{ color: 'hsl(var(--text-muted))', fontSize: '0.68rem' }}>HTTP request</div>
            <div style={{ color: '#fff', fontSize: '0.75rem', overflowWrap: 'anywhere' }}>
              <strong>{request.method}</strong> {request.path}
            </div>
          </div>
          {request.queryParams.map((parameter, index) => (
            <div key={`${parameter.name}-${index}`}>
              <div style={{ color: 'hsl(var(--text-muted))', fontSize: '0.68rem' }}>Query parameter · {parameter.name}</div>
              <div style={{ color: '#fff', fontSize: '0.75rem', overflowWrap: 'anywhere' }}>{parameter.value}</div>
            </div>
          ))}
          {request.headers.map((header, index) => (
            <div key={`${header.name}-${index}`}>
              <div style={{ color: 'hsl(var(--text-muted))', fontSize: '0.68rem' }}>{header.name}</div>
              <div style={{ color: 'hsl(var(--text-secondary))', fontSize: '0.75rem', overflowWrap: 'anywhere' }}>{header.value}</div>
            </div>
          ))}
          {bodyFields.map((field) => (
            <div key={field.name}>
              <div style={{ color: 'hsl(var(--text-muted))', fontSize: '0.68rem' }}>{field.name}</div>
              <div style={{ color: '#fff', fontSize: '0.75rem', overflowWrap: 'anywhere' }}>{field.value}</div>
            </div>
          ))}
        </div>
      )}

      {log.raw_payload && (
        <details>
          <summary style={{ cursor: 'pointer', color: 'hsl(var(--text-secondary))', fontSize: '0.72rem' }}>
            Show original log details
          </summary>
          <pre style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', color: 'hsl(var(--text-muted))', fontSize: '0.7rem', margin: '8px 0 0' }}>
            {log.raw_payload}
          </pre>
        </details>
      )}
    </article>
  )
}

export default LogEvidenceCard
