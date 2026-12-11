
import { useState, useEffect } from "react";
import ReactMarkdown from "react-markdown";
import "./App.css";

const API_URL = import.meta.env.VITE_API_URL || "http://127.0.0.1:8000";
const STORAGE_KEY = "cloudsentry_history";

function App() {
  const [logs, setLogs] = useState("");
  const [result, setResult] = useState(null);
  const [explanation, setExplanation] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const [history, setHistory] = useState(() => {
    try {
      return JSON.parse(localStorage.getItem(STORAGE_KEY) || "[]");
    } catch {
      return [];
    }
  });

  const [historyLoading, setHistoryLoading] = useState(true);
  const [historyError, setHistoryError] = useState("");
  const [currentHistoryId, setCurrentHistoryId] = useState(null);
  const [statusUpdating, setStatusUpdating] = useState("");

  // STEP 7: Incident search and filter states.
  const [searchTerm, setSearchTerm] = useState("");
  const [severityFilter, setSeverityFilter] = useState("ALL");
  const [categoryFilter, setCategoryFilter] = useState("ALL");
  const [repeatedFilter, setRepeatedFilter] = useState("ALL");

  // Load browser history, migrate it to SQLite, then load database history.
  useEffect(() => {
    async function loadHistory() {
      try {
        const oldHistory = JSON.parse(
          localStorage.getItem(STORAGE_KEY) || "[]"
        );

        if (oldHistory.length > 0) {
          const importResponse = await fetch(
            `${API_URL}/history/import`,
            {
              method: "POST",
              headers: {
                "Content-Type": "application/json",
              },
              body: JSON.stringify({ records: oldHistory }),
            }
          );

          if (!importResponse.ok) {
            throw new Error("Could not migrate old history.");
          }

          localStorage.removeItem(STORAGE_KEY);
        }

        const response = await fetch(`${API_URL}/history`);

        if (!response.ok) {
          throw new Error("Could not load database history.");
        }

        const data = await response.json();

        setHistory(Array.isArray(data) ? data : []);
        setHistoryError("");
      } catch (err) {
        console.error("History loading error:", err);
        setHistoryError(
          "Unable to load SQLite history. Your existing browser history has been kept if migration failed."
        );
      } finally {
        setHistoryLoading(false);
      }
    }

    loadHistory();
  }, []);

  // Refresh history directly from SQLite.
  async function refreshHistory() {
    const response = await fetch(`${API_URL}/history`);

    if (!response.ok) {
      throw new Error("Unable to refresh history.");
    }

    const data = await response.json();
    setHistory(Array.isArray(data) ? data : []);

    return Array.isArray(data) ? data : [];
  }

  // Dashboard statistics.
  const totalScans = history.length;

  const totalIncidents = history.reduce(
    (sum, item) => sum + (Number(item.totalIncidents) || 0),
    0
  );

  const totalCritical = history.reduce(
    (sum, item) => sum + (Number(item.criticalCount) || 0),
    0
  );

  // STEP 8: Incident status statistics.
  const statusCounts = history.reduce(
    (counts, item) => {
      (item.incidents || []).forEach((incident) => {
        const status = incident.status || "Open";

        if (counts[status] !== undefined) {
          counts[status]++;
        }
      });

      return counts;
    },
    {
      Open: 0,
      Investigating: 0,
      Resolved: 0,
    }
  );

  // Calculate severity distribution.
  const severityCounts = history.reduce(
    (counts, item) => {
      (item.incidents || []).forEach((incident) => {
        const severity = incident.severity;

        if (counts[severity] !== undefined) {
          counts[severity]++;
        }
      });

      return counts;
    },
    {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
    }
  );

  const severityColors = {
    CRITICAL: "#ef4444",
    HIGH: "#f97316",
    MEDIUM: "#eab308",
    LOW: "#22c55e",
  };

  const maximumSeverity = Math.max(
    ...Object.values(severityCounts),
    1
  );

  // Recent 7 scans.
  const recentScans = history.slice(0, 7).reverse();

  const maximumScanIncidents = Math.max(
    ...recentScans.map(
      (item) => Number(item.totalIncidents) || 0
    ),
    1
  );

  // Analyze application logs.
  async function analyzeLogs() {
    const logLines = logs
      .split("\n")
      .filter((line) => line.trim());

    if (logLines.length === 0) {
      setError("Please enter or upload some logs.");
      return;
    }

    setLoading(true);
    setError("");
    setResult(null);
    setExplanation("");
    setCurrentHistoryId(null);

    resetIncidentFilters();

    try {
      // Step 1: Analyze logs using FastAPI.
      const analyzeResponse = await fetch(
        `${API_URL}/analyze`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ logs: logLines }),
        }
      );

      if (!analyzeResponse.ok) {
        throw new Error("Log analysis failed.");
      }

      const analyzeData = await analyzeResponse.json();

      // Ensure all new incidents have an initial status.
      const incidentsWithStatus = (
        analyzeData.incidents || []
      ).map((incident) => ({
        ...incident,
        status: incident.status || "Open",
      }));

      const analysisResult = {
        ...analyzeData,
        incidents: incidentsWithStatus,
      };

      setResult(analysisResult);

      // Step 2: Get Gemini AI explanation.
      let aiExplanation = "";

      try {
        const explainResponse = await fetch(
          `${API_URL}/explain`,
          {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
            },
            body: JSON.stringify({ logs: logLines }),
          }
        );

        if (!explainResponse.ok) {
          const errorData = await explainResponse.json();

          throw new Error(
            errorData.detail || "AI explanation failed."
          );
        }

        const explainData = await explainResponse.json();

        aiExplanation =
          explainData.ai_explanation ||
          explainData.message ||
          "";
      } catch (aiError) {
        console.error("Gemini explanation error:", aiError);

        aiExplanation =
          "AI explanation is temporarily unavailable. The log analysis was completed successfully.";
      }

      setExplanation(aiExplanation);

      // Step 3: Prepare complete history record.
      const newEntry = {
        id: crypto.randomUUID(),
        date: new Date().toLocaleString(),
        totalLogs: analyzeData.total_logs,
        info: analyzeData.info,
        warnings: analyzeData.warnings,
        errors: analyzeData.errors,
        totalIncidents: analyzeData.total_incidents,
        criticalCount: incidentsWithStatus.filter(
          (incident) => incident.severity === "CRITICAL"
        ).length,
        incidents: incidentsWithStatus,
        explanation: aiExplanation,
      };

      // Step 4: Save the record in SQLite.
      const saveResponse = await fetch(
        `${API_URL}/history`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify(newEntry),
        }
      );

      if (!saveResponse.ok) {
        throw new Error(
          "Analysis completed, but saving history to SQLite failed."
        );
      }

      // Remember the saved record ID for status updates.
      setCurrentHistoryId(newEntry.id);

      // Step 5: Refresh dashboard history from SQLite.
      await refreshHistory();
      setHistoryError("");
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  // STEP 8: Update incident status in SQLite.
  async function updateIncidentStatus(groupId, newStatus) {
    if (!currentHistoryId || !groupId) {
      setError(
        "This incident cannot be updated because its saved history record was not found."
      );
      return;
    }

    const updateKey = `${currentHistoryId}-${groupId}`;

    setStatusUpdating(updateKey);
    setError("");

    try {
      const response = await fetch(
        `${API_URL}/history/${currentHistoryId}/incidents/${encodeURIComponent(
          groupId
        )}/status`,
        {
          method: "PUT",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            status: newStatus,
          }),
        }
      );

      if (!response.ok) {
        let message = "Unable to update incident status.";

        try {
          const errorData = await response.json();
          message = errorData.detail || message;
        } catch {
          // Keep the default error message.
        }

        throw new Error(message);
      }

      // Update every occurrence of this incident group locally.
      setResult((previousResult) => {
        if (!previousResult) return previousResult;

        return {
          ...previousResult,
          incidents: (previousResult.incidents || []).map(
            (incident) =>
              incident.group_id === groupId
                ? { ...incident, status: newStatus }
                : incident
          ),
        };
      });

      // Reload saved records so dashboard and history stay in sync.
      await refreshHistory();
    } catch (err) {
      setError(err.message);
    } finally {
      setStatusUpdating("");
    }
  }

  // Upload log file.
  function handleFileUpload(event) {
    const file = event.target.files[0];

    if (!file) return;

    const reader = new FileReader();

    reader.onload = (e) => {
      setLogs(e.target.result);
      setResult(null);
      setExplanation("");
      setError("");
      setCurrentHistoryId(null);
      resetIncidentFilters();
    };

    reader.readAsText(file);
    event.target.value = "";
  }

  // Clear history from SQLite.
  async function clearHistory() {
    const confirmed = window.confirm(
      "Are you sure you want to clear all incident history?"
    );

    if (!confirmed) return;

    try {
      const response = await fetch(`${API_URL}/history`, {
        method: "DELETE",
      });

      if (!response.ok) {
        throw new Error("Unable to clear database history.");
      }

      setHistory([]);
      setHistoryError("");
      setResult(null);
      setExplanation("");
      setCurrentHistoryId(null);
    } catch (err) {
      setError(err.message);
    }
  }

  // View previous analysis.
  function viewHistory(item) {
    setResult({
      total_logs: item.totalLogs,
      total_incidents: item.totalIncidents,
      info: item.info ?? 0,
      warnings: item.warnings ?? 0,
      errors: item.errors ?? 0,
      incidents: (item.incidents || []).map((incident) => ({
        ...incident,
        status: incident.status || "Open",
      })),
    });

    setCurrentHistoryId(item.id);
    setExplanation(item.explanation || "");
    setError("");
    resetIncidentFilters();

    window.scrollTo({
      top: 0,
      behavior: "smooth",
    });
  }

  // Reset all incident filters.
  function resetIncidentFilters() {
    setSearchTerm("");
    setSeverityFilter("ALL");
    setCategoryFilter("ALL");
    setRepeatedFilter("ALL");
  }

  // All incidents from the current analysis.
  const allIncidents = result?.incidents || [];

  // Create category options dynamically.
  const categoryOptions = [
    ...new Set(
      allIncidents
        .map((incident) => incident.category)
        .filter(Boolean)
    ),
  ].sort();

  // STEP 7: Apply search and filters.
  const filteredIncidents = allIncidents.filter((incident) => {
    const matchesSeverity =
      severityFilter === "ALL" ||
      incident.severity === severityFilter;

    const matchesCategory =
      categoryFilter === "ALL" ||
      incident.category === categoryFilter;

    const matchesRepeated =
      repeatedFilter === "ALL" ||
      (repeatedFilter === "REPEATED" &&
        incident.repeated === true) ||
      (repeatedFilter === "SINGLE" &&
        incident.repeated !== true);

    const searchableText = [
      incident.message,
      incident.category,
      incident.pattern,
      incident.affected_component,
      incident.possible_root_cause,
      incident.group_id,
      incident.severity,
      incident.line,
      ...(incident.line_numbers || []),
    ]
      .filter(Boolean)
      .join(" ")
      .toLowerCase();

    const matchesSearch = searchableText.includes(
      searchTerm.trim().toLowerCase()
    );

    return (
      matchesSeverity &&
      matchesCategory &&
      matchesRepeated &&
      matchesSearch
    );
  });

  // Render advanced incident information.
  function renderIncidentDetails(incident, index) {
    const solutions = Array.isArray(incident.recommended_solution)
      ? incident.recommended_solution
      : [];

    const severity = incident.severity || "UNKNOWN";
    const incidentStatus = incident.status || "Open";

    const hasAdvancedDetails =
      incident.affected_component ||
      incident.possible_root_cause ||
      solutions.length > 0;

    const updateKey = `${currentHistoryId}-${incident.group_id}`;
    const isUpdating = statusUpdating === updateKey;

    return (
      <div
        key={`${incident.group_id || "incident"}-${incident.line}-${index}`}
        className="incident"
        style={{
          display: "block",
          padding: "20px",
          marginBottom: "16px",
          border: "1px solid #334155",
          borderRadius: "12px",
          background: "#111c30",
        }}
      >
        {/* INCIDENT HEADER */}
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            flexWrap: "wrap",
            gap: "12px",
            marginBottom: "12px",
          }}
        >
          <div>
            <strong style={{ fontSize: "15px" }}>
              Incident #{index + 1}
            </strong>

            <p
              style={{
                color: "#94a3b8",
                fontSize: "12px",
                margin: "5px 0 0",
              }}
            >
              Line {incident.line}
              {incident.group_id
                ? ` · ${incident.group_id}`
                : ""}
            </p>
          </div>

          <span
            className={`severity ${severity.toLowerCase()}`}
          >
            {severity}
          </span>
        </div>

        {/* ORIGINAL LOG MESSAGE */}
        <div
          style={{
            background: "#0b1425",
            borderRadius: "8px",
            padding: "12px",
            marginBottom: "15px",
            overflowWrap: "anywhere",
          }}
        >
          <p
            style={{
              fontSize: "13px",
              color: "#e2e8f0",
              margin: 0,
            }}
          >
            {incident.message}
          </p>
        </div>

        {/* CATEGORY AND PATTERN */}
        <div
          style={{
            display: "flex",
            flexWrap: "wrap",
            gap: "8px",
            marginBottom: "16px",
          }}
        >
          <span
            style={{
              background: "#1e3a5f",
              color: "#93c5fd",
              padding: "6px 11px",
              borderRadius: "20px",
              fontSize: "12px",
            }}
          >
            {incident.category || "General"}
          </span>

          {incident.pattern && (
            <span
              style={{
                background: "#312e81",
                color: "#c4b5fd",
                padding: "6px 11px",
                borderRadius: "20px",
                fontSize: "12px",
              }}
            >
              {incident.pattern}
            </span>
          )}
        </div>

        {/* STEP 8: INCIDENT STATUS */}
        <div
          style={{
            display: "flex",
            alignItems: "center",
            flexWrap: "wrap",
            gap: "12px",
            marginBottom: "18px",
            padding: "13px",
            borderRadius: "8px",
            background: "#0b1425",
            border: "1px solid #334155",
          }}
        >
          <div style={{ flex: 1, minWidth: "130px" }}>
            <strong
              style={{
                display: "block",
                color: "#e2e8f0",
                fontSize: "13px",
                marginBottom: "5px",
              }}
            >
              Incident Status
            </strong>

            <span
              style={{
                color: "#94a3b8",
                fontSize: "12px",
              }}
            >
              Track the progress of this incident.
            </span>
          </div>

          <select
            value={incidentStatus}
            disabled={!currentHistoryId || !incident.group_id || isUpdating}
            onChange={(e) =>
              updateIncidentStatus(
                incident.group_id,
                e.target.value
              )
            }
            aria-label={`Status for incident ${incident.group_id || index + 1}`}
            style={{
              minWidth: "150px",
              padding: "10px",
              borderRadius: "8px",
              border: "1px solid #475569",
              background: "#1e293b",
              color:
                incidentStatus === "Resolved"
                  ? "#4ade80"
                  : incidentStatus === "Investigating"
                  ? "#fbbf24"
                  : "#93c5fd",
              fontWeight: "600",
              cursor: isUpdating ? "wait" : "pointer",
            }}
          >
            <option value="Open">Open</option>
            <option value="Investigating">Investigating</option>
            <option value="Resolved">Resolved</option>
          </select>

          {isUpdating && (
            <span
              style={{
                color: "#94a3b8",
                fontSize: "12px",
              }}
            >
              Updating...
            </span>
          )}
        </div>

        {/* AFFECTED COMPONENT AND OTHER DETAILS */}
        {hasAdvancedDetails ? (
          <>
            {incident.affected_component && (
              <div style={{ marginBottom: "15px" }}>
                <strong
                  style={{
                    display: "block",
                    color: "#60a5fa",
                    fontSize: "13px",
                    marginBottom: "6px",
                  }}
                >
                  Affected Component
                </strong>

                <p
                  style={{
                    color: "#e2e8f0",
                    fontSize: "13px",
                    margin: 0,
                  }}
                >
                  {incident.affected_component}
                </p>
              </div>
            )}

            {incident.possible_root_cause && (
              <div style={{ marginBottom: "15px" }}>
                <strong
                  style={{
                    display: "block",
                    color: "#fbbf24",
                    fontSize: "13px",
                    marginBottom: "6px",
                  }}
                >
                  Possible Root Cause
                </strong>

                <p
                  style={{
                    color: "#cbd5e1",
                    fontSize: "13px",
                    lineHeight: "1.6",
                    margin: 0,
                  }}
                >
                  {incident.possible_root_cause}
                </p>
              </div>
            )}

            {solutions.length > 0 && (
              <div style={{ marginBottom: "15px" }}>
                <strong
                  style={{
                    display: "block",
                    color: "#4ade80",
                    fontSize: "13px",
                    marginBottom: "8px",
                  }}
                >
                  Recommended Solutions
                </strong>

                <ol
                  style={{
                    paddingLeft: "22px",
                    margin: 0,
                    color: "#cbd5e1",
                    fontSize: "13px",
                    lineHeight: "1.8",
                  }}
                >
                  {solutions.map((solution, solutionIndex) => (
                    <li key={solutionIndex}>{solution}</li>
                  ))}
                </ol>
              </div>
            )}
          </>
        ) : (
          <p
            style={{
              color: "#94a3b8",
              fontSize: "12px",
              fontStyle: "italic",
            }}
          >
            Advanced details are not available for this older scan.
          </p>
        )}

        {/* REPEATED INCIDENT INFORMATION */}
        <div
          style={{
            display: "flex",
            flexWrap: "wrap",
            gap: "10px",
            paddingTop: "13px",
            marginTop: "12px",
            borderTop: "1px solid #334155",
          }}
        >
          <span
            style={{
              fontSize: "12px",
              color: incident.repeated ? "#fbbf24" : "#94a3b8",
            }}
          >
            {incident.repeated
              ? "↻ Repeated Incident"
              : "Single Occurrence"}
          </span>

          <span
            style={{
              fontSize: "12px",
              color: "#cbd5e1",
            }}
          >
            Occurrences: {incident.occurrence_count ?? 1}
          </span>

          {Array.isArray(incident.line_numbers) &&
            incident.line_numbers.length > 0 && (
              <span
                style={{
                  fontSize: "12px",
                  color: "#94a3b8",
                }}
              >
                Lines: {incident.line_numbers.join(", ")}
              </span>
            )}
        </div>
      </div>
    );
  }

  return (
    <div className="app">
      {/* HEADER */}
      <header className="header">
        <div className="brand">
          <div className="brand-icon">CS</div>

          <div>
            <h1>CloudSentry AI</h1>
            <p>Intelligent Cloud Incident Monitoring</p>
          </div>
        </div>

        <span className="status">● System Ready</span>
      </header>

      <main className="container">
        {/* WELCOME */}
        <section className="welcome">
          <p className="eyebrow">AI-POWERED MONITORING</p>

          <h2>Cloud Log Analyzer</h2>

          <p>
            Upload your application logs and let AI identify
            incidents, classify severity, and explain possible
            solutions.
          </p>
        </section>

        {/* DASHBOARD ANALYTICS */}
        <section className="results">
          <h3>Dashboard Analytics</h3>

          <div className="stats">
            <div className="stat">
              <span>Total Scans</span>
              <strong>{totalScans}</strong>
            </div>

            <div className="stat">
              <span>Total Incidents</span>
              <strong>{totalIncidents}</strong>
            </div>

            <div className="stat warning">
              <span>Critical Incidents</span>
              <strong>{totalCritical}</strong>
            </div>

            <div className="stat">
              <span>System Status</span>
              <strong className="online">Active</strong>
            </div>
          </div>

          {/* STEP 8: STATUS SUMMARY */}
          <h3 style={{ marginTop: "25px" }}>
            Incident Status Overview
          </h3>

          <div className="stats">
            <div className="stat">
              <span>Open</span>
              <strong style={{ color: "#60a5fa" }}>
                {statusCounts.Open}
              </strong>
            </div>

            <div className="stat warning">
              <span>Investigating</span>
              <strong style={{ color: "#fbbf24" }}>
                {statusCounts.Investigating}
              </strong>
            </div>

            <div className="stat">
              <span>Resolved</span>
              <strong style={{ color: "#4ade80" }}>
                {statusCounts.Resolved}
              </strong>
            </div>
          </div>
        </section>

        {/* VISUAL ANALYTICS */}
        <section
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(280px, 1fr))",
            gap: "20px",
            marginBottom: "25px",
          }}
        >
          {/* SEVERITY DISTRIBUTION */}
          <div className="panel">
            <h3>Incident Severity Distribution</h3>

            <p className="muted">
              Severity breakdown across saved scans
            </p>

            {totalIncidents === 0 ? (
              <p className="muted">
                No incident data available yet.
              </p>
            ) : (
              <div style={{ marginTop: "22px" }}>
                {Object.entries(severityCounts).map(
                  ([severity, count]) => (
                    <div
                      key={severity}
                      style={{ marginBottom: "19px" }}
                    >
                      <div
                        style={{
                          display: "flex",
                          justifyContent: "space-between",
                          marginBottom: "7px",
                        }}
                      >
                        <strong style={{ fontSize: "13px" }}>
                          {severity}
                        </strong>

                        <strong style={{ fontSize: "13px" }}>
                          {count}
                        </strong>
                      </div>

                      <div
                        style={{
                          height: "10px",
                          background: "#26334b",
                          borderRadius: "20px",
                          overflow: "hidden",
                        }}
                      >
                        <div
                          style={{
                            height: "100%",
                            width: `${
                              (count / maximumSeverity) * 100
                            }%`,
                            background: severityColors[severity],
                            borderRadius: "20px",
                            transition: "width 0.4s ease",
                          }}
                        />
                      </div>
                    </div>
                  )
                )}
              </div>
            )}
          </div>

          {/* RECENT SCAN ACTIVITY */}
          <div className="panel">
            <h3>Recent Scan Activity</h3>

            <p className="muted">
              Incidents detected in the latest 7 scans
            </p>

            {recentScans.length === 0 ? (
              <p className="muted">
                No scan activity available yet.
              </p>
            ) : (
              <div
                style={{
                  display: "flex",
                  alignItems: "flex-end",
                  justifyContent: "space-around",
                  gap: "10px",
                  height: "175px",
                  marginTop: "20px",
                  paddingTop: "10px",
                }}
              >
                {recentScans.map((item, index) => (
                  <div
                    key={item.id}
                    title={`Scan ${index + 1}: ${item.totalIncidents} incidents`}
                    style={{
                      flex: 1,
                      display: "flex",
                      flexDirection: "column",
                      alignItems: "center",
                      justifyContent: "flex-end",
                      height: "100%",
                      gap: "8px",
                    }}
                  >
                    <strong style={{ fontSize: "12px" }}>
                      {item.totalIncidents}
                    </strong>

                    <div
                      style={{
                        width: "100%",
                        maxWidth: "42px",
                        height: `${Math.max(
                          ((Number(item.totalIncidents) || 0) /
                            maximumScanIncidents) *
                            110,
                          5
                        )}px`,
                        background: "#3b82f6",
                        borderRadius: "6px 6px 0 0",
                        transition: "height 0.4s ease",
                      }}
                    />

                    <span
                      style={{
                        fontSize: "11px",
                        color: "#94a3b8",
                      }}
                    >
                      {index + 1}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>

        {/* LOG INPUT */}
        <section className="panel">
          <h3>Upload or Enter Logs</h3>

          <p className="muted">
            Upload a .log or .txt file, or paste logs below.
          </p>

          <input
            type="file"
            accept=".log,.txt"
            onChange={handleFileUpload}
          />

          <textarea
            value={logs}
            onChange={(e) => setLogs(e.target.value)}
            placeholder={
              "INFO: Application started\nWARNING: High CPU usage detected\nERROR: Database connection failed"
            }
            rows="8"
          />

          <button onClick={analyzeLogs} disabled={loading}>
            {loading ? "Analyzing..." : "Analyze Logs"}
          </button>

          {error && <p className="error">{error}</p>}
        </section>

        {/* CURRENT ANALYSIS */}
        {result && (
          <>
            <section className="results">
              <h3>Analysis Overview</h3>

              <div className="stats">
                <div className="stat">
                  <span>Total Logs</span>
                  <strong>{result.total_logs}</strong>
                </div>

                <div className="stat">
                  <span>Info</span>
                  <strong>{result.info}</strong>
                </div>

                <div className="stat warning">
                  <span>Warnings</span>
                  <strong>{result.warnings}</strong>
                </div>

                <div className="stat danger">
                  <span>Errors</span>
                  <strong>{result.errors}</strong>
                </div>
              </div>
            </section>

            {/* STEP 7: INCIDENT SEARCH AND FILTERS */}
            <section className="panel">
              <h3>Detected Incidents</h3>

              <p className="muted">
                Search and filter incidents by severity, category
                and repeated occurrence.
              </p>

              {/* SEARCH */}
              <div style={{ marginTop: "18px" }}>
                <label
                  htmlFor="incident-search"
                  style={{
                    display: "block",
                    fontSize: "13px",
                    fontWeight: "600",
                    marginBottom: "7px",
                    color: "#cbd5e1",
                  }}
                >
                  Search Incidents
                </label>

                <input
                  id="incident-search"
                  type="text"
                  value={searchTerm}
                  onChange={(e) => setSearchTerm(e.target.value)}
                  placeholder="Search message, component, category or incident ID..."
                  style={{
                    width: "100%",
                    boxSizing: "border-box",
                    padding: "12px",
                    borderRadius: "8px",
                    border: "1px solid #334155",
                    background: "#0b1425",
                    color: "#e2e8f0",
                    marginBottom: "16px",
                  }}
                />
              </div>

              {/* FILTER CONTROLS */}
              <div
                style={{
                  display: "grid",
                  gridTemplateColumns:
                    "repeat(auto-fit, minmax(160px, 1fr))",
                  gap: "14px",
                }}
              >
                <div>
                  <label
                    htmlFor="severity-filter"
                    style={{
                      display: "block",
                      fontSize: "13px",
                      fontWeight: "600",
                      marginBottom: "7px",
                      color: "#cbd5e1",
                    }}
                  >
                    Severity
                  </label>

                  <select
                    id="severity-filter"
                    value={severityFilter}
                    onChange={(e) =>
                      setSeverityFilter(e.target.value)
                    }
                    style={{
                      width: "100%",
                      padding: "11px",
                      borderRadius: "8px",
                      border: "1px solid #334155",
                      background: "#0b1425",
                      color: "#e2e8f0",
                    }}
                  >
                    <option value="ALL">All Severities</option>
                    <option value="CRITICAL">Critical</option>
                    <option value="HIGH">High</option>
                    <option value="MEDIUM">Medium</option>
                    <option value="LOW">Low</option>
                  </select>
                </div>

                <div>
                  <label
                    htmlFor="category-filter"
                    style={{
                      display: "block",
                      fontSize: "13px",
                      fontWeight: "600",
                      marginBottom: "7px",
                      color: "#cbd5e1",
                    }}
                  >
                    Category
                  </label>

                  <select
                    id="category-filter"
                    value={categoryFilter}
                    onChange={(e) =>
                      setCategoryFilter(e.target.value)
                    }
                    style={{
                      width: "100%",
                      padding: "11px",
                      borderRadius: "8px",
                      border: "1px solid #334155",
                      background: "#0b1425",
                      color: "#e2e8f0",
                    }}
                  >
                    <option value="ALL">All Categories</option>

                    {categoryOptions.map((category) => (
                      <option key={category} value={category}>
                        {category}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label
                    htmlFor="repeated-filter"
                    style={{
                      display: "block",
                      fontSize: "13px",
                      fontWeight: "600",
                      marginBottom: "7px",
                      color: "#cbd5e1",
                    }}
                  >
                    Occurrence
                  </label>

                  <select
                    id="repeated-filter"
                    value={repeatedFilter}
                    onChange={(e) =>
                      setRepeatedFilter(e.target.value)
                    }
                    style={{
                      width: "100%",
                      padding: "11px",
                      borderRadius: "8px",
                      border: "1px solid #334155",
                      background: "#0b1425",
                      color: "#e2e8f0",
                    }}
                  >
                    <option value="ALL">All Incidents</option>
                    <option value="REPEATED">Repeated Only</option>
                    <option value="SINGLE">Single Occurrence</option>
                  </select>
                </div>
              </div>

              {/* FILTER SUMMARY AND RESET */}
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  flexWrap: "wrap",
                  gap: "12px",
                  marginTop: "18px",
                  paddingTop: "15px",
                  borderTop: "1px solid #334155",
                }}
              >
                <p
                  style={{
                    color: "#94a3b8",
                    fontSize: "13px",
                    margin: 0,
                  }}
                >
                  Showing{" "}
                  <strong style={{ color: "#e2e8f0" }}>
                    {filteredIncidents.length}
                  </strong>{" "}
                  of{" "}
                  <strong style={{ color: "#e2e8f0" }}>
                    {allIncidents.length}
                  </strong>{" "}
                  incidents
                </p>

                <button
                  type="button"
                  onClick={resetIncidentFilters}
                  style={{
                    padding: "9px 15px",
                    borderRadius: "7px",
                    border: "1px solid #475569",
                    background: "#1e293b",
                    color: "#e2e8f0",
                    cursor: "pointer",
                  }}
                >
                  Reset Filters
                </button>
              </div>

              {/* FILTERED INCIDENT CARDS */}
              {!result.incidents ||
              result.incidents.length === 0 ? (
                <p className="muted" style={{ marginTop: "20px" }}>
                  No incidents detected.
                </p>
              ) : filteredIncidents.length === 0 ? (
                <div
                  style={{
                    marginTop: "20px",
                    padding: "20px",
                    textAlign: "center",
                    borderRadius: "10px",
                    background: "#0b1425",
                    border: "1px solid #334155",
                  }}
                >
                  <p style={{ color: "#e2e8f0" }}>
                    No matching incidents found.
                  </p>

                  <p className="muted">
                    Try changing your search term or filters.
                  </p>

                  <button
                    type="button"
                    onClick={resetIncidentFilters}
                  >
                    Clear Filters
                  </button>
                </div>
              ) : (
                <div style={{ marginTop: "20px" }}>
                  {filteredIncidents.map((incident, index) =>
                    renderIncidentDetails(incident, index)
                  )}
                </div>
              )}
            </section>

            {/* AI EXPLANATION */}
            <section className="panel ai-panel">
              <h3>✦ Gemini AI Explanation</h3>

              {explanation ? (
                <div className="explanation">
                  <ReactMarkdown>
                    {explanation}
                  </ReactMarkdown>
                </div>
              ) : (
                <p className="muted">
                  Waiting for AI explanation...
                </p>
              )}
            </section>
          </>
        )}

        {/* INCIDENT HISTORY */}
        <section className="panel">
          <div className="history-header">
            <div>
              <h3>Incident History</h3>

              <p className="muted">
                Previously analyzed log records
              </p>
            </div>

            {history.length > 0 && (
              <button
                className="clear-button"
                onClick={clearHistory}
              >
                Clear History
              </button>
            )}
          </div>

          {historyLoading ? (
            <p className="muted">Loading saved history...</p>
          ) : historyError ? (
            <p className="error">{historyError}</p>
          ) : history.length === 0 ? (
            <p className="muted">
              No history available. Analyze your first log file
              to create an incident record.
            </p>
          ) : (
            <div className="history-list">
              {history.map((item) => (
                <div className="history-item" key={item.id}>
                  <div className="history-info">
                    <strong>Analysis #{item.id}</strong>

                    <p>{item.date}</p>

                    <p>
                      Logs: {item.totalLogs} | Incidents:{" "}
                      {item.totalIncidents} | Critical:{" "}
                      {item.criticalCount}
                    </p>

                    <p>
                      Open:{" "}
                      {(item.incidents || []).filter(
                        (incident) =>
                          (incident.status || "Open") === "Open"
                      ).length}{" "}
                      | Investigating:{" "}
                      {(item.incidents || []).filter(
                        (incident) =>
                          incident.status === "Investigating"
                      ).length}{" "}
                      | Resolved:{" "}
                      {(item.incidents || []).filter(
                        (incident) =>
                          incident.status === "Resolved"
                      ).length}
                    </p>
                  </div>

                  <button
                    className="view-button"
                    onClick={() => viewHistory(item)}
                  >
                    View
                  </button>
                </div>
              ))}
            </div>
          )}
        </section>
      </main>

      <footer>
        CloudSentry AI · AI-powered Cloud Incident Detection
      </footer>
    </div>
  );
}

export default App;
