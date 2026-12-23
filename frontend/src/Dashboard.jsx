import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  Bug,
  LogOut,
  Moon,
  RefreshCw,
  Server,
  ShieldAlert,
  Sun,
  UserRound,
} from "lucide-react";
import Assets from "./Assets";
import Findings from "./Findings";
import Profile from "./Profile";
import Vulnerabilities from "./Vulnerabilities";
import api, { formatTimestamp, getApiError } from "./api";
import "./Dashboard.css";

const VALID_PAGES = new Set([
  "dashboard",
  "assets",
  "vulnerabilities",
  "findings",
  "profile",
]);

function getInitialPage() {
  const hash = window.location.hash.replace("#", "").toLowerCase();
  return VALID_PAGES.has(hash) ? hash : "dashboard";
}

function Dashboard({
  onLogout,
  logoutError = "",
  role: authenticatedRole,
  theme = "dark",
  onToggleTheme,
}) {
  const [summary, setSummary] = useState(null);
  const [error, setError] = useState("");
  const [activePage, setActivePage] = useState(getInitialPage);
  const [refreshing, setRefreshing] = useState(false);
  const [recentActivities, setRecentActivities] = useState([]);

  const role = authenticatedRole || localStorage.getItem("role") || "viewer";

  const navigateTo = useCallback((page) => {
    setActivePage(page);
    window.location.hash = page;
  }, []);

  useEffect(() => {
    const onHashChange = () => {
      setActivePage(getInitialPage());
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  const loadDashboardData = useCallback(async () => {
    const [summaryResponse, activityResponse] = await Promise.all([
      api.get("/dashboard/summary"),
      api.get("/recent-activity?limit=10"),
    ]);
    return {
      summary: summaryResponse.data.summary,
      activities: activityResponse.data.activities || [],
    };
  }, []);

  const handleRefresh = async () => {
    if (refreshing) return;
    try {
      setRefreshing(true);
      setError("");
      const data = await loadDashboardData();
      setSummary(data.summary);
      setRecentActivities(data.activities);
    } catch (err) {
      setError(getApiError(err, "Unable to load dashboard data."));
    } finally {
      setRefreshing(false);
    }
  };

  // Re-fetch whenever returning to Dashboard tab so mutations reflect immediately
  useEffect(() => {
    if (activePage !== "dashboard") return;
    let cancelled = false;

    async function syncDashboard() {
      try {
        const data = await loadDashboardData();
        if (!cancelled) {
          setSummary(data.summary);
          setRecentActivities(data.activities);
          setError("");
        }
      } catch (err) {
        if (!cancelled) {
          setError(getApiError(err, "Unable to load dashboard data."));
        }
      } finally {
        if (!cancelled) {
          setRefreshing(false);
        }
      }
    }

    syncDashboard();
    return () => {
      cancelled = true;
    };
  }, [activePage, loadDashboardData]);

  const handleLogout = () => onLogout();

  const navItems = [
    { key: "dashboard", label: "Dashboard" },
    { key: "assets", label: "Assets" },
    { key: "vulnerabilities", label: "Vulnerabilities" },
    { key: "findings", label: "Findings" },
  ];

  const activeSeverityCounts = summary?.severity_counts || {};
  const activeTotal = summary?.active_findings ?? 0;
  const totalFindings = summary?.total_findings ?? 0;
  const statusCounts = summary?.status_counts || {};
  const assetOverview = summary?.asset_overview || {
    production: 0,
    staging: 0,
    testing: 0,
    development: 0,
    other: 0,
    critical: 0,
    high: 0,
  };
  const criticalFindings = summary?.top_risk_findings || [];
  const overdueFindings = summary?.overdue_findings || [];
  const riskScale = summary?.risk_scale || 10;

  const cards = summary
    ? [
        {
          title: "Total Assets",
          value: summary.total_assets,
          icon: <Server size={28} />,
        },
        {
          title: "Vulnerabilities",
          value: summary.total_vulnerabilities,
          icon: <Bug size={28} />,
        },
        {
          title: "Active Findings",
          value: `${activeTotal} / ${totalFindings}`,
          icon: <ShieldAlert size={28} />,
        },
        {
          title: "Active Avg Risk Score",
          value: `${Number(summary.average_risk_score).toFixed(2)} / ${riskScale}`,
          icon: <Activity size={28} />,
        },
      ]
    : [];

  return (
    <div className="dashboard">
      <header className="dashboard-header">
        <div>
          <h1>VMRAP</h1>
          <p>Vulnerability Management and Risk Assessment Platform</p>
        </div>

        <div className="user-section">
          {navItems.map((item) => (
            <button
              key={item.key}
              type="button"
              className={`nav-button${activePage === item.key ? " active" : ""}`}
              onClick={() => navigateTo(item.key)}
            >
              {item.label}
            </button>
          ))}

          <button
            type="button"
            className={`nav-button profile-nav-button${activePage === "profile" ? " active" : ""}`}
            onClick={() => navigateTo("profile")}
            aria-label={`Profile, role ${role}`}
            aria-current={activePage === "profile" ? "page" : undefined}
          >
            <UserRound size={16} aria-hidden="true" />
            <span>Profile</span>
            <span className="profile-nav-role">({role})</span>
          </button>

          <button
            type="button"
            className="theme-toggle"
            onClick={onToggleTheme}
            aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} mode`}
            title={`Switch to ${theme === "dark" ? "light" : "dark"} mode`}
          >
            {theme === "dark" ? <Sun size={18} /> : <Moon size={18} />}
          </button>

          <button type="button" className="logout-button" onClick={handleLogout}>
            <LogOut size={18} />
            Logout
          </button>
        </div>
      </header>

      {logoutError && (
        <div className="inline-error-banner" role="alert">
          <span>{logoutError}</span>
          <button type="button" onClick={handleLogout}>
            Retry sign out
          </button>
        </div>
      )}

      <main className="dashboard-content">
        {activePage === "assets" ? (
          <Assets />
        ) : activePage === "vulnerabilities" ? (
          <Vulnerabilities />
        ) : activePage === "findings" ? (
          <Findings />
        ) : activePage === "profile" ? (
          <Profile onLogout={onLogout} />
        ) : (
          <>
            <div className="dashboard-title-section">
              <h2>Dashboard Overview</h2>

              <button
                type="button"
                className="refresh-dashboard-button"
                onClick={handleRefresh}
                disabled={refreshing}
              >
                <RefreshCw
                  size={16}
                  className={refreshing ? "refresh-icon spinning" : "refresh-icon"}
                />
                {refreshing ? "Refreshing..." : "Refresh"}
              </button>
            </div>

            {error && (
              <div className="inline-error-banner">
                <span>{error}</span>
                <button type="button" onClick={handleRefresh}>
                  Retry
                </button>
              </div>
            )}

            {!summary ? (
              !error && <p>Loading dashboard...</p>
            ) : (
              <>
                <div className="dashboard-cards">
                  {cards.map((card, index) => (
                    <div className="dashboard-card" key={index}>
                      <div className="card-icon">{card.icon}</div>
                      <div>
                        <p>{card.title}</p>
                        <h2>{card.value}</h2>
                      </div>
                    </div>
                  ))}
                </div>

                {/* Active Risk Overview */}
                <div className="risk-overview">
                  <h2>Active Risk Overview</h2>
                  <p className="asset-overview-description">
                    Open and in-progress findings only (excludes Resolved and Accepted).
                  </p>

                  <div className="risk-cards">
                    <div className="risk-card critical-risk">
                      <span>Critical Active</span>
                      <h3>{activeSeverityCounts.Critical || 0}</h3>
                    </div>

                    <div className="risk-card high-risk">
                      <span>High Active</span>
                      <h3>{activeSeverityCounts.High || 0}</h3>
                    </div>

                    <div className="risk-card medium-risk">
                      <span>Medium Active</span>
                      <h3>{activeSeverityCounts.Medium || 0}</h3>
                    </div>

                    <div className="risk-card low-risk">
                      <span>Low Active</span>
                      <h3>{activeSeverityCounts.Low || 0}</h3>
                    </div>
                  </div>
                </div>

                {/* Overdue Remediations */}
                <div className="overdue-section">
                  <div className="overdue-header">
                    <div>
                      <h2>Overdue Remediations</h2>
                      <p>Active findings that have passed their remediation due dates.</p>
                    </div>

                    <span className="overdue-count">
                      {overdueFindings.length} Overdue
                    </span>
                  </div>

                  <div className="critical-findings-table-container">
                    <table className="critical-findings-table">
                      <thead>
                        <tr>
                          <th>Finding ID</th>
                          <th>Asset</th>
                          <th>CVE ID</th>
                          <th>Due Date</th>
                          <th>Status</th>
                        </tr>
                      </thead>

                      <tbody>
                        {overdueFindings.length > 0 ? (
                          overdueFindings.map((finding) => (
                            <tr key={finding.id}>
                              <td>#{finding.id}</td>
                              <td>{finding.asset_name}</td>
                              <td>{finding.cve_id}</td>
                              <td>{finding.due_date}</td>
                              <td>{finding.status}</td>
                            </tr>
                          ))
                        ) : (
                          <tr>
                            <td colSpan="5">No overdue remediations found.</td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>

                {/* Highest-Risk Active Findings */}
                <div className="critical-findings-section">
                  <h2>Top Active Risk Findings</h2>
                  <p>Unresolved findings requiring the highest priority attention.</p>

                  <div className="critical-findings-table-container">
                    <table className="critical-findings-table">
                      <thead>
                        <tr>
                          <th>ID</th>
                          <th>Asset</th>
                          <th>CVE ID</th>
                          <th>Severity</th>
                          <th>Risk Score</th>
                          <th>Status</th>
                        </tr>
                      </thead>

                      <tbody>
                        {criticalFindings.length > 0 ? (
                          criticalFindings.map((finding) => (
                            <tr key={finding.id}>
                              <td>#{finding.id}</td>
                              <td>{finding.asset_name}</td>
                              <td>{finding.cve_id}</td>
                              <td>{finding.severity}</td>
                              <td>
                                {Number(finding.risk_score).toFixed(2)} / {riskScale}
                              </td>
                              <td>{finding.status}</td>
                            </tr>
                          ))
                        ) : (
                          <tr>
                            <td colSpan="6">No active findings remaining.</td>
                          </tr>
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>

                {/* Remediation Overview */}
                <div className="remediation-overview">
                  <h2>Remediation Overview</h2>

                  <div className="remediation-cards">
                    <div className="remediation-card">
                      <span>Open</span>
                      <h3>{statusCounts.Open || 0}</h3>
                    </div>

                    <div className="remediation-card">
                      <span>In Progress</span>
                      <h3>{statusCounts["In Progress"] || 0}</h3>
                    </div>

                    <div className="remediation-card">
                      <span>Resolved</span>
                      <h3>{statusCounts.Resolved || 0}</h3>
                    </div>

                    <div className="remediation-card">
                      <span>Accepted</span>
                      <h3>{statusCounts.Accepted || 0}</h3>
                    </div>
                  </div>

                  <div className="remediation-progress-card">
                    <div className="remediation-progress-header">
                      <h3>
                        Remediation Closure (Resolved + Accepted) · Resolved only:{" "}
                        {summary.resolved_rate ?? 0}%
                      </h3>
                      <strong>{summary.completion_rate ?? 0}%</strong>
                    </div>

                    <div className="remediation-progress">
                      <div
                        className="remediation-progress-fill"
                        style={{ width: `${summary.completion_rate ?? 0}%` }}
                      ></div>
                    </div>
                  </div>
                </div>

                {/* Portfolio Distribution */}
                <div className="dashboard-details">
                  <div className="detail-card">
                    <h3>Finding Status</h3>

                    {Object.entries(statusCounts).map(([status, count]) => {
                      const percentage =
                        totalFindings > 0 ? (count / totalFindings) * 100 : 0;

                      return (
                        <div className="status-item" key={status}>
                          <div className="status-item-header">
                            <span>{status}</span>
                            <strong>{count}</strong>
                          </div>

                          <div className="status-progress">
                            <div
                              className={`status-progress-fill ${status
                                .toLowerCase()
                                .replace(/\s+/g, "-")}`}
                              style={{ width: `${percentage}%` }}
                            ></div>
                          </div>
                        </div>
                      );
                    })}
                  </div>

                  <div className="detail-card">
                    <h3>Active Severity Distribution</h3>

                    {Object.entries(activeSeverityCounts)
                      .filter(([sev, count]) => sev !== "None" || count > 0)
                      .map(([severity, count]) => {
                        const percentage =
                          activeTotal > 0 ? (count / activeTotal) * 100 : 0;

                        return (
                          <div className="status-item" key={severity}>
                            <div className="status-item-header">
                              <span>{severity}</span>
                              <strong>{count}</strong>
                            </div>

                            <div className="status-progress">
                              <div
                                className={`status-progress-fill severity-${severity.toLowerCase()}`}
                                style={{ width: `${percentage}%` }}
                              ></div>
                            </div>
                          </div>
                        );
                      })}
                  </div>
                </div>

                {/* Asset Overview */}
                <div className="asset-overview">
                  <h2>Asset Overview</h2>
                  <p className="asset-overview-description">
                    Summary of registered assets across all environments and criticality tiers.
                  </p>

                  <div className="asset-overview-cards">
                    <div className="asset-overview-card">
                      <span>Production</span>
                      <h3>{assetOverview.production || 0}</h3>
                    </div>

                    <div className="asset-overview-card">
                      <span>Staging</span>
                      <h3>{assetOverview.staging || 0}</h3>
                    </div>

                    <div className="asset-overview-card">
                      <span>Testing</span>
                      <h3>{assetOverview.testing || 0}</h3>
                    </div>

                    <div className="asset-overview-card">
                      <span>Development</span>
                      <h3>{assetOverview.development || 0}</h3>
                    </div>

                    <div className="asset-overview-card critical-asset">
                      <span>Critical Assets</span>
                      <h3>{assetOverview.critical || 0}</h3>
                    </div>

                    <div className="asset-overview-card high-asset">
                      <span>High Criticality Assets</span>
                      <h3>{assetOverview.high || 0}</h3>
                    </div>
                  </div>
                </div>

                {/* Recent Activity */}
                <div className="recent-activity-section">
                  <h2>Recent Activity</h2>
                  <p className="recent-activity-description">
                    Latest remediation actions and status updates recorded in VMRAP.
                  </p>

                  <div className="recent-activity-list">
                    {recentActivities.length > 0 ? (
                      recentActivities.map((activity) => (
                        <div className="activity-item" key={activity.id}>
                          <div className="activity-icon">
                            <Activity size={20} />
                          </div>

                          <div className="activity-content">
                            <div className="activity-header">
                              <h3>{activity.action_type}</h3>
                              <span>{formatTimestamp(activity.created_at)}</span>
                            </div>

                            <p>{activity.description || "No description provided."}</p>

                            <div className="activity-details">
                              <span>Asset: {activity.asset_name}</span>
                              <span>CVE: {activity.cve_id}</span>
                              <span>By: {activity.performed_by}</span>
                            </div>
                          </div>
                        </div>
                      ))
                    ) : (
                      <p className="no-activity">No recent activity available.</p>
                    )}
                  </div>
                </div>
              </>
            )}
          </>
        )}
      </main>
    </div>
  );
}

export default Dashboard;
