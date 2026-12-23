import { useCallback, useEffect, useMemo, useState } from "react";
import {
  ClipboardList,
  History,
  Pencil,
  Plus,
  RefreshCw,
  ShieldAlert,
  Trash2,
  X,
} from "lucide-react";
import api, {
  canDelete,
  canEditCatalog,
  canRemediate,
  formatTimestamp,
  getApiError,
  getStoredRole,
} from "./api";
import "./Findings.css";

const EMPTY_FINDING_FORM = {
  asset_id: "",
  vulnerability_id: "",
  status: "Open",
  assignee: "",
  notes: "",
  due_date: "",
  reason: "",
};

const EMPTY_ACTION_FORM = {
  action_type: "",
  description: "",
};

function Findings() {
  const role = getStoredRole();
  const canCreate = canEditCatalog(role);
  const canUpdate = canRemediate(role);
  const canRemove = canDelete(role);
  const currentUsername = localStorage.getItem("username") || "Unknown";

  const [findings, setFindings] = useState([]);
  const [assets, setAssets] = useState([]);
  const [vulnerabilities, setVulnerabilities] = useState([]);
  const [statuses, setStatuses] = useState([]);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  const [showForm, setShowForm] = useState(false);
  const [formError, setFormError] = useState("");
  const [editingFindingId, setEditingFindingId] = useState(null);
  const [editingOriginalStatus, setEditingOriginalStatus] = useState(null);
  const [formData, setFormData] = useState(EMPTY_FINDING_FORM);

  const [showDeleteModal, setShowDeleteModal] = useState(false);
  const [selectedFinding, setSelectedFinding] = useState(null);

  const [showHistoryModal, setShowHistoryModal] = useState(false);
  const [selectedHistoryFinding, setSelectedHistoryFinding] = useState(null);
  const [remediationActions, setRemediationActions] = useState([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [historyError, setHistoryError] = useState("");
  const [showActionForm, setShowActionForm] = useState(false);
  const [actionFormData, setActionFormData] = useState(EMPTY_ACTION_FORM);

  const [searchTerm, setSearchTerm] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [overdueOnly, setOverdueOnly] = useState(false);

  const fetchFindings = useCallback(async () => {
    try {
      setLoading(true);
      setError("");
      const response = await api.get("/findings");
      setFindings(response.data.findings || []);
    } catch (err) {
      setError(getApiError(err, "Unable to load findings."));
    } finally {
      setLoading(false);
    }
  }, []);

  const fetchFormOptions = useCallback(async () => {
    try {
      const [assetsResponse, vulnerabilitiesResponse, statusesResponse] =
        await Promise.all([
          api.get("/assets"),
          api.get("/vulnerabilities"),
          api.get("/remediation-statuses"),
        ]);
      setAssets(assetsResponse.data.assets || []);
      setVulnerabilities(vulnerabilitiesResponse.data.vulnerabilities || []);
      setStatuses(statusesResponse.data.remediation_statuses || []);
    } catch (err) {
      setError(getApiError(err, "Unable to load form dropdown options."));
    }
  }, []);

  const handleRefreshAll = async () => {
    await Promise.all([fetchFindings(), fetchFormOptions()]);
  };

  useEffect(() => {
    let cancelled = false;
    async function initialLoad() {
      try {
        const [
          findingsResponse,
          assetsResponse,
          vulnerabilitiesResponse,
          statusesResponse,
        ] = await Promise.all([
          api.get("/findings"),
          api.get("/assets"),
          api.get("/vulnerabilities"),
          api.get("/remediation-statuses"),
        ]);
        if (!cancelled) {
          setFindings(findingsResponse.data.findings || []);
          setAssets(assetsResponse.data.assets || []);
          setVulnerabilities(vulnerabilitiesResponse.data.vulnerabilities || []);
          setStatuses(statusesResponse.data.remediation_statuses || []);
          setError("");
        }
      } catch (err) {
        if (!cancelled) {
          setError(getApiError(err, "Unable to load findings."));
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    initialLoad();
    return () => {
      cancelled = true;
    };
  }, []);

  const filteredFindings = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    return findings.filter((finding) => {
      const matchesSearch =
        !q ||
        finding.asset_name?.toLowerCase().includes(q) ||
        finding.cve_id?.toLowerCase().includes(q) ||
        finding.title?.toLowerCase().includes(q) ||
        finding.assignee?.toLowerCase().includes(q);
      const matchesStatus =
        !statusFilter ||
        (finding.status || "").toLowerCase() === statusFilter.toLowerCase();
      const matchesSeverity =
        !severityFilter ||
        (finding.severity || "").toLowerCase() === severityFilter.toLowerCase();
      const matchesOverdue = !overdueOnly || Boolean(finding.is_overdue);
      return matchesSearch && matchesStatus && matchesSeverity && matchesOverdue;
    });
  }, [findings, searchTerm, statusFilter, severityFilter, overdueOnly]);

  const closeHistoryModal = () => {
    setShowHistoryModal(false);
    setSelectedHistoryFinding(null);
    setRemediationActions([]);
    setShowActionForm(false);
    setActionFormData(EMPTY_ACTION_FORM);
    setHistoryError("");
  };

  const fetchRemediationHistory = async (finding) => {
    try {
      setHistoryLoading(true);
      setHistoryError("");
      setSelectedHistoryFinding(finding);
      setShowActionForm(false);
      setActionFormData(EMPTY_ACTION_FORM);

      const response = await api.get(`/findings/${finding.id}/actions`);
      setRemediationActions(response.data.remediation_actions || []);
      setShowHistoryModal(true);
    } catch (err) {
      setHistoryError(getApiError(err, "Unable to load remediation history."));
      setError(getApiError(err, "Unable to load remediation history."));
    } finally {
      setHistoryLoading(false);
    }
  };

  const handleSaveRemediationAction = async (e) => {
    e.preventDefault();
    if (submitting || !selectedHistoryFinding) return;

    try {
      setSubmitting(true);
      setHistoryError("");

      await api.post(
        `/findings/${selectedHistoryFinding.id}/actions`,
        actionFormData
      );

      setMessage("Remediation action recorded successfully!");
      setActionFormData(EMPTY_ACTION_FORM);
      setShowActionForm(false);

      const response = await api.get(
        `/findings/${selectedHistoryFinding.id}/actions`
      );
      setRemediationActions(response.data.remediation_actions || []);
    } catch (err) {
      setHistoryError(getApiError(err, "Unable to record remediation action."));
    } finally {
      setSubmitting(false);
    }
  };

  const handleActionFormChange = (e) => {
    const { name, value } = e.target;
    setActionFormData((prev) => ({ ...prev, [name]: value }));
  };

  const closeFindingForm = () => {
    setShowForm(false);
    setEditingFindingId(null);
    setEditingOriginalStatus(null);
    setFormError("");
    setFormData(EMPTY_FINDING_FORM);
  };

  const handleAddFinding = () => {
    setEditingFindingId(null);
    setEditingOriginalStatus(null);
    setFormError("");
    setMessage("");
    setError("");
    setFormData(EMPTY_FINDING_FORM);
    setShowForm(true);
  };

  const handleEditFinding = (finding) => {
    setEditingFindingId(finding.id);
    setEditingOriginalStatus(finding.status || "Open");
    setFormError("");
    setMessage("");
    setError("");
    setFormData({
      asset_id: String(finding.asset_id),
      vulnerability_id: String(finding.vulnerability_id),
      status: finding.status || "Open",
      assignee: finding.assignee || "",
      notes: finding.notes || "",
      due_date: finding.due_date || "",
      reason: "",
    });
    setShowForm(true);
  };

  const handleDeleteClick = (finding) => {
    setSelectedFinding(finding);
    setShowDeleteModal(true);
  };

  const handleConfirmDelete = async () => {
    if (!selectedFinding || submitting) return;
    try {
      setSubmitting(true);
      setError("");
      await api.delete(`/findings/${selectedFinding.id}`);
      setMessage("Finding deleted successfully!");
      setShowDeleteModal(false);
      setSelectedFinding(null);
      await fetchFindings();
    } catch (err) {
      setMessage("");
      setError(getApiError(err, "Unable to delete finding."));
      setShowDeleteModal(false);
      setSelectedFinding(null);
    } finally {
      setSubmitting(false);
    }
  };

  const handleChange = (e) => {
    const { name, value } = e.target;
    setFormData((prevData) => ({ ...prevData, [name]: value }));
  };

  const isReopening =
    Boolean(editingFindingId) &&
    ["Resolved", "Accepted"].includes(editingOriginalStatus) &&
    ["Open", "In Progress"].includes(formData.status);

  const isAcceptingRisk =
    formData.status === "Accepted" &&
    (!editingFindingId || editingOriginalStatus !== "Accepted");

  const requiresReason = isReopening || isAcceptingRisk;

  const handleSaveFinding = async (e) => {
    e.preventDefault();
    if (submitting) return;

    const payload = {
      status: formData.status,
      assignee: formData.assignee.trim() || null,
      notes: formData.notes.trim() || null,
      due_date: formData.due_date || null,
    };

    if (formData.reason.trim()) {
      payload.reason = formData.reason.trim();
    }

    if (!editingFindingId || role !== "remediator") {
      payload.asset_id = Number(formData.asset_id);
      payload.vulnerability_id = Number(formData.vulnerability_id);
    }

    try {
      setSubmitting(true);
      setFormError("");
      setError("");

      if (editingFindingId) {
        await api.put(`/findings/${editingFindingId}`, payload);
        setMessage("Finding updated successfully!");
      } else {
        await api.post("/findings", payload);
        setMessage("Finding added successfully!");
      }

      closeFindingForm();
      await fetchFindings();
    } catch (err) {
      setMessage("");
      setFormError(getApiError(err, "Unable to save finding."));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="findings-container">
      <div className="findings-header">
        <div>
          <h2>Findings Management</h2>
          <p>Track vulnerabilities identified across your assets and SLAs.</p>
        </div>

        <div className="findings-header-actions">
          {canCreate && (
            <button
              type="button"
              className="add-finding-button"
              onClick={handleAddFinding}
            >
              <Plus size={16} />
              Add Finding
            </button>
          )}

          <button
            type="button"
            onClick={handleRefreshAll}
            className="refresh-findings-button"
          >
            <RefreshCw size={16} />
            Refresh
          </button>
        </div>
      </div>

      {error && <div className="findings-error">{error}</div>}
      {message && <div className="findings-success">{message}</div>}

      <div className="findings-summary">
        <ClipboardList size={30} />
        <div>
          <p>Total Findings</p>
          <h2>{findings.length}</h2>
        </div>
      </div>

      <div className="filter-bar">
        <input
          type="text"
          placeholder="Search asset, CVE, title, assignee..."
          value={searchTerm}
          onChange={(e) => setSearchTerm(e.target.value)}
        />
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
        >
          <option value="">All Statuses</option>
          {statuses.map((s) => (
            <option key={s.id} value={s.name}>
              {s.name}
            </option>
          ))}
        </select>
        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
        >
          <option value="">All Severities</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
          <option value="None">None</option>
        </select>
        <label className="checkbox-filter">
          <input
            type="checkbox"
            checked={overdueOnly}
            onChange={(e) => setOverdueOnly(e.target.checked)}
          />
          Overdue only
        </label>
      </div>

      {showForm && (
        <div className="finding-form-overlay">
          <div className="finding-form">
            <div className="finding-form-header">
              <h3>{editingFindingId ? "Edit Finding" : "Add New Finding"}</h3>
              <button
                type="button"
                onClick={closeFindingForm}
                className="close-finding-form"
              >
                <X size={20} />
              </button>
            </div>

            {formError && <div className="findings-error">{formError}</div>}

            <form onSubmit={handleSaveFinding}>
              <div className="finding-form-grid">
                <div className="finding-form-group">
                  <label>Asset *</label>
                  <select
                    name="asset_id"
                    value={formData.asset_id}
                    onChange={handleChange}
                    disabled={Boolean(editingFindingId) && role === "remediator"}
                    required
                  >
                    <option value="">Select Asset</option>
                    {assets.map((asset) => (
                      <option key={asset.id} value={asset.id}>
                        {asset.name} ({asset.criticality})
                      </option>
                    ))}
                  </select>
                </div>

                <div className="finding-form-group">
                  <label>Vulnerability *</label>
                  <select
                    name="vulnerability_id"
                    value={formData.vulnerability_id}
                    onChange={handleChange}
                    disabled={Boolean(editingFindingId) && role === "remediator"}
                    required
                  >
                    <option value="">Select Vulnerability</option>
                    {vulnerabilities.map((vulnerability) => (
                      <option key={vulnerability.id} value={vulnerability.id}>
                        {vulnerability.cve_id} - {vulnerability.title}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="finding-form-group">
                  <label>Remediation Status</label>
                  <select
                    name="status"
                    value={formData.status}
                    onChange={handleChange}
                  >
                    {statuses.map((status) => (
                      <option key={status.id} value={status.name}>
                        {status.name}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="finding-form-group">
                  <label>Assignee</label>
                  <input
                    type="text"
                    name="assignee"
                    value={formData.assignee}
                    onChange={handleChange}
                    placeholder="Enter responsible person or team"
                  />
                </div>

                <div className="finding-form-group">
                  <label>Due Date (auto-assigned by SLA if blank)</label>
                  <input
                    type="date"
                    name="due_date"
                    value={formData.due_date}
                    onChange={handleChange}
                  />
                </div>

                <div className="finding-form-group">
                  <label>
                    Notes {isAcceptingRisk ? "(required for Accepted) *" : ""}
                  </label>
                  <textarea
                    name="notes"
                    value={formData.notes}
                    onChange={handleChange}
                    placeholder="Enter findings, observations, or justification"
                    rows="3"
                    required={isAcceptingRisk && !formData.reason.trim()}
                  />
                </div>

                {requiresReason && (
                  <div className="finding-form-group">
                    <label>
                      {isReopening
                        ? "Reopen Reason *"
                        : "Risk Acceptance Justification *"}
                    </label>
                    <input
                      type="text"
                      name="reason"
                      value={formData.reason}
                      onChange={handleChange}
                      placeholder={
                        isReopening
                          ? "Explain why this finding is being reopened"
                          : "Explain compensating controls or approval basis"
                      }
                      required={isReopening || !formData.notes.trim()}
                    />
                  </div>
                )}
              </div>

              <div className="finding-form-actions">
                <button
                  type="button"
                  className="cancel-finding-button"
                  onClick={closeFindingForm}
                >
                  Cancel
                </button>

                <button
                  type="submit"
                  className={
                    editingFindingId
                      ? "update-finding-button"
                      : "save-finding-button"
                  }
                  disabled={submitting}
                >
                  {submitting
                    ? "Saving..."
                    : editingFindingId
                      ? "Update Finding"
                      : "Save Finding"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      <div className="findings-table-container">
        {loading ? (
          <p className="findings-loading">Loading findings...</p>
        ) : filteredFindings.length === 0 ? (
          <p className="findings-empty">No findings found.</p>
        ) : (
          <table className="findings-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Asset</th>
                <th>CVE ID</th>
                <th>Vulnerability</th>
                <th>Severity</th>
                <th>Status</th>
                <th>Assignee</th>
                <th>Risk Score</th>
                <th>Due Date</th>
                <th>Actions</th>
              </tr>
            </thead>

            <tbody>
              {filteredFindings.map((finding) => (
                <tr key={finding.id}>
                  <td>{finding.id}</td>
                  <td>{finding.asset_name}</td>
                  <td>{finding.cve_id}</td>
                  <td>{finding.title}</td>
                  <td>
                    <span
                      className={`finding-severity ${(
                        finding.severity || "none"
                      ).toLowerCase()}`}
                    >
                      {finding.severity}
                    </span>
                  </td>
                  <td>{finding.status}</td>
                  <td>{finding.assignee || "Unassigned"}</td>
                  <td>
                    {Number(finding.risk_score).toFixed(2)} /{" "}
                    {finding.risk_scale || 10}
                  </td>
                  <td>
                    {finding.due_date || "Not set"}
                    {finding.is_overdue && (
                      <span className="overdue-pill">Overdue</span>
                    )}
                  </td>
                  <td>
                    <div className="finding-row-actions">
                      {canUpdate && (
                        <button
                          type="button"
                          className="edit-finding-button"
                          onClick={() => handleEditFinding(finding)}
                        >
                          <Pencil size={16} />
                          Edit
                        </button>
                      )}

                      <button
                        type="button"
                        className="history-finding-button"
                        onClick={() => fetchRemediationHistory(finding)}
                      >
                        <History size={16} />
                        History
                      </button>

                      {canRemove && (
                        <button
                          type="button"
                          className="delete-finding-button"
                          onClick={() => handleDeleteClick(finding)}
                        >
                          <Trash2 size={16} />
                          Delete
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {showHistoryModal && selectedHistoryFinding && (
        <div className="history-modal-overlay">
          <div className="history-modal">
            <div className="history-modal-header">
              <div>
                <h3>Remediation History</h3>
                <p>
                  {selectedHistoryFinding.asset_name} -{" "}
                  {selectedHistoryFinding.cve_id}
                </p>
              </div>

              <button type="button" onClick={closeHistoryModal}>
                <X size={20} />
              </button>
            </div>

            <div className="history-modal-content">
              {historyError && (
                <div className="findings-error">{historyError}</div>
              )}

              {canUpdate && !showActionForm && (
                <button
                  type="button"
                  className="add-remediation-button"
                  onClick={() => {
                    setHistoryError("");
                    setShowActionForm(true);
                  }}
                >
                  <Plus size={16} />
                  Add Remediation Action
                </button>
              )}

              {canUpdate && showActionForm && (
                <form
                  className="remediation-action-form"
                  onSubmit={handleSaveRemediationAction}
                >
                  <h4>Record New Action (as {currentUsername})</h4>

                  <div className="remediation-form-group">
                    <label>Action Type *</label>
                    <select
                      name="action_type"
                      value={actionFormData.action_type}
                      onChange={handleActionFormChange}
                      required
                    >
                      <option value="">Select Action Type</option>
                      <option value="Patch Applied">Patch Applied</option>
                      <option value="Configuration Changed">
                        Configuration Changed
                      </option>
                      <option value="Investigation Completed">
                        Investigation Completed
                      </option>
                      <option value="Vulnerability Verified">
                        Vulnerability Verified
                      </option>
                      <option value="Other">Other</option>
                    </select>
                  </div>

                  <div className="remediation-form-group">
                    <label>Description</label>
                    <textarea
                      name="description"
                      value={actionFormData.description}
                      onChange={handleActionFormChange}
                      placeholder="Describe the remediation action..."
                      rows="3"
                    />
                  </div>

                  <div className="remediation-form-actions">
                    <button
                      type="button"
                      onClick={() => {
                        setShowActionForm(false);
                        setActionFormData(EMPTY_ACTION_FORM);
                        setHistoryError("");
                      }}
                    >
                      Cancel
                    </button>

                    <button type="submit" disabled={submitting}>
                      {submitting ? "Saving..." : "Save Action"}
                    </button>
                  </div>
                </form>
              )}

              {historyLoading ? (
                <p>Loading remediation history...</p>
              ) : remediationActions.length === 0 ? (
                <p>No remediation actions recorded yet.</p>
              ) : (
                remediationActions.map((action) => (
                  <div className="history-item" key={action.id}>
                    <h4>{action.action_type}</h4>
                    <p>{action.description || "No description provided."}</p>
                    <div className="history-item-details">
                      <span>Performed by: {action.performed_by}</span>
                      <span>{formatTimestamp(action.created_at)}</span>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {showDeleteModal && selectedFinding && (
        <div className="delete-finding-overlay">
          <div className="delete-finding-modal">
            <div className="delete-finding-icon">
              <ShieldAlert size={28} />
            </div>

            <h3>Delete Finding?</h3>
            <p>
              Are you sure you want to delete this finding for{" "}
              <strong>{selectedFinding.asset_name}</strong> (
              {selectedFinding.cve_id})? This action cannot be undone.
            </p>

            <div className="delete-finding-actions">
              <button
                type="button"
                className="cancel-delete-finding"
                onClick={() => {
                  setShowDeleteModal(false);
                  setSelectedFinding(null);
                }}
              >
                Cancel
              </button>

              <button
                type="button"
                className="confirm-delete-finding"
                onClick={handleConfirmDelete}
                disabled={submitting}
              >
                {submitting ? "Deleting..." : "Delete"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default Findings;
