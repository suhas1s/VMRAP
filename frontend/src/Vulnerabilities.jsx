import { useCallback, useEffect, useMemo, useState } from "react";
import { Bug, Eye, Pencil, Plus, RefreshCw, ShieldAlert, Trash2, X } from "lucide-react";
import api, {
  canDelete,
  canEditCatalog,
  deriveSeverity,
  getApiError,
  getStoredRole,
} from "./api";
import "./Vulnerabilities.css";

const EMPTY_FORM = {
  cve_id: "",
  cwe_id: "",
  title: "",
  description: "",
  cvss_score: "",
  severity: "Medium",
  published_date: "",
};

function Vulnerabilities() {
  const role = getStoredRole();
  const canWrite = canEditCatalog(role);
  const canRemove = canDelete(role);

  const [vulnerabilities, setVulnerabilities] = useState([]);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  const [showForm, setShowForm] = useState(false);
  const [editingVulnerabilityId, setEditingVulnerabilityId] = useState(null);
  const [showDeleteModal, setShowDeleteModal] = useState(false);
  const [selectedVulnerability, setSelectedVulnerability] = useState(null);
  const [detailVulnerability, setDetailVulnerability] = useState(null);
  const [formData, setFormData] = useState(EMPTY_FORM);

  const [searchTerm, setSearchTerm] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");

  const fetchVulnerabilities = useCallback(async () => {
    try {
      setLoading(true);
      setError("");
      const response = await api.get("/vulnerabilities");
      setVulnerabilities(response.data.vulnerabilities || []);
    } catch (err) {
      setError(getApiError(err, "Unable to load vulnerabilities."));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    async function initialLoad() {
      try {
        const response = await api.get("/vulnerabilities");
        if (!cancelled) {
          setVulnerabilities(response.data.vulnerabilities || []);
          setError("");
        }
      } catch (err) {
        if (!cancelled) {
          setError(getApiError(err, "Unable to load vulnerabilities."));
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

  const filteredVulnerabilities = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    return vulnerabilities.filter((vuln) => {
      const matchesSearch =
        !q ||
        vuln.cve_id?.toLowerCase().includes(q) ||
        vuln.cwe_id?.toLowerCase().includes(q) ||
        vuln.title?.toLowerCase().includes(q) ||
        vuln.description?.toLowerCase().includes(q);
      const matchesSeverity =
        !severityFilter ||
        (vuln.severity || "").toLowerCase() === severityFilter.toLowerCase();
      return matchesSearch && matchesSeverity;
    });
  }, [vulnerabilities, searchTerm, severityFilter]);

  const handleChange = (e) => {
    const { name, value } = e.target;
    setFormData((prev) => {
      const updated = { ...prev, [name]: value };
      if (name === "cvss_score") {
        const derived = deriveSeverity(value);
        if (derived) updated.severity = derived;
      }
      return updated;
    });
  };

  const resetForm = () => {
    setShowForm(false);
    setEditingVulnerabilityId(null);
    setFormData(EMPTY_FORM);
  };

  const handleSaveVulnerability = async (e) => {
    e.preventDefault();
    if (submitting) return;

    const score = Number(formData.cvss_score);
    const derived = deriveSeverity(score);
    if (!derived || score < 0 || score > 10) {
      setError("CVSS score must be a number between 0.0 and 10.0.");
      return;
    }

    const payload = {
      cve_id: formData.cve_id.trim().toUpperCase(),
      cwe_id: formData.cwe_id.trim().toUpperCase() || null,
      title: formData.title.trim(),
      description: formData.description.trim() || null,
      cvss_score: score,
      severity: derived,
      published_date: formData.published_date || null,
    };

    try {
      setSubmitting(true);
      setError("");

      if (editingVulnerabilityId) {
        const res = await api.put(
          `/vulnerabilities/${editingVulnerabilityId}`,
          payload
        );
        const recalc = res.data?.recalculated_findings || 0;
        setMessage(
          recalc > 0
            ? `Vulnerability updated! Recalculated risk score for ${recalc} linked finding(s).`
            : "Vulnerability updated successfully!"
        );
      } else {
        await api.post("/vulnerabilities", payload);
        setMessage("Vulnerability added successfully!");
      }

      resetForm();
      await fetchVulnerabilities();
    } catch (err) {
      setMessage("");
      setError(getApiError(err, "Unable to save vulnerability."));
    } finally {
      setSubmitting(false);
    }
  };

  const handleEditVulnerability = (vulnerability) => {
    setEditingVulnerabilityId(vulnerability.id);
    setFormData({
      cve_id: vulnerability.cve_id || "",
      cwe_id: vulnerability.cwe_id || "",
      title: vulnerability.title || "",
      description: vulnerability.description || "",
      cvss_score: vulnerability.cvss_score ?? "",
      severity:
        deriveSeverity(vulnerability.cvss_score) ||
        vulnerability.severity ||
        "Medium",
      published_date: vulnerability.published_date || "",
    });
    setMessage("");
    setError("");
    setShowForm(true);
  };

  const handleDeleteVulnerability = (vulnerability) => {
    setSelectedVulnerability(vulnerability);
    setShowDeleteModal(true);
  };

  const confirmDeleteVulnerability = async () => {
    if (!selectedVulnerability || submitting) return;

    try {
      setSubmitting(true);
      setError("");
      await api.delete(`/vulnerabilities/${selectedVulnerability.id}`);
      setMessage("Vulnerability deleted successfully!");
      setShowDeleteModal(false);
      setSelectedVulnerability(null);
      await fetchVulnerabilities();
    } catch (err) {
      setMessage("");
      setError(getApiError(err, "Unable to delete vulnerability."));
      setShowDeleteModal(false);
      setSelectedVulnerability(null);
    } finally {
      setSubmitting(false);
    }
  };

  const [todayIso] = useState(() => new Date().toISOString().slice(0, 10));

  return (
    <div className="vulnerabilities-container">
      <div className="vulnerabilities-header">
        <div>
          <h2>Vulnerability Management</h2>
          <p>Manage and track security vulnerabilities (CVSS v3.1 / v4.0 bands).</p>
        </div>

        <div className="vulnerability-actions">
          {canWrite && (
            <button
              type="button"
              onClick={() => {
                setEditingVulnerabilityId(null);
                setFormData(EMPTY_FORM);
                setMessage("");
                setError("");
                setShowForm(true);
              }}
            >
              <Plus size={17} />
              Add Vulnerability
            </button>
          )}

          <button type="button" onClick={fetchVulnerabilities}>
            <RefreshCw size={17} />
            Refresh
          </button>
        </div>
      </div>

      {showForm && canWrite && (
        <div className="vulnerability-form-container">
          <div className="vulnerability-form-header">
            <h3>
              {editingVulnerabilityId
                ? "Edit Vulnerability"
                : "Add New Vulnerability"}
            </h3>

            <button
              type="button"
              className="vulnerability-close-button"
              onClick={resetForm}
            >
              <X size={20} />
            </button>
          </div>

          <form onSubmit={handleSaveVulnerability}>
            <div className="vulnerability-form-grid">
              <div className="form-group">
                <label>CVE ID *</label>
                <input
                  type="text"
                  name="cve_id"
                  placeholder="Example: CVE-2021-44228"
                  value={formData.cve_id}
                  onChange={handleChange}
                  required
                />
              </div>

              <div className="form-group">
                <label>CWE ID</label>
                <input
                  type="text"
                  name="cwe_id"
                  placeholder="Example: CWE-502"
                  value={formData.cwe_id}
                  onChange={handleChange}
                />
              </div>

              <div className="form-group">
                <label>Vulnerability Title *</label>
                <input
                  type="text"
                  name="title"
                  placeholder="Enter vulnerability title"
                  value={formData.title}
                  onChange={handleChange}
                  required
                />
              </div>

              <div className="form-group">
                <label>CVSS Score (0.0 – 10.0) *</label>
                <input
                  type="number"
                  name="cvss_score"
                  placeholder="0.0 - 10.0"
                  min="0"
                  max="10"
                  step="0.1"
                  value={formData.cvss_score}
                  onChange={handleChange}
                  required
                />
                {editingVulnerabilityId && (
                  <small className="form-hint">
                    Changing CVSS score automatically recalculates linked finding risk scores.
                  </small>
                )}
              </div>

              <div className="form-group">
                <label>Severity (Auto-derived from CVSS)</label>
                <input
                  type="text"
                  name="severity"
                  value={deriveSeverity(formData.cvss_score) || "Enter CVSS score"}
                  readOnly
                />
              </div>

              <div className="form-group">
                <label>Published Date</label>
                <input
                  type="date"
                  name="published_date"
                  max={todayIso}
                  value={formData.published_date}
                  onChange={handleChange}
                />
              </div>

              <div className="form-group full-width">
                <label>Description</label>
                <textarea
                  name="description"
                  placeholder="Enter vulnerability description"
                  value={formData.description}
                  onChange={handleChange}
                  rows="4"
                />
              </div>
            </div>

            <div className="form-action-bar">
              <button type="button" className="secondary-button" onClick={resetForm}>
                Cancel
              </button>
              <button
                type="submit"
                className="submit-vulnerability-button"
                disabled={submitting}
              >
                {submitting
                  ? "Saving..."
                  : editingVulnerabilityId
                    ? "Update Vulnerability"
                    : "Save Vulnerability"}
              </button>
            </div>
          </form>
        </div>
      )}

      {showDeleteModal && selectedVulnerability && (
        <div className="delete-modal-overlay">
          <div className="delete-modal">
            <div className="delete-modal-icon">
              <ShieldAlert size={28} />
            </div>

            <h3>Delete Vulnerability?</h3>
            <p>
              Are you sure you want to delete{" "}
              <strong>{selectedVulnerability.cve_id}</strong>? This action
              cannot be undone.
            </p>

            <div className="delete-modal-actions">
              <button
                type="button"
                className="cancel-delete-button"
                onClick={() => {
                  setShowDeleteModal(false);
                  setSelectedVulnerability(null);
                }}
              >
                Cancel
              </button>

              <button
                type="button"
                className="confirm-delete-button"
                onClick={confirmDeleteVulnerability}
                disabled={submitting}
              >
                {submitting ? "Deleting..." : "Delete"}
              </button>
            </div>
          </div>
        </div>
      )}

      {detailVulnerability && (
        <div className="delete-modal-overlay">
          <div className="detail-modal">
            <div className="detail-modal-header">
              <div>
                <h3>{detailVulnerability.cve_id}</h3>
                <p>{detailVulnerability.title}</p>
              </div>
              <button
                type="button"
                className="close-button"
                onClick={() => setDetailVulnerability(null)}
              >
                <X size={20} />
              </button>
            </div>
            <div className="detail-modal-grid">
              <div>
                <strong>Severity:</strong> {detailVulnerability.severity}
              </div>
              <div>
                <strong>CVSS Score:</strong> {detailVulnerability.cvss_score} / 10
              </div>
              <div>
                <strong>CWE ID:</strong> {detailVulnerability.cwe_id || "-"}
              </div>
              <div>
                <strong>Published:</strong>{" "}
                {detailVulnerability.published_date || "-"}
              </div>
            </div>
            <div className="detail-modal-description">
              <strong>Description</strong>
              <p>
                {detailVulnerability.description ||
                  "No description provided."}
              </p>
            </div>
          </div>
        </div>
      )}

      {message && <p className="vulnerability-success">{message}</p>}
      {error && <p className="vulnerability-error">{error}</p>}

      <div className="vulnerability-summary">
        <Bug size={30} />
        <div>
          <p>Total Vulnerabilities</p>
          <h2>{vulnerabilities.length}</h2>
        </div>
      </div>

      <div className="filter-bar">
        <input
          type="text"
          placeholder="Search CVE, CWE, title, description..."
          value={searchTerm}
          onChange={(e) => setSearchTerm(e.target.value)}
        />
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
      </div>

      <div className="vulnerabilities-table-container">
        <h3>
          Vulnerability Records ({filteredVulnerabilities.length}
          {filteredVulnerabilities.length !== vulnerabilities.length
            ? ` of ${vulnerabilities.length}`
            : ""}
          )
        </h3>

        {loading ? (
          <p>Loading vulnerabilities...</p>
        ) : filteredVulnerabilities.length === 0 ? (
          <p>No vulnerabilities found.</p>
        ) : (
          <table className="vulnerabilities-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>CVE ID</th>
                <th>Title</th>
                <th>CWE ID</th>
                <th>CVSS Score</th>
                <th>Severity</th>
                <th>Published Date</th>
                <th>Actions</th>
              </tr>
            </thead>

            <tbody>
              {filteredVulnerabilities.map((vulnerability) => (
                <tr key={vulnerability.id}>
                  <td>{vulnerability.id}</td>
                  <td>{vulnerability.cve_id}</td>
                  <td>{vulnerability.title}</td>
                  <td>{vulnerability.cwe_id || "-"}</td>
                  <td>{vulnerability.cvss_score}</td>
                  <td>
                    <span
                      className={`vulnerability-severity ${(
                        vulnerability.severity || "none"
                      ).toLowerCase()}`}
                    >
                      {vulnerability.severity || "Unknown"}
                    </span>
                  </td>
                  <td>{vulnerability.published_date || "-"}</td>
                  <td>
                    <div className="vulnerability-row-actions">
                      <button
                        type="button"
                        onClick={() => setDetailVulnerability(vulnerability)}
                      >
                        <Eye size={16} />
                        View
                      </button>

                      {canWrite && (
                        <button
                          type="button"
                          onClick={() => handleEditVulnerability(vulnerability)}
                        >
                          <Pencil size={16} />
                          Edit
                        </button>
                      )}

                      {canRemove && (
                        <button
                          type="button"
                          onClick={() => handleDeleteVulnerability(vulnerability)}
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
    </div>
  );
}

export default Vulnerabilities;
