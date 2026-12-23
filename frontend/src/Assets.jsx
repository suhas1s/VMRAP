import { useCallback, useEffect, useMemo, useState } from "react";
import { Pencil, Plus, RefreshCw, Server, Trash2, X } from "lucide-react";
import api, {
  canDelete,
  canEditCatalog,
  getApiError,
  getStoredRole,
} from "./api";
import "./Assets.css";

const EMPTY_FORM = {
  name: "",
  asset_type: "",
  ip_address: "",
  environment: "",
  criticality: "Medium",
  owner: "",
};

function Assets() {
  const role = getStoredRole();
  const canWrite = canEditCatalog(role);
  const canRemove = canDelete(role);

  const [assets, setAssets] = useState([]);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [showForm, setShowForm] = useState(false);
  const [editingAssetId, setEditingAssetId] = useState(null);
  const [showDeleteModal, setShowDeleteModal] = useState(false);
  const [selectedAsset, setSelectedAsset] = useState(null);
  const [formData, setFormData] = useState(EMPTY_FORM);

  const [searchTerm, setSearchTerm] = useState("");
  const [envFilter, setEnvFilter] = useState("");
  const [critFilter, setCritFilter] = useState("");

  const fetchAssets = useCallback(async () => {
    try {
      setLoading(true);
      setError("");
      const response = await api.get("/assets");
      setAssets(response.data.assets || []);
    } catch (err) {
      setError(getApiError(err, "Unable to load assets. Please try again."));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    async function initialLoad() {
      try {
        const response = await api.get("/assets");
        if (!cancelled) {
          setAssets(response.data.assets || []);
          setError("");
        }
      } catch (err) {
        if (!cancelled) {
          setError(getApiError(err, "Unable to load assets. Please try again."));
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

  const filteredAssets = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    return assets.filter((asset) => {
      const matchesSearch =
        !q ||
        asset.name?.toLowerCase().includes(q) ||
        asset.asset_type?.toLowerCase().includes(q) ||
        asset.ip_address?.toLowerCase().includes(q) ||
        asset.owner?.toLowerCase().includes(q);
      const matchesEnv =
        !envFilter ||
        (asset.environment || "").toLowerCase() === envFilter.toLowerCase();
      const matchesCrit =
        !critFilter ||
        (asset.criticality || "").toLowerCase() === critFilter.toLowerCase();
      return matchesSearch && matchesEnv && matchesCrit;
    });
  }, [assets, searchTerm, envFilter, critFilter]);

  const handleChange = (e) => {
    setFormData((prev) => ({ ...prev, [e.target.name]: e.target.value }));
  };

  const resetForm = () => {
    setShowForm(false);
    setEditingAssetId(null);
    setFormData(EMPTY_FORM);
  };

  const handleAddAsset = async (e) => {
    e.preventDefault();
    if (submitting) return;

    const payload = {
      name: formData.name.trim(),
      asset_type: formData.asset_type,
      ip_address: formData.ip_address.trim() || null,
      environment: formData.environment || null,
      criticality: formData.criticality,
      owner: formData.owner.trim() || null,
    };

    try {
      setSubmitting(true);
      setError("");

      if (editingAssetId) {
        const res = await api.put(`/assets/${editingAssetId}`, payload);
        const recalc = res.data?.recalculated_findings || 0;
        setMessage(
          recalc > 0
            ? `Asset updated successfully! Recalculated risk score for ${recalc} linked finding(s).`
            : "Asset updated successfully!"
        );
      } else {
        await api.post("/assets", payload);
        setMessage("Asset added successfully!");
      }

      resetForm();
      await fetchAssets();
    } catch (err) {
      setMessage("");
      setError(getApiError(err, "Unable to save asset."));
    } finally {
      setSubmitting(false);
    }
  };

  const handleEditAsset = (asset) => {
    setEditingAssetId(asset.id);
    setFormData({
      name: asset.name || "",
      asset_type: asset.asset_type || "",
      ip_address: asset.ip_address || "",
      environment: asset.environment || "",
      criticality: asset.criticality || "Medium",
      owner: asset.owner || "",
    });
    setShowForm(true);
    setMessage("");
    setError("");
  };

  const handleDeleteAsset = (asset) => {
    setSelectedAsset(asset);
    setShowDeleteModal(true);
  };

  const confirmDeleteAsset = async () => {
    if (!selectedAsset || submitting) return;

    try {
      setSubmitting(true);
      setError("");
      await api.delete(`/assets/${selectedAsset.id}`);
      setMessage("Asset deleted successfully!");
      setShowDeleteModal(false);
      setSelectedAsset(null);
      await fetchAssets();
    } catch (err) {
      setMessage("");
      setError(getApiError(err, "Unable to delete asset."));
      setShowDeleteModal(false);
      setSelectedAsset(null);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="assets-container">
      <div className="assets-header">
        <div>
          <h2>Asset Management</h2>
          <p>Manage and monitor your organization&apos;s assets.</p>
        </div>

        <div className="asset-actions">
          {canWrite && (
            <button
              type="button"
              onClick={() => {
                setEditingAssetId(null);
                setFormData(EMPTY_FORM);
                setMessage("");
                setError("");
                setShowForm(true);
              }}
            >
              <Plus size={17} />
              Add Asset
            </button>
          )}

          <button type="button" onClick={fetchAssets}>
            <RefreshCw size={17} />
            Refresh
          </button>
        </div>
      </div>

      {message && <p className="assets-success">{message}</p>}
      {error && <p className="assets-error">{error}</p>}

      {showForm && canWrite && (
        <div className="asset-form-container">
          <div className="asset-form-header">
            <h3>{editingAssetId ? "Edit Asset" : "Add New Asset"}</h3>
            <button type="button" className="close-button" onClick={resetForm}>
              <X size={20} />
            </button>
          </div>

          <form onSubmit={handleAddAsset}>
            <div className="asset-form-grid">
              <div className="form-group">
                <label>Asset Name *</label>
                <input
                  type="text"
                  name="name"
                  value={formData.name}
                  onChange={handleChange}
                  placeholder="Enter asset name"
                  required
                />
              </div>

              <div className="form-group">
                <label>Asset Type *</label>
                <select
                  name="asset_type"
                  value={formData.asset_type}
                  onChange={handleChange}
                  required
                >
                  <option value="">Select Type</option>
                  <option value="Server">Server</option>
                  <option value="Workstation">Workstation</option>
                  <option value="Network Device">Network Device</option>
                  <option value="Database">Database</option>
                  <option value="Web Application">Web Application</option>
                  <option value="Other">Other</option>
                </select>
              </div>

              <div className="form-group">
                <label>IP Address / Hostname</label>
                <input
                  type="text"
                  name="ip_address"
                  value={formData.ip_address}
                  onChange={handleChange}
                  placeholder="192.168.1.10 or app.internal"
                />
              </div>

              <div className="form-group">
                <label>Environment</label>
                <select
                  name="environment"
                  value={formData.environment}
                  onChange={handleChange}
                >
                  <option value="">Select Environment</option>
                  <option value="Production">Production</option>
                  <option value="Staging">Staging</option>
                  <option value="Testing">Testing</option>
                  <option value="Development">Development</option>
                </select>
              </div>

              <div className="form-group">
                <label>Criticality</label>
                <select
                  name="criticality"
                  value={formData.criticality}
                  onChange={handleChange}
                >
                  <option value="Critical">Critical</option>
                  <option value="High">High</option>
                  <option value="Medium">Medium</option>
                  <option value="Low">Low</option>
                </select>
                {editingAssetId && (
                  <small className="form-hint">
                    Changing criticality automatically recalculates linked finding risk scores.
                  </small>
                )}
              </div>

              <div className="form-group">
                <label>Owner</label>
                <input
                  type="text"
                  name="owner"
                  value={formData.owner}
                  onChange={handleChange}
                  placeholder="Enter asset owner"
                />
              </div>
            </div>

            <div className="form-action-bar">
              <button type="button" className="secondary-button" onClick={resetForm}>
                Cancel
              </button>
              <button
                type="submit"
                className="submit-asset-button"
                disabled={submitting}
              >
                {submitting
                  ? "Saving..."
                  : editingAssetId
                    ? "Update Asset"
                    : "Save Asset"}
              </button>
            </div>
          </form>
        </div>
      )}

      <div className="assets-summary">
        <Server size={28} />
        <div>
          <p>Total Assets</p>
          <h2>{assets.length}</h2>
        </div>
      </div>

      <div className="filter-bar">
        <input
          type="text"
          placeholder="Search name, type, IP, owner..."
          value={searchTerm}
          onChange={(e) => setSearchTerm(e.target.value)}
        />
        <select value={envFilter} onChange={(e) => setEnvFilter(e.target.value)}>
          <option value="">All Environments</option>
          <option value="Production">Production</option>
          <option value="Staging">Staging</option>
          <option value="Testing">Testing</option>
          <option value="Development">Development</option>
        </select>
        <select value={critFilter} onChange={(e) => setCritFilter(e.target.value)}>
          <option value="">All Criticalities</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
        </select>
      </div>

      <div className="assets-table-container">
        <h3>
          Registered Assets ({filteredAssets.length}
          {filteredAssets.length !== assets.length ? ` of ${assets.length}` : ""})
        </h3>

        {loading ? (
          <p>Loading assets...</p>
        ) : filteredAssets.length === 0 ? (
          <p>No assets found.</p>
        ) : (
          <table className="assets-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Asset Name</th>
                <th>Type</th>
                <th>IP / Host</th>
                <th>Environment</th>
                <th>Criticality</th>
                <th>Owner</th>
                {(canWrite || canRemove) && <th>Actions</th>}
              </tr>
            </thead>

            <tbody>
              {filteredAssets.map((asset) => (
                <tr key={asset.id}>
                  <td>{asset.id}</td>
                  <td>{asset.name}</td>
                  <td>{asset.asset_type}</td>
                  <td>{asset.ip_address || "-"}</td>
                  <td>{asset.environment || "-"}</td>
                  <td>
                    <span
                      className={`criticality ${(asset.criticality || "medium").toLowerCase()}`}
                    >
                      {asset.criticality || "Medium"}
                    </span>
                  </td>
                  <td>{asset.owner || "-"}</td>
                  {(canWrite || canRemove) && (
                    <td>
                      <div className="asset-row-actions">
                        {canWrite && (
                          <button
                            type="button"
                            className="edit-asset-button"
                            onClick={() => handleEditAsset(asset)}
                          >
                            <Pencil size={16} />
                            Edit
                          </button>
                        )}
                        {canRemove && (
                          <button
                            type="button"
                            className="delete-asset-button"
                            onClick={() => handleDeleteAsset(asset)}
                          >
                            <Trash2 size={16} />
                            Delete
                          </button>
                        )}
                      </div>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {showDeleteModal && selectedAsset && (
        <div className="delete-modal-overlay">
          <div className="delete-modal">
            <div className="delete-modal-icon">
              <Trash2 size={28} />
            </div>

            <h3>Delete Asset?</h3>
            <p>
              Are you sure you want to delete <strong>{selectedAsset.name}</strong>?
              This action cannot be undone.
            </p>

            <div className="delete-modal-actions">
              <button
                type="button"
                className="cancel-delete-button"
                onClick={() => {
                  setShowDeleteModal(false);
                  setSelectedAsset(null);
                }}
              >
                Cancel
              </button>

              <button
                type="button"
                className="confirm-delete-button"
                onClick={confirmDeleteAsset}
                disabled={submitting}
              >
                <Trash2 size={16} />
                {submitting ? "Deleting..." : "Delete Asset"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default Assets;
