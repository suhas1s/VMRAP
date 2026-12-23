import { useCallback, useEffect, useState } from "react";
import {
  CalendarDays,
  Clock3,
  Eye,
  EyeOff,
  KeyRound,
  Mail,
  ShieldCheck,
  UserRound,
} from "lucide-react";
import api, { formatTimestamp, getApiError } from "./api";
import "./Profile.css";

const EMPTY_PROFILE = {
  id: "",
  username: "",
  full_name: "",
  email: "",
  phone: "",
  role: "",
  account_status: "",
  created_at: null,
  last_login_at: null,
};

const EMPTY_PASSWORD = {
  current_password: "",
  new_password: "",
  confirm_password: "",
};

function getInitials(profile) {
  const displayName = (profile.full_name || profile.username || "User").trim();
  return displayName
    .split(/\s+/)
    .slice(0, 2)
    .map((part) => part.charAt(0))
    .join("")
    .toUpperCase();
}

function Profile({ onLogout }) {
  const [profile, setProfile] = useState(EMPTY_PROFILE);
  const [formData, setFormData] = useState({
    full_name: "",
    email: "",
    phone: "",
  });
  const [activities, setActivities] = useState([]);
  const [activityLoading, setActivityLoading] = useState(true);
  const [activityError, setActivityError] = useState("");
  const [passwordData, setPasswordData] = useState(EMPTY_PASSWORD);
  const [passwordVisibility, setPasswordVisibility] = useState({
    current: false,
    next: false,
    confirm: false,
  });
  const [loading, setLoading] = useState(true);
  const [savingProfile, setSavingProfile] = useState(false);
  const [savingPassword, setSavingPassword] = useState(false);
  const [confirmingPassword, setConfirmingPassword] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  const fetchActivities = useCallback(async (signal) => {
    const response = await api.get("/profile/activity", { signal });
    return response.data.activities || [];
  }, []);

  useEffect(() => {
    let active = true;
    const controller = new AbortController();
    async function loadProfile() {
      try {
        const profileResponse = await api.get("/profile", {
          signal: controller.signal,
        });
        if (active) {
          const currentProfile = profileResponse.data.profile;
          setProfile(currentProfile);
          setFormData({
            full_name: currentProfile.full_name || "",
            email: currentProfile.email || "",
            phone: currentProfile.phone || "",
          });
        }
      } catch (requestError) {
        if (active && !controller.signal.aborted) {
          setError(getApiError(requestError, "Unable to load your profile."));
        }
      } finally {
        if (active) setLoading(false);
      }
    }

    async function loadActivity() {
      try {
        const loadedActivities = await fetchActivities(controller.signal);
        if (active) {
          setActivities(loadedActivities);
          setActivityError("");
        }
      } catch (requestError) {
        if (active && !controller.signal.aborted) {
          setActivityError(
            getApiError(requestError, "Unable to load account activity."),
          );
        }
      } finally {
        if (active) setActivityLoading(false);
      }
    }

    loadProfile();
    loadActivity();
    return () => {
      active = false;
      controller.abort();
    };
  }, [fetchActivities]);

  const handleProfileChange = (event) => {
    const { name, value } = event.target;
    setFormData((current) => ({ ...current, [name]: value }));
  };

  const handleProfileSubmit = async (event) => {
    event.preventDefault();
    if (savingProfile) return;

    setError("");
    setSuccess("");
    setSavingProfile(true);
    try {
      const response = await api.put("/profile", {
        full_name: formData.full_name,
        email: formData.email,
        phone: formData.phone,
      });
      setProfile(response.data.profile);
      setFormData({
        full_name: response.data.profile.full_name || "",
        email: response.data.profile.email || "",
        phone: response.data.profile.phone || "",
      });
      setSuccess(response.data.message || "Profile saved successfully.");
    } catch (requestError) {
      setError(getApiError(requestError, "Unable to save profile changes."));
      return;
    } finally {
      setSavingProfile(false);
    }

    setActivityLoading(true);
    setActivityError("");
    try {
      const updatedActivities = await fetchActivities();
      setActivities(updatedActivities);
    } catch (requestError) {
      setActivityError(
        getApiError(requestError, "Unable to refresh account activity."),
      );
    } finally {
      setActivityLoading(false);
    }
  };

  const handlePasswordChange = (event) => {
    const { name, value } = event.target;
    setPasswordData((current) => ({ ...current, [name]: value }));
  };

  const submitPasswordChange = async () => {
    if (savingPassword) return;

    setError("");
    setSuccess("");
    setSavingPassword(true);
    try {
      const response = await api.post("/profile/change-password", passwordData);
      setPasswordData(EMPTY_PASSWORD);
      setConfirmingPassword(false);
      setSuccess(response.data.message);
      window.setTimeout(onLogout, 1800);
    } catch (requestError) {
      setConfirmingPassword(false);
      setError(getApiError(requestError, "Unable to change your password."));
    } finally {
      setSavingPassword(false);
    }
  };

  const togglePasswordVisibility = (field) => {
    setPasswordVisibility((current) => ({
      ...current,
      [field]: !current[field],
    }));
  };

  if (loading) {
    return (
      <section className="profile-container" aria-live="polite">
        <div className="profile-loading">Loading your profile...</div>
      </section>
    );
  }

  return (
    <section className="profile-container">
      <header className="profile-page-header">
        <div>
          <span className="profile-eyebrow">ACCOUNT</span>
          <h2>My Profile</h2>
          <p>Manage your personal information and account security.</p>
        </div>
      </header>

      {error && (
        <div className="profile-notice profile-notice-error" role="alert">
          {error}
        </div>
      )}
      {success && (
        <div className="profile-notice profile-notice-success" role="status">
          {success}
        </div>
      )}

      <section className="profile-overview profile-panel" aria-labelledby="profile-overview-title">
        <div className="profile-avatar" aria-hidden="true">
          {getInitials(profile)}
        </div>
        <div className="profile-overview-main">
          <span className="profile-eyebrow">SIGNED-IN ACCOUNT</span>
          <h3 id="profile-overview-title">
            {profile.full_name || profile.username}
          </h3>
          <p className="profile-username">@{profile.username}</p>
          <div className="profile-overview-tags">
            <span className="profile-tag profile-role-tag">
              <ShieldCheck size={14} />
              {profile.role}
            </span>
            <span
              className={`profile-tag ${
                profile.account_status === "Active"
                  ? "profile-active-tag"
                  : "profile-inactive-tag"
              }`}
            >
              <span className="profile-status-dot" />
              {profile.account_status}
            </span>
          </div>
        </div>
        <div className="profile-overview-contact">
          <div>
            <Mail size={16} />
            <span>{profile.email || "No email added"}</span>
          </div>
          <div>
            <CalendarDays size={16} />
            <span>Member since {formatTimestamp(profile.created_at)}</span>
          </div>
        </div>
      </section>

      <div className="profile-content-grid">
        <div className="profile-main-column">
          <section className="profile-panel">
            <div className="profile-section-heading">
              <div className="profile-section-icon">
                <UserRound size={18} />
              </div>
              <div>
                <h3>Personal information</h3>
                <p>Update the contact details associated with your account.</p>
              </div>
            </div>

            <form className="profile-form" onSubmit={handleProfileSubmit}>
              <div className="profile-form-grid">
                <label className="profile-field">
                  <span>Username</span>
                  <input value={profile.username} readOnly />
                  <small>Your username cannot be changed here.</small>
                </label>
                <label className="profile-field">
                  <span>Full name</span>
                  <input
                    name="full_name"
                    value={formData.full_name}
                    onChange={handleProfileChange}
                    maxLength={120}
                    autoComplete="name"
                    placeholder="Add your full name"
                  />
                </label>
                <label className="profile-field">
                  <span>Email address</span>
                  <input
                    type="email"
                    name="email"
                    value={formData.email}
                    onChange={handleProfileChange}
                    maxLength={254}
                    autoComplete="email"
                    placeholder="name@company.com"
                  />
                </label>
                <label className="profile-field">
                  <span>Phone number</span>
                  <input
                    type="tel"
                    name="phone"
                    value={formData.phone}
                    onChange={handleProfileChange}
                    maxLength={30}
                    autoComplete="tel"
                    placeholder="Add a phone number"
                  />
                </label>
              </div>
              <div className="profile-form-actions">
                <button type="submit" disabled={savingProfile}>
                  {savingProfile ? "Saving..." : "Save changes"}
                </button>
              </div>
            </form>
          </section>

          <section className="profile-panel">
            <div className="profile-section-heading">
              <div className="profile-section-icon profile-security-icon">
                <KeyRound size={18} />
              </div>
              <div>
                <h3>Change password</h3>
                <p>
                  Changing your password signs out all active sessions.
                </p>
              </div>
            </div>

            <form
              className="profile-form profile-password-form"
              onSubmit={(event) => {
                event.preventDefault();
                setError("");
                setSuccess("");
                setConfirmingPassword(true);
              }}
            >
              {[
                {
                  key: "current",
                  name: "current_password",
                  label: "Current password",
                  autoComplete: "current-password",
                },
                {
                  key: "next",
                  name: "new_password",
                  label: "New password",
                  autoComplete: "new-password",
                },
                {
                  key: "confirm",
                  name: "confirm_password",
                  label: "Confirm new password",
                  autoComplete: "new-password",
                },
              ].map((field) => (
                <label className="profile-field" key={field.name}>
                  <span>{field.label}</span>
                  <span className="profile-password-input">
                    <input
                      type={passwordVisibility[field.key] ? "text" : "password"}
                      name={field.name}
                      value={passwordData[field.name]}
                      onChange={handlePasswordChange}
                      autoComplete={field.autoComplete}
                      minLength={field.name === "current_password" ? undefined : 12}
                      required
                    />
                    <button
                      type="button"
                      className="password-visibility-toggle"
                      onClick={() => togglePasswordVisibility(field.key)}
                      aria-label={
                        passwordVisibility[field.key]
                          ? `Hide ${field.label.toLowerCase()}`
                          : `Show ${field.label.toLowerCase()}`
                      }
                    >
                      {passwordVisibility[field.key] ? (
                        <EyeOff size={17} />
                      ) : (
                        <Eye size={17} />
                      )}
                    </button>
                  </span>
                </label>
              ))}
              <p className="profile-password-hint">
                Use at least 12 characters with uppercase and lowercase
                letters, a number, and a symbol.
              </p>
              <div className="profile-form-actions">
                <button
                  type="submit"
                  className="profile-password-submit"
                  disabled={
                    savingPassword ||
                    !passwordData.current_password ||
                    !passwordData.new_password ||
                    !passwordData.confirm_password
                  }
                >
                  Continue
                </button>
              </div>
            </form>
          </section>
        </div>

        <aside className="profile-side-column">
          <section className="profile-panel">
            <div className="profile-section-heading">
              <div className="profile-section-icon">
                <ShieldCheck size={18} />
              </div>
              <div>
                <h3>Account information</h3>
                <p>Read-only account details.</p>
              </div>
            </div>
            <dl className="profile-account-list">
              <div>
                <dt>User ID</dt>
                <dd>#{profile.id}</dd>
              </div>
              <div>
                <dt>Username</dt>
                <dd>{profile.username}</dd>
              </div>
              <div>
                <dt>Assigned role</dt>
                <dd className="profile-capitalize">{profile.role}</dd>
              </div>
              <div>
                <dt>Account status</dt>
                <dd>{profile.account_status}</dd>
              </div>
              <div>
                <dt>Created</dt>
                <dd>{formatTimestamp(profile.created_at)}</dd>
              </div>
              <div>
                <dt>Last login</dt>
                <dd>{formatTimestamp(profile.last_login_at)}</dd>
              </div>
            </dl>
            <div className="profile-readonly-note">
              <ShieldCheck size={15} />
              Role and account status can only be managed by an administrator.
            </div>
          </section>

          <section className="profile-panel profile-activity-panel">
            <div className="profile-section-heading">
              <div className="profile-section-icon profile-activity-icon">
                <Clock3 size={18} />
              </div>
              <div>
                <h3>Account activity</h3>
                <p>Recent security and profile events for your account.</p>
              </div>
            </div>
            {activityError && (
              <div className="profile-notice profile-notice-error" role="alert">
                {activityError}
              </div>
            )}
            {activityLoading ? (
              <p className="profile-empty-activity">
                Loading account activity...
              </p>
            ) : activities.length ? (
              <ol className="profile-activity-list">
                {activities.map((activity) => (
                  <li key={activity.id} className="profile-activity-item">
                    <span className="profile-activity-marker" />
                    <div>
                      <strong>{activity.action_type}</strong>
                      <p>{activity.description}</p>
                      <time dateTime={activity.created_at}>
                        {formatTimestamp(activity.created_at)}
                      </time>
                    </div>
                  </li>
                ))}
              </ol>
            ) : (
              <p className="profile-empty-activity">
                {activityError
                  ? "Account activity could not be loaded."
                  : "No account activity has been recorded yet."}
              </p>
            )}
          </section>
        </aside>
      </div>

      {confirmingPassword && (
        <div className="profile-confirm-overlay" role="presentation">
          <section
            className="profile-confirm-dialog"
            role="dialog"
            aria-modal="true"
            aria-labelledby="password-confirm-title"
          >
            <div className="profile-confirm-icon">
              <KeyRound size={22} />
            </div>
            <h3 id="password-confirm-title">Confirm password change</h3>
            <p>
              This will sign out all active sessions. You will need to sign in
              again using your new password.
            </p>
            <div className="profile-confirm-actions">
              <button
                type="button"
                className="profile-confirm-cancel"
                onClick={() => setConfirmingPassword(false)}
                disabled={savingPassword}
              >
                Go back
              </button>
              <button
                type="button"
                onClick={submitPasswordChange}
                disabled={savingPassword}
              >
                {savingPassword ? "Updating..." : "Change password"}
              </button>
            </div>
          </section>
        </div>
      )}
    </section>
  );
}

export default Profile;
