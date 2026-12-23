import axios from "axios";

const defaultApiOrigin = `${window.location.protocol}//${window.location.hostname}:5000`;
export const API_URL = import.meta.env.VITE_API_URL || `${defaultApiOrigin}/api`;

const AUTH_KEYS = ["access_token", "username", "role"];

export function clearAuthStorage() {
  for (const key of AUTH_KEYS) {
    localStorage.removeItem(key);
  }
}

export function getStoredRole() {
  return (localStorage.getItem("role") || "viewer").toLowerCase();
}

export function canEditCatalog(role = getStoredRole()) {
  return role === "admin" || role === "analyst";
}

export function canRemediate(role = getStoredRole()) {
  return role === "admin" || role === "analyst" || role === "remediator";
}

export function canDelete(role = getStoredRole()) {
  return role === "admin";
}

function getCookie(name) {
  const prefix = `${name}=`;
  const cookie = document.cookie
    .split("; ")
    .find((entry) => entry.startsWith(prefix));
  return cookie ? decodeURIComponent(cookie.slice(prefix.length)) : "";
}

export function getApiError(err, fallback = "Request failed. Please try again.") {
  return (
    err?.response?.data?.error ||
    err?.response?.data?.message ||
    fallback
  );
}

export function formatTimestamp(value) {
  if (!value) return "Date unavailable";
  // Treat legacy naive ISO timestamps without timezone suffix as UTC
  const hasTimezone = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(value);
  const normalized = hasTimezone ? value : `${value}Z`;
  const parsed = new Date(normalized);
  if (Number.isNaN(parsed.getTime())) return "Date unavailable";
  return parsed.toLocaleString();
}

export function deriveSeverity(cvssScore) {
  const score = Number(cvssScore);
  if (cvssScore === "" || cvssScore === null || Number.isNaN(score)) {
    return "";
  }
  if (score === 0) return "None";
  if (score < 4.0) return "Low";
  if (score < 7.0) return "Medium";
  if (score < 9.0) return "High";
  return "Critical";
}

const api = axios.create({
  baseURL: API_URL,
  withCredentials: true,
  headers: {
    "Content-Type": "application/json",
  },
});

api.interceptors.request.use((config) => {
  config.withCredentials = true;
  const method = (config.method || "get").toUpperCase();
  if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
    const csrfToken = getCookie("csrf_access_token");
    if (csrfToken) {
      config.headers = config.headers || {};
      config.headers["X-CSRF-TOKEN"] = csrfToken;
    }
  }
  return config;
});

api.interceptors.response.use(
  (response) => response,
  (error) => {
    const requestUrl = error.config?.url || "";
    const isPublicAuthRequest =
      requestUrl.includes("/login") ||
      requestUrl.includes("/auth/me") ||
      requestUrl.includes("/logout");
    const status = error.response?.status;
    const message = String(
      error.response?.data?.error || error.response?.data?.msg || ""
    ).toLowerCase();

    const isJwtFailure =
      status === 401 ||
      (status === 422 &&
        (message.includes("token") ||
          message.includes("segment") ||
          message.includes("signature") ||
          message.includes("subject")));

    if (isJwtFailure && !isPublicAuthRequest) {
      clearAuthStorage();
      window.location.replace("/");
    }

    return Promise.reject(error);
  }
);

export default api;
