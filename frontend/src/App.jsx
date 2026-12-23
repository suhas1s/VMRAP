import { useEffect, useState } from "react";
import { Moon, Sun } from "lucide-react";
import Dashboard from "./Dashboard";
import api, { clearAuthStorage, getApiError } from "./api";
import "./App.css";

function App() {
  const [loggedIn, setLoggedIn] = useState(false);
  const [authLoading, setAuthLoading] = useState(true);
  const [username, setUsername] = useState("");
  const [role, setRole] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [logoutError, setLogoutError] = useState("");
  const [loading, setLoading] = useState(false);
  const [theme, setTheme] = useState(() => {
    const savedTheme = localStorage.getItem("theme");
    if (savedTheme === "light" || savedTheme === "dark") return savedTheme;
    return window.matchMedia("(prefers-color-scheme: light)").matches
      ? "light"
      : "dark";
  });

  useEffect(() => {
    let active = true;
    async function restoreSession() {
      clearAuthStorage();
      try {
        const response = await api.get("/auth/me");
        if (active) {
          const user = response.data.user;
          setUsername(user.username);
          setRole(user.role);
          localStorage.setItem("username", user.username);
          localStorage.setItem("role", user.role);
          setLoggedIn(true);
        }
      } catch {
        clearAuthStorage();
      } finally {
        if (active) setAuthLoading(false);
      }
    }

    restoreSession();
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    document.documentElement.style.colorScheme = theme;
    localStorage.setItem("theme", theme);
  }, [theme]);

  const toggleTheme = () =>
    setTheme((currentTheme) => (currentTheme === "dark" ? "light" : "dark"));

  const handleLogin = async (e) => {
    e.preventDefault();
    if (loading) return;

    setError("");
    setLoading(true);

    try {
      const response = await api.post("/login", {
        username: username.trim(),
        password,
      });

      localStorage.setItem("username", response.data.user.username);
      localStorage.setItem("role", response.data.user.role);
      setUsername(response.data.user.username);
      setRole(response.data.user.role);

      setPassword("");
      setLoggedIn(true);
    } catch (err) {
      setError(getApiError(err, "Invalid username or password."));
    } finally {
      setLoading(false);
    }
  };

  const handleLogout = async () => {
    setLogoutError("");
    try {
      await api.post("/logout");
    } catch (err) {
      const message = String(
        err.response?.data?.error || err.response?.data?.message || ""
      ).toLowerCase();
      const sessionUnavailable =
        err.response?.status === 401 &&
        (message.includes("session expired") ||
          message.includes("token has been revoked") ||
          message.includes("invalid authentication token") ||
          message.includes("authentication token is required"));

      if (!sessionUnavailable) {
        setLogoutError(
          getApiError(err, "Unable to sign out securely. Please try again.")
        );
        return;
      }
    }

    clearAuthStorage();
    setUsername("");
    setRole("");
    setPassword("");
    setError("");
    setLogoutError("");
    setLoggedIn(false);
    window.location.hash = "";
  };

  if (authLoading) {
    return (
      <div className="login-container">
        <p className="login-subtitle">Checking your session...</p>
      </div>
    );
  }

  if (loggedIn) {
    return (
      <Dashboard
        onLogout={handleLogout}
        logoutError={logoutError}
        role={role}
        theme={theme}
        onToggleTheme={toggleTheme}
      />
    );
  }

  return (
    <div className="login-container">
      <button
        type="button"
        className="theme-toggle"
        onClick={toggleTheme}
        aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} mode`}
        title={`Switch to ${theme === "dark" ? "light" : "dark"} mode`}
      >
        {theme === "dark" ? <Sun size={18} /> : <Moon size={18} />}
      </button>

      <div className="login-card">
        <div className="login-header">
          <h1>VMRAP</h1>
          <p>Vulnerability Management and Risk Assessment Platform</p>
        </div>

        <h2>Welcome Back</h2>

        <p className="login-subtitle">
          Sign in to access your security dashboard
        </p>

        <form onSubmit={handleLogin}>
          <div className="form-group">
            <label htmlFor="login-username">Username</label>
            <input
              id="login-username"
              type="text"
              placeholder="Enter your username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoComplete="username"
              required
            />
          </div>

          <div className="form-group">
            <label htmlFor="login-password">Password</label>
            <input
              id="login-password"
              type="password"
              placeholder="Enter your password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="current-password"
              required
            />
          </div>

          {error && <p className="error-message">{error}</p>}

          <button type="submit" disabled={loading}>
            {loading ? "Signing in..." : "Sign In"}
          </button>
        </form>

        <div className="login-footer">
          <p>VMRAP © 2026</p>
          <p>Secure Vulnerability Management</p>
        </div>
      </div>
    </div>
  );
}

export default App;
