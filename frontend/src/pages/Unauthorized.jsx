import { Link } from 'react-router-dom';
import { useAuth } from '../contexts/AuthContext';

export default function Unauthorized() {
  const { userProfile } = useAuth();

  return (
    <div className="auth-page">
      <div className="auth-card access-card">
        <div className="auth-logo">P</div>

        <h1>Access Denied</h1>

        <p className="muted">
          Your current role does not have permission to open this page.
        </p>

        <div className="facts-grid">
          <div className="fact">
            <span>Current Role</span>
            <strong>{userProfile?.role || 'unknown'}</strong>
          </div>

          <div className="fact">
            <span>Status</span>
            <strong>{userProfile?.status || 'unknown'}</strong>
          </div>
        </div>

        <Link to="/">
          <button>Back to Dashboard</button>
        </Link>
      </div>
    </div>
  );
}