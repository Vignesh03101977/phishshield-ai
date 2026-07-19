import { useNavigate } from 'react-router-dom';
import { useAuth } from '../contexts/AuthContext';

export default function AccountDisabled() {
  const { logout, currentUser } = useAuth();
  const navigate = useNavigate();

  async function handleLogout() {
    await logout();
    navigate('/login');
  }

  return (
    <div className="auth-page">
      <div className="auth-card access-card">
        <div className="auth-logo">P</div>

        <h1>Account Disabled</h1>

        <p className="muted">
          Your account has been disabled by an administrator.
        </p>

        <div className="fact">
          <span>Email</span>
          <strong>{currentUser?.email || 'unknown'}</strong>
        </div>

        <button onClick={handleLogout}>
          Logout
        </button>
      </div>
    </div>
  );
}