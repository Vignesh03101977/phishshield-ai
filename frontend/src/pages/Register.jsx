import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useAuth } from '../contexts/AuthContext';
import '../styles.css';

export default function Register() {
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');

  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const { register } = useAuth();
  const navigate = useNavigate();

  async function handleSubmit(event) {
    event.preventDefault();

    setError('');
    setLoading(true);

    try {
      await register(name, email, password);
      navigate('/');
    } catch (error) {
      setError('Registration failed. Use valid email and minimum 6 character password.');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="auth-page">
      <form className="auth-card" onSubmit={handleSubmit}>
        <div className="auth-logo">P</div>

        <h1>Create Account</h1>
        <p className="muted">Register as security analyst</p>

        {error && <p className="error">{error}</p>}

        <label>Name</label>
        <input
          value={name}
          onChange={(event) => setName(event.target.value)}
          required
        />

        <label>Email</label>
        <input
          type="email"
          value={email}
          onChange={(event) => setEmail(event.target.value)}
          required
        />

        <label>Password</label>
        <input
          type="password"
          value={password}
          onChange={(event) => setPassword(event.target.value)}
          required
        />

        <button disabled={loading}>
          {loading ? 'Creating...' : 'Register'}
        </button>

        <p className="muted small-text">
          Already have account? <Link to="/login">Login</Link>
        </p>
      </form>
    </div>
  );
}